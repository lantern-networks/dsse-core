package main

// revocation_plan.go — what revoking a certificate revokes, decided under the issuing machine's lock.
//
// ★★★ EVERY STILL-VALID SERIAL OF THE KEY, FROM THE RECORD AND THE FILES, UNDER THE LOCK THE RENEWAL SIGNS UNDER
// (0.5.0 candidate re-review). The deployment renews certificates for the same key under new serials. Revoking one
// serial left the key's others valid; listing them from the files before taking the ledger's lock missed one a
// renewal signed in between; and the database's and the consensus store's certificates could not be revoked at all —
// their authorities were not in the list of issuers. Now the revocation takes the issuance lock
// (deploymentcrl.LockIssuance) — the renewal signs, records and hands in only while holding it — and revokes every
// still-valid serial of the key that the issuing machine's record (deploymentcrl.ReadIssuance) and the deployment's
// files (deploymentcrl.ReadDeploymentCertificates) hold under the same authority. A record or a place it cannot read
// stops it. Under the database's and the store's authorities, which sign no revocation list, it retires the key.

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/lantern-networks/dsse-core/deploymentcrl"
)

// unlistedIssuerFiles are the deployment's authorities that sign no revocation list: the database's and the consensus
// store's. They are not under the deployment root, and their clients (PostgreSQL, Patroni, etcd) check no list.
var unlistedIssuerFiles = []string{"database-ca.pem", "store-ca.pem"}

// loadUnlistedIssuers reads those of unlistedIssuerFiles the deployment has. One that is there and cannot be read is
// an error.
func loadUnlistedIssuers(dir string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, name := range unlistedIssuerFiles {
		path := filepath.Join(dir, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		c, err := readCertificate(path)
		if err != nil {
			return nil, err
		}
		if !c.IsCA {
			return nil, fmt.Errorf("%s is not an authority", path)
		}
		out = append(out, c)
	}
	return out, nil
}

// revocationPlan is what one revocation writes and what it read to decide it.
type revocationPlan struct {
	issuer   *x509.Certificate
	unlisted bool
	// revocations are under issuer: with a list (listed) or retired (unlisted).
	revocations []deploymentcrl.Revocation
	sources     map[string]string // serial -> where it was found
	lastEnd     time.Time
	scope       deploymentcrl.ReadScope
	recorded    int
}

// planRevocation decides, under lock, what revoking target revokes.
func planRevocation(lock *deploymentcrl.IssuanceLock, dir, authorityDir string, root *x509.Certificate, listed, unlisted []*x509.Certificate,
	target *x509.Certificate, reason int, now time.Time) (revocationPlan, error) {
	var plan revocationPlan
	for _, issuer := range listed {
		if target.CheckSignatureFrom(issuer) == nil {
			plan.issuer = issuer
			break
		}
	}
	if plan.issuer == nil {
		for _, issuer := range unlisted {
			if target.CheckSignatureFrom(issuer) == nil {
				plan.issuer, plan.unlisted = issuer, true
				break
			}
		}
	}
	if plan.issuer == nil {
		return plan, fmt.Errorf("certificate is not issued by a deployment CA")
	}
	revokedSerials, _, err := deploymentcrl.RevokedIdentities(authorityDir, root)
	if err != nil {
		return plan, fmt.Errorf("read what the deployment revoked: %w", err)
	}
	record, err := deploymentcrl.ReadIssuance(lock, root)
	if err != nil {
		return plan, err
	}
	held, scope, err := deploymentcrl.ReadDeploymentCertificates(dir)
	if err != nil {
		return plan, err
	}
	plan.scope, plan.recorded, plan.sources = scope, len(record), map[string]string{}
	issuerID := deploymentcrl.Fingerprint(plan.issuer)
	revoked := revokedSerials[issuerID]
	sum := sha256.Sum256(target.RawSubjectPublicKeyInfo)
	key := hex.EncodeToString(sum[:])
	add := func(r deploymentcrl.Revocation, serial, source string, end time.Time) {
		if revoked[serial] || plan.sources[serial] != "" {
			return
		}
		plan.sources[serial] = source
		plan.revocations = append(plan.revocations, r)
		if end.After(plan.lastEnd) {
			plan.lastEnd = end
		}
	}
	// The certificate named, whatever is left of its life.
	add(deploymentcrl.Revocation{Issuer: plan.issuer, Certificate: target, Reason: reason}, target.SerialNumber.String(), "the certificate named", target.NotAfter)
	for _, h := range held {
		c := h.Certificate
		if c.IsCA || !bytes.Equal(c.RawSubjectPublicKeyInfo, target.RawSubjectPublicKeyInfo) || !now.Before(c.NotAfter) || c.CheckSignatureFrom(plan.issuer) != nil {
			continue
		}
		add(deploymentcrl.Revocation{Issuer: plan.issuer, Certificate: c, Reason: reason}, c.SerialNumber.String(), h.Path, c.NotAfter)
	}
	for _, s := range record {
		if s.Issuer != issuerID || s.PublicKeySHA256 != key || !now.Before(s.NotAfter) {
			continue
		}
		serial, _ := new(big.Int).SetString(s.Serial, 10)
		add(deploymentcrl.Revocation{Issuer: plan.issuer, Serial: serial, PublicKeySHA256: key, Reason: reason}, s.Serial, "the issuance record", s.NotAfter)
	}
	return plan, nil
}

// revoke runs -mode revoke: under the issuance lock, decide and write the revocation, refresh the lists, and say what
// was revoked, what was read, and when the clients of each authority stop accepting the key.
func revoke(dir, authorityDir, publicDir string, root *x509.Certificate, issuers []deploymentcrl.Issuer, listed []*x509.Certificate,
	certPath string, reason int, now time.Time) error {
	target, err := readCertificate(certPath)
	if err != nil {
		return err
	}
	unlisted, err := loadUnlistedIssuers(dir)
	if err != nil {
		return err
	}
	lock, err := deploymentcrl.LockIssuance(filepath.Join(authorityDir, "issued"), func() {
		fmt.Fprintln(os.Stderr, "waiting for the certificate renewal on this machine to finish its look…")
	})
	if err != nil {
		return err
	}
	defer lock.Unlock()
	plan, err := planRevocation(lock, dir, authorityDir, root, listed, unlisted, target, reason, now)
	if err != nil {
		return err
	}
	var forLists []deploymentcrl.Revocation
	if plan.unlisted {
		if len(plan.revocations) > 0 {
			if err := deploymentcrl.Retire(authorityDir, root, unlisted, plan.revocations, now); err != nil {
				return err
			}
		}
	} else {
		forLists = plan.revocations
	}
	if err := deploymentcrl.Refresh(authorityDir, publicDir, root, issuers, forLists, now); err != nil {
		return err
	}
	if err := deploymentcrl.Ready(authorityDir, publicDir, root, listed, now, 2*time.Hour); err != nil {
		return err
	}
	reportRevocation(os.Stdout, dir, plan)
	return nil
}
