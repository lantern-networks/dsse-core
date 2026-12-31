package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/lantern-networks/dsse-core/deploymentcrl"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/certrenewal"
)

// certificate_renewal.go — renewing the deployment's node and service certificates, on every machine
// (B4, option 1, decided 2026-11-21; docs/design_certificate_reissue_b4_20261121.ja.md).
//
// ★★★ THE KEY STAYS; THE CERTIFICATE IS SIGNED AGAIN. Eight kinds of certificate this installer issues are valid
// for one year, and a deployment whose year ends stops: devices, connectors, the Console, the Edges' records and the
// database all refuse the expired certificate. Their authorities' keys are under authority/ on the machine that
// minted the deployment, and no running process reads them.
//
// So `dsse-install -renew-certificates` runs on every machine, from a timer:
//
//   - On the machine that holds authority/, it signs again, for the same public key, every certificate it issued that
//     has less than a third of its lifetime left — its own, and those it issued for the other machines, which it
//     keeps in authority/issued/ — and hands every certificate it issued to the control plane.
//   - On every machine, it asks the control plane for the renewal of each certificate the machine holds, by its public
//     key, takes up one that is its own key under the same authority, valid now and lasting longer
//     (certrenewal.Adoptable), keeping the one it replaces, and replaces the services that read the file.
//
// No private key moves, and nothing but the authority that issued a certificate can extend it.

const (
	// issuedLedgerDirName, under authority/, keeps the certificates this machine issued for the other machines: the
	// public half only, so that their renewal can be signed here.
	issuedLedgerDirName = "issued"
	// certificatesBeforeRenewalDir keeps each certificate a renewal replaced, under its path and the moment.
	certificatesBeforeRenewalDir = "certificates-before-renewal"
)

// renewalScanSkip are the directories of a deployment whose certificates are not this machine's to renew in place.
var renewalScanSkip = map[string]bool{authorityDirName: true, runtimeDirName: true, interceptionRootsDirName: true,
	"upgrade-kept": true, certificatesBeforeRenewalDir: true}

// heldCertificate is a certificate a file holds: the certificate, the authority that issued it, and how the file
// carries them.
type heldCertificate struct {
	base, rel  string
	leaf       *x509.Certificate
	issuer     *x509.Certificate
	withIssuer bool
	mode       fs.FileMode
}

func (h heldCertificate) path() string { return filepath.Join(h.base, h.rel) }

func (h heldCertificate) chainPEM() string {
	return string(certPEM(h.leaf)) + string(certPEM(h.issuer))
}

func certificatesInPEM(raw []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// authoritiesHeldIn are the authorities' certificates at the top of dir.
func authoritiesHeldIn(dir string) []*x509.Certificate {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []*x509.Certificate
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || len(raw) > 1<<20 {
			continue
		}
		for _, c := range certificatesInPEM(raw) {
			if c.IsCA {
				out = append(out, c)
			}
		}
	}
	return out
}

// heldLeafCertificates are the certificates under root, other than authorities, with the authority that issued each:
// the one after it in its file, or one of authorities. A certificate no known authority issued is not this
// deployment's to renew.
func heldLeafCertificates(root string, skip map[string]bool, authorities []*x509.Certificate) []heldCertificate {
	var out []heldCertificate
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil || rel == "." {
			return nil
		}
		if d.IsDir() {
			if skip[strings.Split(filepath.ToSlash(rel), "/")[0]] {
				return filepath.SkipDir
			}
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil || !bytes.Contains(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil
		}
		certs := certificatesInPEM(raw)
		if len(certs) == 0 || certs[0].IsCA {
			return nil
		}
		h := heldCertificate{base: root, rel: rel, leaf: certs[0], mode: info.Mode().Perm()}
		if len(certs) > 1 && certs[0].CheckSignatureFrom(certs[1]) == nil {
			h.issuer, h.withIssuer = certs[1], true
		} else {
			for _, a := range authorities {
				if bytes.Equal(certs[0].RawIssuer, a.RawSubject) && certs[0].CheckSignatureFrom(a) == nil {
					h.issuer = a
					break
				}
			}
		}
		if h.issuer != nil {
			out = append(out, h)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out
}

// signingAuthority is an authority this machine can sign with.
type signingAuthority struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// signingAuthoritiesOf are the deployment's authorities whose keys this machine holds under authority/: none on a
// machine that did not mint the deployment.
func signingAuthoritiesOf(dir string) []signingAuthority {
	var out []signingAuthority
	for _, pair := range [][2]string{
		{"management-ca.crt", "management-ca.key"},
		{"transport-ca.crt", "transport-ca.key"},
		{"console-server-ca.crt", "console-server-ca.key"},
		{storeCAFile, storeCAKeyFile},
		{databaseCAFile, databaseCAKeyFile},
	} {
		keyPath := filepath.Join(dir, authorityDirName, pair[1])
		if _, err := os.Stat(keyPath); err != nil {
			continue
		}
		cert, err := readCertificate(filepath.Join(dir, pair[0]))
		if err != nil || !cert.IsCA {
			continue
		}
		key, err := readECKey(keyPath)
		if err != nil || !key.PublicKey.Equal(cert.PublicKey) {
			continue
		}
		out = append(out, signingAuthority{cert: cert, key: key})
	}
	return out
}

// writeRenewedCertificate puts renewed in h's file, as the file carried the certificate it replaces, and keeps the
// file it replaces under keepDir.
//
// ★ IN PLACE, NOT BY RENAME. The services read each certificate through a bind mount of the file, which is bound to
// its inode: a file replaced by a rename is a new inode they never see (the same lesson as the bind-mounted
// configuration of 2026-11-14). The file is rewritten where it is.
func writeRenewedCertificate(h heldCertificate, keepDir string, renewed *x509.Certificate, now time.Time) error {
	old, err := os.ReadFile(h.path())
	if err != nil {
		return err
	}
	keep := filepath.Join(keepDir, h.rel+"."+now.UTC().Format("20060102T150405Z"))
	if err := mkdirAllOwnedLikeParent(filepath.Dir(keep)); err != nil {
		return err
	}
	if err := os.WriteFile(keep, old, 0o600); err != nil {
		return err
	}
	if err := deploymentcrl.MatchOwnerToDirectory(keep); err != nil {
		return err
	}
	body := certPEM(renewed)
	if h.withIssuer {
		body = append(body, certPEM(h.issuer)...)
	}
	f, err := os.OpenFile(h.path(), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// renewWhatThisMachineSigns signs again every certificate this machine's authorities issued that is due — its own,
// and those it keeps in authority/issued/ for the other machines — and answers which of its own files changed, every
// certificate it issued (to hand in) and the keys the deployment revoked (to withdraw). deliver, when given, is called
// with those two while the issuance lock is still held; its error is part of the answer.
//
// ★★★ UNDER THE ISSUANCE LOCK, AND RECORDED BEFORE IT LEAVES (0.5.0 candidate re-review; deploymentcrl/issuance.go).
// The look read what the deployment revoked once, before it signed, and a revocation decided meanwhile listed the
// key's certificates before this look wrote its new serial: the new certificate was valid until it ended, with the
// revocation reported done. Now the look takes the lock the revocation takes, reads the ledger and the record under
// it, records every serial it signs (and every one it holds that the record lacks) before it writes or hands in any,
// and hands in before it lets go. What it cannot read — the deployment's root, the ledger, the record — stops it
// before it signs anything: a ledger that cannot be read is not one that revoked nothing.
func renewWhatThisMachineSigns(dir string, now time.Time, force bool, out io.Writer, deliver func(handIn, withdrawn []string) error) (changed, handIn, withdrawn []string, err error) {
	var failed []error
	authorities := signingAuthoritiesOf(dir)
	if len(authorities) == 0 {
		return nil, nil, nil, nil
	}
	root, err := deploymentRootOf(dir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("this machine signs the deployment's certificates and signs none, as it cannot read the deployment's root: %w", err)
	}
	authority := filepath.Join(dir, authorityDirName)
	lock, err := deploymentcrl.LockIssuance(filepath.Join(authority, issuedLedgerDirName), func() {
		fmt.Fprintln(out, "waiting for a revocation on this machine to finish")
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("take the issuance lock, so nothing is signed: %w", err)
	}
	defer lock.Unlock()
	revokedSerials, revokedKeys, err := deploymentcrl.RevokedIdentities(authority, root)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read what the deployment revoked, so nothing is signed: %w", err)
	}
	record, err := deploymentcrl.ReadIssuance(lock, root)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w — so nothing is signed", err)
	}
	recorded := map[string]bool{}
	for _, r := range record {
		recorded[r.Issuer+"/"+r.Serial] = true
	}
	pool := make([]*x509.Certificate, 0, len(authorities))
	for _, a := range authorities {
		pool = append(pool, a.cert)
	}
	roots := []struct {
		root, keep string
		skip       map[string]bool
		own        bool
	}{
		{dir, filepath.Join(dir, certificatesBeforeRenewalDir), renewalScanSkip, true},
		// ★ What a renewal replaced in the record of what was issued for the other machines is kept with this
		// machine's own, outside authority/: the renewal service sees authority/ read only (found on the 0.5.0
		// candidate's lab, where keeping it there failed the whole look).
		{filepath.Join(authority, issuedLedgerDirName), filepath.Join(dir, certificatesBeforeRenewalDir, issuedLedgerDirName), nil, false},
	}
	type signed struct {
		h       heldCertificate
		keep    string
		own     bool
		renewed *x509.Certificate
	}
	var toWrite []signed
	var toRecord []deploymentcrl.IssuedSerial
	withdrawnSet := map[string]bool{}
	for _, r := range roots {
		for _, h := range heldLeafCertificates(r.root, r.skip, pool) {
			var signer *signingAuthority
			for i := range authorities {
				if bytes.Equal(authorities[i].cert.Raw, h.issuer.Raw) {
					signer = &authorities[i]
				}
			}
			if signer == nil {
				continue
			}
			issuerID, key := deploymentcrl.Fingerprint(h.issuer), certrenewal.PublicKeySHA256(h.leaf)
			if !recorded[issuerID+"/"+h.leaf.SerialNumber.String()] {
				toRecord = append(toRecord, deploymentcrl.IssuedSerialOf(h.issuer, h.leaf))
			}
			if revokedKeys[issuerID][key] || revokedSerials[issuerID][h.leaf.SerialNumber.String()] {
				if !withdrawnSet[key] {
					withdrawnSet[key] = true
					fmt.Fprintf(out, "not renewing %s (%s): the deployment revoked its key\n", h.rel, h.leaf.Subject.CommonName)
				}
				continue
			}
			if force || certrenewal.Due(h.leaf, now) {
				// ★ One certificate that cannot be renewed does not stop the others (the same lab: the first failure
				// left every other machine without its renewals). It is said, and the look ends in error.
				renewed, rerr := certrenewal.Resign(h.leaf, signer.cert, signer.key, now)
				if rerr != nil {
					failed = append(failed, fmt.Errorf("renew %s: %w", h.rel, rerr))
					handIn = append(handIn, h.chainPEM())
					continue
				}
				toWrite = append(toWrite, signed{h, r.keep, r.own, renewed})
				toRecord = append(toRecord, deploymentcrl.IssuedSerialOf(h.issuer, renewed))
				continue
			}
			handIn = append(handIn, h.chainPEM())
		}
	}
	if len(toRecord) > 0 {
		if err := deploymentcrl.RecordIssuance(lock, root, toRecord, now); err != nil {
			return nil, nil, nil, fmt.Errorf("record what was signed — no renewal is written or handed in: %w", err)
		}
	}
	for _, w := range toWrite {
		if werr := writeRenewedCertificate(w.h, w.keep, w.renewed, now); werr != nil {
			failed = append(failed, fmt.Errorf("write the renewal of %s: %w", w.h.rel, werr))
			handIn = append(handIn, w.h.chainPEM())
			continue
		}
		fmt.Fprintf(out, "renewed %s (%s), now valid until %s\n", w.h.rel, w.h.leaf.Subject.CommonName, w.renewed.NotAfter.UTC().Format(time.RFC3339))
		h := w.h
		h.leaf = w.renewed
		if w.own {
			changed = append(changed, h.rel)
		}
		handIn = append(handIn, h.chainPEM())
	}
	// ★ THE KEYS TO WITHDRAW COME FROM WHAT WAS REVOKED, NOT FROM WHAT IS STILL HERE (the same re-review): a revoked
	// certificate replaced on this machine afterwards left its key off the list, and the control plane went on
	// handing out its renewal. Every key the ledger names, and the key of every recorded serial it revoked.
	for _, keys := range revokedKeys {
		for k := range keys {
			withdrawnSet[k] = true
		}
	}
	for _, r := range record {
		if revokedSerials[r.Issuer][r.Serial] {
			withdrawnSet[r.PublicKeySHA256] = true
		}
	}
	for k := range withdrawnSet {
		withdrawn = append(withdrawn, k)
	}
	sort.Strings(withdrawn)
	if deliver != nil && (len(handIn) > 0 || len(withdrawn) > 0) {
		if derr := deliver(handIn, withdrawn); derr != nil {
			failed = append(failed, derr)
		}
	}
	return changed, handIn, withdrawn, errors.Join(failed...)
}

// deploymentRootOf is the deployment's root, from its anchor. On the machine that signs, the anchor is required: what
// the deployment revoked is read against it, and a machine that cannot read it signs nothing.
func deploymentRootOf(dir string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "deployment-anchor.pem"))
	if err != nil {
		return nil, fmt.Errorf("read the deployment anchor: %w", err)
	}
	roots := certificatesInPEM(raw)
	if len(roots) == 0 {
		return nil, errors.New("the deployment anchor holds no certificate")
	}
	return roots[0], nil
}

// mkdirAllOwnedLikeParent makes dir and the directories above it that are missing, each owned like its parent: the
// renewal service runs as root, and what it makes in the deployment directory stays readable by the deployment's
// owner, who runs the revocation (deploymentcrl.ReadDeploymentCertificates reads it all and stops where it cannot).
func mkdirAllOwnedLikeParent(dir string) error {
	if info, err := os.Stat(dir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		return nil
	}
	if parent := filepath.Dir(dir); parent != dir {
		if err := mkdirAllOwnedLikeParent(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return deploymentcrl.MatchOwnerToDirectory(dir)
}

// takeUpRenewals asks the control plane, by public key, for the renewal of each certificate this machine holds, and
// takes up each that is its own key under the same authority, valid now and lasting longer.
func takeUpRenewals(ctx context.Context, client *http.Client, controlPlane, dir string, now time.Time, out io.Writer) ([]string, error) {
	var changed []string
	for _, h := range heldLeafCertificates(dir, renewalScanSkip, authoritiesHeldIn(dir)) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			strings.TrimRight(controlPlane, "/")+"/deployment-certificates/"+certrenewal.PublicKeySHA256(h.leaf), nil)
		if err != nil {
			return changed, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return changed, fmt.Errorf("ask the control plane for the renewal of %s: %w", h.rel, err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return changed, fmt.Errorf("ask the control plane for the renewal of %s: HTTP %d", h.rel, resp.StatusCode)
		}
		var body struct {
			ChainPEM string `json:"chain_pem"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return changed, fmt.Errorf("the renewal of %s is unreadable: %w", h.rel, err)
		}
		certs := certificatesInPEM([]byte(body.ChainPEM))
		if len(certs) == 0 {
			continue
		}
		renewed := certs[0]
		if err := certrenewal.Adoptable(h.leaf, renewed, h.issuer, now); err != nil {
			if renewed.NotAfter.After(h.leaf.NotAfter) {
				fmt.Fprintf(out, "not taking up the renewal of %s: %v\n", h.rel, err)
			}
			continue
		}
		if err := writeRenewedCertificate(h, filepath.Join(dir, certificatesBeforeRenewalDir), renewed, now); err != nil {
			return changed, fmt.Errorf("write the renewal of %s: %w", h.rel, err)
		}
		fmt.Fprintf(out, "took up the renewal of %s (%s), valid until %s\n", h.rel, h.leaf.Subject.CommonName, renewed.NotAfter.UTC().Format(time.RFC3339))
		changed = append(changed, h.rel)
	}
	return changed, nil
}

// handInSigner is what signs a hand-in: the deployment's root and its key (certrenewal.SignHandIn).
type handInSigner struct {
	root *x509.Certificate
	key  crypto.Signer
}

// handInSignerOf reads the deployment's root and its key from dir. Only the machine that minted the deployment has
// the key; the renewal service there sees authority/ read only.
func handInSignerOf(dir string) (handInSigner, error) {
	root, err := deploymentRootOf(dir)
	if err != nil {
		return handInSigner{}, err
	}
	key, err := readECKey(authorityPathForReading(dir, "root.key"))
	if err != nil {
		return handInSigner{}, fmt.Errorf("read the deployment root's key: %w", err)
	}
	if !key.PublicKey.Equal(root.PublicKey) {
		return handInSigner{}, errors.New("the root key under authority/ is not the deployment anchor's")
	}
	return handInSigner{root: root, key: key}, nil
}

// handInRenewals gives the control plane every certificate this machine issued, signed by the deployment's root.
//
// ★★★ NOT AS THE OPERATOR (measured 2026-11-26, the lab clocks moved forward): the operator's API token it was
// handed in with lasts ninety days, and the first renewals are due some 243 days after the deployment was made.
// authority is the control plane's data plane (https://authority.<deployment>), which the door routes to the
// control plane that leads.
//
// ★ IN BATCHES. The minting machine hands in every certificate it issued for every machine, and the control plane
// reads a request body of at most 1 MiB; in one request a deployment of some sixty machines would have its renewals
// refused, every day. Each request carries at most handInBatchBytes of certificates.
func handInRenewals(ctx context.Context, client *http.Client, authority string, signer handInSigner, chains, withdrawn []string) error {
	var batch []string
	size := 0
	for _, chain := range chains {
		if len(batch) > 0 && size+len(chain) > handInBatchBytes {
			if err := handInBatch(ctx, client, authority, signer, batch, withdrawn); err != nil {
				return err
			}
			batch, size, withdrawn = nil, 0, nil // the withdrawals travel with the first batch
		}
		batch = append(batch, chain)
		size += len(chain) + 64
	}
	if len(batch) == 0 && len(withdrawn) == 0 {
		return nil
	}
	return handInBatch(ctx, client, authority, signer, batch, withdrawn)
}

// handInDeadline bounds each request of a hand-in, which runs under the issuance lock: a revocation waits for that
// lock, and a control plane that does not answer must not hold a revocation back. Each request has it, so a deployment
// whose renewals take many requests is not cut short. A protection, not a performance limit.
const handInDeadline = 2 * time.Minute

// handInBatchBytes is the most certificate text one hand-in carries: half of what the control plane reads, so the
// JSON around it always fits.
const handInBatchBytes = 512 << 10

func handInBatch(ctx context.Context, client *http.Client, authority string, signer handInSigner, chains, withdrawn []string) error {
	body := map[string]any{"renewals": chains}
	if len(withdrawn) > 0 {
		body["withdrawn"] = withdrawn
	}
	raw, _ := json.Marshal(body)
	signature, err := certrenewal.SignHandIn(signer.root, signer.key, raw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, handInDeadline)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(authority, "/")+"/deployment-certificates", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(certrenewal.HandInSignatureHeader, signature)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("hand the renewed certificates to the control plane: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hand the renewed certificates to the control plane: HTTP %d", resp.StatusCode)
	}
	return nil
}

// runRenewCertificates is the same look as the renewal service's (`dsse-install -renew-certificates`), run once by
// the operator; -renew-certificates-now renews what this machine signs whatever is left of its lifetime.
func runRenewCertificates(ctx context.Context, dir, controlPlane, authority, patroni string, force bool, out io.Writer) error {
	// The one-shot run on the host does not reach the database's private copy of its certificate; it notes that the
	// database must read it, and the renewal service on this machine does that at its next look.
	controlPlane = strings.TrimSpace(resolveDoorArguments(controlPlane))
	if controlPlane == "" {
		return errors.New("-renew-certificates needs -control-plane, the deployment's admin address")
	}
	if strings.TrimSpace(authority) != "" {
		authority = strings.TrimSpace(resolveDoorArguments(authority)) // NAME@ADDRESS, as -control-plane takes it
	}
	return renewAndTakeUp(ctx, dir, renewalAuthorityFor(controlPlane, authority), patroni, "", time.Now().UTC(), force, out)
}

// keepWhatWasIssuedFor keeps, in authority/issued/<machine>/, the certificates in the package carried for machine:
// the public half, so that this machine can sign their renewal.
func keepWhatWasIssuedFor(dir, machine, archive string) error {
	// A name beginning with a dot is the issuance record's or its lock's (deploymentcrl/issuance.go), beside these.
	if strings.ContainsAny(machine, `/\`) || machine == "" || strings.HasPrefix(machine, ".") {
		return fmt.Errorf("a machine named %q cannot have its certificates kept", machine)
	}
	f, err := os.Open(archive)
	if err != nil {
		return fmt.Errorf("keep what was issued for %s: %w", machine, err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("keep what was issued for %s: %w", machine, err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	ledger := filepath.Join(dir, authorityDirName, issuedLedgerDirName, machine)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("keep what was issued for %s: %w", machine, err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size > 1<<20 {
			continue
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return fmt.Errorf("keep what was issued for %s: %w", machine, err)
		}
		if bytes.Contains(body, []byte("PRIVATE KEY")) || !bytes.Contains(body, []byte("-----BEGIN CERTIFICATE-----")) {
			continue
		}
		certs := certificatesInPEM(body)
		if len(certs) == 0 || certs[0].IsCA {
			continue
		}
		name := filepath.Clean(filepath.FromSlash(hdr.Name))
		if name == "." || strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
			continue
		}
		// ★★ ONE RECORD PER KEY, NOT PER FILE NAME (0.5.0 candidate review). Every package made for a
		// machine carries keys made for that package; recorded by machine and file name, a second package — one
		// prepared and not applied — put its key's certificate over the one the running machine uses, and that one
		// was renewed no more. Each key's certificate is kept under a name of its own and renewed until the
		// deployment revokes it (dsse-deployment-crl -mode revoke), whichever package the machine runs.
		path := filepath.Join(ledger, name+".key-"+certrenewal.PublicKeySHA256(certs[0])[:16])
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("keep what was issued for %s: %w", machine, err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			return fmt.Errorf("keep what was issued for %s: %w", machine, err)
		}
	}
}

// renewalServiceInterval is how often the renewal service looks: a renewal is due a third of a year before the end,
// so a day is far within it.
const renewalServiceInterval = 24 * time.Hour

// runRenewalService is the container every machine runs (`dsse-install -renewal-service`): once at start and then
// daily, it renews what this machine signs and hands it in, and takes up what is this machine's. The DSSE processes
// present a renewed certificate from their next connection with no restart (certreload.ReadAtHandshake, and the
// node's served copy, a_renewed_certificate_is_taken_up_while_running.go); PostgreSQL is asked to read it again
// through its Patroni API. A look that fails is said and tried again the next day; the service does not stop.
func runRenewalService(ctx context.Context, dir, controlPlane, authority, patroni, postgresTLS string, out io.Writer) error {
	for {
		if err := renewalServiceLook(ctx, dir, controlPlane, authority, patroni, postgresTLS, time.Now().UTC(), out); err != nil {
			fmt.Fprintf(out, "certificate renewal: %v — looked again in %s\n", err, renewalServiceInterval)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(renewalServiceInterval):
		}
	}
}

func renewalServiceLook(ctx context.Context, dir, controlPlane, authority, patroni, postgresTLS string, now time.Time, out io.Writer) error {
	return renewAndTakeUp(ctx, dir, renewalAuthorityFor(controlPlane, authority), patroni, postgresTLS, now, false, out)
}

// databaseReloadPending marks, beside the certificates a renewal replaced, that the database's certificate was renewed
// and the database has not yet been asked to read it: written before asking, removed once it has been asked, so a
// failed ask is asked again at the next look rather than forgotten with the renewal already in place.
const databaseReloadPending = "database-reload-pending"

// renewAndTakeUp renews what this machine signs and hands it in, takes up what is this machine's, warns of late
// renewals, and asks the database to read a renewed certificate. authority is the control plane's data plane, where
// renewals are handed in and asked for. The DSSE services read a renewal at their next connection, so nothing is
// restarted.
func renewAndTakeUp(ctx context.Context, dir, authority, patroni, postgresTLS string, now time.Time, force bool, out io.Writer) error {
	// The exchange's own client: it goes on with a control plane whose certificate has ended, so that a deployment
	// that is late can still renew itself (renewals_reach_a_control_plane_whose_certificate_ended.go).
	client, err := renewalExchangeClient(dir, out)
	if err != nil {
		return err
	}
	// ★ A HAND-IN THAT FAILS DOES NOT STOP THE LOOK (the same lab): this machine's own renewals are already in place,
	// and the database must still be asked to read its own — a later look would not know it changed. The hand-in runs
	// under the issuance lock (renewWhatThisMachineSigns), so a revocation waits for it; a control plane that does not
	// answer within handInDeadline lets the lock go and the look goes on.
	deliver := func(handIn, withdrawn []string) error {
		signer, err := handInSignerOf(dir)
		if err != nil {
			return fmt.Errorf("this machine signs the deployment's certificates, and handing them in needs the deployment's root key: %w", err)
		}
		if err := handInRenewals(ctx, client, authority, signer, handIn, withdrawn); err != nil {
			return err
		}
		fmt.Fprintf(out, "handed %d certificate(s) to the control plane, withdrawing %d revoked key(s)\n", len(handIn), len(withdrawn))
		return nil
	}
	changed, _, _, signErr := renewWhatThisMachineSigns(dir, now, force, out, deliver)
	if signErr != nil {
		fmt.Fprintf(out, "certificate renewal: %v\n", signErr)
	}
	taken, terr := takeUpRenewals(ctx, client, authority, dir, now, out)
	changed = append(changed, taken...)
	warnOfLateRenewals(dir, now, out)
	pending := filepath.Join(dir, certificatesBeforeRenewalDir, databaseReloadPending)
	for _, rel := range changed {
		if b := filepath.Base(rel); b == databaseServerFile || b == storeClientFile {
			if err := os.WriteFile(pending, []byte(now.Format(time.RFC3339)+"\n"), 0o600); err != nil {
				return fmt.Errorf("the database's certificate was renewed, and it could not be noted that the database must read it: %w", err)
			}
			if err := deploymentcrl.MatchOwnerToDirectory(pending); err != nil {
				return fmt.Errorf("the database's certificate was renewed, and the note that the database must read it could not be given the deployment's owner: %w", err)
			}
		}
	}
	if _, err := os.Stat(pending); err == nil {
		// ★★ THE DATABASE READS A PRIVATE COPY (found on the 0.5.0 candidate's lab): dsse-postgres-tls-init copies the
		// certificates, owned by the database's user, into a volume when the database starts, and PostgreSQL and
		// Patroni read that copy. Asked to reload, the database re-read the copy and went on serving the certificate
		// it had. The copy is rewritten first — in place, keeping its owner and mode — and then the database is asked.
		if strings.TrimSpace(patroni) == "" || strings.TrimSpace(postgresTLS) == "" {
			fmt.Fprintln(out, "the database's certificate was renewed; the renewal service on this machine copies it where the database reads it and asks the database to read it")
		} else if err := refreshDatabaseCopies(dir, postgresTLS); err != nil {
			return errors.Join(signErr, terr, fmt.Errorf("the database's renewed certificate is in place, and its copy where the database reads it could not be refreshed (tried again at the next look): %w", err))
		} else if err := askPatroniToReload(ctx, dir, patroni, patroniAPIPasswordHere(dir)); err != nil {
			return fmt.Errorf("the database's renewed certificate is in place, and the database could not be asked to read it (asked again at the next look): %w", err)
		} else {
			_ = os.Remove(pending)
			fmt.Fprintln(out, "asked the database to read its renewed certificate")
		}
	}
	if terr != nil || signErr != nil {
		return errors.Join(signErr, terr)
	}
	if len(changed) == 0 {
		fmt.Fprintln(out, "no certificate of this machine changed")
	}
	return nil
}

// warnOfLateRenewals says, for each certificate this machine's services read whose renewal is late
// (certrenewal.Overdue), when it ends and what to look at.
func warnOfLateRenewals(dir string, now time.Time, out io.Writer) {
	for _, h := range heldLeafCertificates(dir, renewalScanSkip, authoritiesHeldIn(dir)) {
		if certrenewal.Overdue(h.leaf, now) {
			fmt.Fprintf(out, "★ %s (%s) ends %s and has not been renewed — the machine that minted this deployment "+
				"signs the renewals in its dsse-certificate-renewal service; see that service's log\n",
				h.rel, h.leaf.Subject.CommonName, h.leaf.NotAfter.UTC().Format(time.RFC3339))
		}
	}
}

// askPatroniToReload asks the database's Patroni to reload, which has PostgreSQL — and Patroni's own API — read
// the certificate again. It is a change: Patroni takes it with the deployment's credential, and the credential is
// sent only to an API that shows a certificate of the database CA in dir (the_database_managers_api_asks_who.go).
func askPatroniToReload(ctx context.Context, dir, patroni, password string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, patroniAPIURL(patroni)+"/reload", nil)
	if err != nil {
		return err
	}
	// The member may still be serving the certificate this renewal replaced, ended or not (patroniReloadClient).
	client, err := patroniReloadClient(dir, req.URL.Hostname(), 30*time.Second)
	if err != nil {
		return err
	}
	if password != "" {
		req.SetBasicAuth(patroniAPIUser, password)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("HTTP 401: Patroni did not take the credential (%s in deployment.env)", patroniAPIPasswordKey)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// renewalAuthorityFor is where renewals are asked for: the control plane's data plane (authority), which answers
// GET /deployment-certificates/{key} — the admin plane does not (found on the 0.5.0 candidate's lab, where every
// take-up was answered 404 and counted as "no renewal yet"). Given none, it is the admin address's authority twin
// (admin.<deployment> -> authority.<deployment>), or the address itself where it names no admin plane.
func renewalAuthorityFor(controlPlane, authority string) string {
	if a := strings.TrimSpace(authority); a != "" {
		return a
	}
	if rest, ok := strings.CutPrefix(strings.TrimSpace(controlPlane), "https://admin."); ok {
		return "https://authority." + rest
	}
	return controlPlane
}

// refreshDatabaseCopies rewrites, in place, each certificate in the database's private copy (postgresTLS) whose
// deployment file now says something else. Keys are not touched: a renewal keeps the key.
func refreshDatabaseCopies(dir, postgresTLS string) error {
	for _, name := range []string{databaseServerFile, storeClientFile} {
		want, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		copyPath := filepath.Join(postgresTLS, name)
		have, err := os.ReadFile(copyPath)
		if err != nil {
			return fmt.Errorf("read the database's copy of %s: %w", name, err)
		}
		if bytes.Equal(have, want) {
			continue
		}
		f, err := os.OpenFile(copyPath, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			return err
		}
		if _, err := f.Write(want); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}
