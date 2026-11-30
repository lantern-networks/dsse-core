package main

// a_served_certificate_is_kept_where_it_can_be_written.go — the certificate a node serves, and its history, live in the
// node's own writable state directory; the deployment's issued pair is taken from where the installer put it.
//
// ★★ THE STANDARD DEPLOYMENT COULD NOT REPLACE A CERTIFICATE AT ALL (eighteenth review of 2026-11-20). Compose mounts
// each node's certificate and key read-only, one file each, from the deployment's directory — on purpose: that
// directory holds the authorities' keys, and no service may write it. A replacement wrote where the certificate was
// mounted and failed, and the history kept beside it had nowhere to persist; it passed in a test directory that
// happened to be writable. The pair a node serves is now a copy in the node's state directory (-state-dir, the
// node's own volume), which a replacement writes and its history sits beside, across a restart and a re-created
// container. The deployment's issued pair is taken into it the first time, and again whenever the installer issues
// another: the copy remembers which issued pair it was taken from, and a different one is the installer's newer
// decision — the copy in force is kept in the history first, so it can be rolled back to.

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/durablefile"
)

// servedCertificatesDirName is the directory under -state-dir that holds each served pair this node keeps.
const servedCertificatesDirName = "served-certificates"

// servedPairOutcome is what keeping the served pair did.
type servedPairOutcome int

const (
	// servedCopyInForce: the copy in force stands, and there is nothing waiting to be taken.
	servedCopyInForce servedPairOutcome = iota
	// servedTookIssued: the deployment's issued pair was taken into the copy.
	servedTookIssued
	// servedKeptReplacement: a replacement made here is served; the deployment's newer pair waits until the
	// deployment's pair is in force again.
	servedKeptReplacement
	// servedIssuedUnservable: the deployment's issued pair cannot be served yet (a certificate and a key that do not
	// match); it waits.
	servedIssuedUnservable
)

// servedPairOrigin is the deployment's issued pair a node's copy was taken from, and the state directory it is kept in.
type servedPairOrigin struct{ stateDir, issuedCert, issuedKey string }

// servedPairOrigins are this process's copies, by the copy's certificate file: a rollback of a copy looks up the
// deployment's pair it was taken from (admin_certs_routes.go).
var servedPairOrigins sync.Map

func servedPairOriginFor(liveCert string) (servedPairOrigin, bool) {
	v, ok := servedPairOrigins.Load(filepath.Clean(liveCert))
	if !ok {
		return servedPairOrigin{}, false
	}
	return v.(servedPairOrigin), true
}

// servedPairKeptByThisNode answers the pair this node serves for the deployment's issued pair: its copy in the
// node's state directory, taken from the issued pair the first time and whenever the issued pair changes. With no
// state directory, or where the copy cannot be kept, it answers the issued pair, and says why.
func servedPairKeptByThisNode(stateDir, issuedCert, issuedKey string, now time.Time) (string, string) {
	stateDir, issuedCert, issuedKey = strings.TrimSpace(stateDir), strings.TrimSpace(issuedCert), strings.TrimSpace(issuedKey)
	if stateDir == "" || issuedCert == "" || issuedKey == "" {
		return issuedCert, issuedKey
	}
	// Under the rotation's lock, like every other change of the copy: the watcher's first look may run beside this.
	certRotationMu.Lock()
	liveCert, liveKey, outcome, err := keepTheServedPair(stateDir, issuedCert, issuedKey, now)
	certRotationMu.Unlock()
	if err != nil {
		log.Printf("★ served certificate %s: this node serves the deployment's issued pair as it is, and a replacement "+
			"from the Console cannot be written here: %v", deriveCertName(issuedCert), err)
		return issuedCert, issuedKey
	}
	logServedPairWaiting(deriveCertName(issuedCert), outcome)
	if filepath.Clean(liveCert) != filepath.Clean(issuedCert) {
		servedPairOrigins.Store(filepath.Clean(liveCert), servedPairOrigin{stateDir, issuedCert, issuedKey})
	}
	return liveCert, liveKey
}

// logServedPairWaiting says why a newer issued pair is not served, for the outcomes where one waits.
func logServedPairWaiting(name string, outcome servedPairOutcome) {
	switch outcome {
	case servedKeptReplacement:
		log.Printf("★ served certificate %s: the deployment renewed its issued certificate, and this node goes on "+
			"serving the replacement made here — roll back to the deployment's pair to take renewals", name)
	case servedIssuedUnservable:
		log.Printf("★ served certificate %s: the deployment's issued pair cannot be served yet — this node goes on "+
			"serving its own copy until it can", name)
	}
}

// anEarlierCertificateOfTheIssuedKey says whether live is a certificate the deployment issued for the issued pair's
// key — the issued certificate's own authority, the same public key — that the issued certificate outlasts: the
// deployment's pair from before a renewal, rolled back to, and not a replacement chosen here.
func anEarlierCertificateOfTheIssuedKey(livePEM, issuedPEM []byte) bool {
	first := func(raw []byte) *x509.Certificate {
		for {
			var block *pem.Block
			block, raw = pem.Decode(raw)
			if block == nil {
				return nil
			}
			if block.Type == "CERTIFICATE" {
				c, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return nil
				}
				return c
			}
		}
	}
	live, issued := first(livePEM), first(issuedPEM)
	if live == nil || issued == nil || live.IsCA || issued.IsCA {
		return false
	}
	return bytes.Equal(live.RawSubjectPublicKeyInfo, issued.RawSubjectPublicKeyInfo) &&
		bytes.Equal(live.RawIssuer, issued.RawIssuer) && len(issued.AuthorityKeyId) > 0 &&
		bytes.Equal(live.AuthorityKeyId, issued.AuthorityKeyId) && issued.NotAfter.After(live.NotAfter)
}

func keepTheServedPair(stateDir, issuedCert, issuedKey string, now time.Time) (string, string, servedPairOutcome, error) {
	name := deriveCertName(issuedCert)
	if name == "" || strings.ContainsAny(name, `/\`) {
		return "", "", servedCopyInForce, fmt.Errorf("the certificate has no name to keep it under")
	}
	// One directory for each issued pair: two roles whose files share a name in different directories are two copies
	// (nineteenth review of 2026-11-20 — one took the other's directory, and the admin listener served the transport's
	// certificate).
	issuedPath, err := filepath.Abs(issuedCert)
	if err != nil {
		return "", "", servedCopyInForce, fmt.Errorf("the issued certificate's path: %w", err)
	}
	pathSum := sha256.Sum256([]byte(issuedPath))
	dir := filepath.Join(stateDir, servedCertificatesDirName, name+"-"+hex.EncodeToString(pathSum[:4]))
	liveCert, liveKey := filepath.Join(dir, filepath.Base(issuedCert)), filepath.Join(dir, filepath.Base(issuedKey))
	if filepath.Clean(liveCert) == filepath.Clean(issuedCert) || filepath.Clean(liveKey) == filepath.Clean(issuedKey) {
		return issuedCert, issuedKey, servedCopyInForce, nil // the issued pair is already the node's own copy
	}
	certPEM, err := os.ReadFile(issuedCert)
	if err != nil {
		return "", "", servedCopyInForce, fmt.Errorf("read the issued certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(issuedKey)
	if err != nil {
		return "", "", servedCopyInForce, fmt.Errorf("read the issued key: %w", err)
	}
	sum := sha256.New()
	sum.Write(certPEM)
	sum.Write([]byte{0})
	sum.Write(keyPEM)
	issuedFrom := hex.EncodeToString(sum.Sum(nil))
	recordPath := filepath.Join(dir, "issued-from")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", servedCopyInForce, fmt.Errorf("make %s: %w", dir, err)
	}
	recorded, rerr := os.ReadFile(recordPath)
	_, certErr := os.Stat(liveCert)
	_, keyErr := os.Stat(liveKey)
	haveCopy := certErr == nil && keyErr == nil
	if rerr == nil && strings.TrimSpace(string(recorded)) == issuedFrom && haveCopy {
		return liveCert, liveKey, servedCopyInForce, nil // the copy in force: the issued pair it was taken from has not changed
	}
	if rerr != nil && !os.IsNotExist(rerr) {
		return "", "", servedCopyInForce, fmt.Errorf("read which issued pair the copy was taken from: %w", rerr)
	}
	// ★★ A RENEWAL DOES NOT UNDO A REPLACEMENT MADE HERE (B4, 2026-11-21). The deployment now renews its issued
	// certificates by itself, for the same key, every year. Taken as "the installer's newer decision", a renewal would
	// put the issued pair back over a certificate the operator chose from the Console — silently, a year later. So a
	// renewal (the issued key is the one taken before) is not taken while the copy in force is not the pair taken
	// from the deployment: the operator's replacement stands, and rolling back to the taken pair takes renewals again.
	//
	// ★★ AND ROLLING BACK TO ANY OF THE DEPLOYMENT'S CERTIFICATES OF THAT KEY TAKES THE RENEWAL (0.5.0 candidate
	// re-review). The renewal that arrived while the replacement was served was counted as taken, and after the
	// rollback the node served the certificate from before the renewal until it ended. Now the renewal waits
	// (servedKeptReplacement, offered again at each look) while a replacement is served; a copy in force that is an
	// earlier certificate the deployment issued for the same key is the deployment's pair, not a replacement, and the
	// renewal is taken over it.
	keySum := sha256.Sum256(keyPEM)
	issuedKeySum := hex.EncodeToString(keySum[:])
	keyRecordPath := filepath.Join(dir, "issued-key")
	if haveCopy && rerr == nil {
		if recordedKey, kerr := os.ReadFile(keyRecordPath); kerr == nil && strings.TrimSpace(string(recordedKey)) == issuedKeySum {
			liveCertPEM, lcerr := os.ReadFile(liveCert)
			liveKeyPEM, lkerr := os.ReadFile(liveKey)
			if lcerr == nil && lkerr == nil {
				live := sha256.New()
				live.Write(liveCertPEM)
				live.Write([]byte{0})
				live.Write(liveKeyPEM)
				if hex.EncodeToString(live.Sum(nil)) != strings.TrimSpace(string(recorded)) &&
					!anEarlierCertificateOfTheIssuedKey(liveCertPEM, certPEM) {
					return liveCert, liveKey, servedKeptReplacement, nil
				}
			}
		}
	}
	// ★ AN ISSUED PAIR THAT CANNOT BE SERVED DOES NOT REPLACE A COPY THAT CAN (nineteenth review of 2026-11-20). The
	// deployment's files can point, for a while, at a certificate and a key that do not match — one replaced before the
	// other — and taking them refused the node's TLS at start although the copy in force was sound. The issued pair is
	// taken only when it can be served; until then the copy stands, and it is said.
	if haveCopy {
		if verr := aServablePair(string(certPEM), string(keyPEM), now); verr != nil {
			return liveCert, liveKey, servedIssuedUnservable, nil
		}
	}
	if haveCopy {
		// The installer issued another pair. The copy in force — perhaps a replacement made from the Console — is kept
		// in the history first, so it can be rolled back to.
		oldCert, cerr := os.ReadFile(liveCert)
		oldKey, kerr := os.ReadFile(liveKey)
		if cerr != nil || kerr != nil {
			return "", "", servedCopyInForce, fmt.Errorf("read the pair in force before the issued one replaces it: %v %v", cerr, kerr)
		}
		if _, err := retainCertificate(liveCert, name, oldCert, oldKey, "dsse-install",
			"kept when the deployment issued another certificate", now); err != nil {
			return "", "", servedCopyInForce, fmt.Errorf("keep the pair in force before the issued one replaces it: %w", err)
		}
	}
	if haveCopy {
		// The pair's own replacement, which keeps each file's permissions and restores both on a failure.
		if err := saveNamedCertPair(liveCert, liveKey, certPEM, keyPEM); err != nil {
			return "", "", servedCopyInForce, fmt.Errorf("take the issued pair into %s: %w", dir, err)
		}
	} else {
		// The first copy: the key readable by this process alone. The record below is written last, so a copy cut
		// short is taken again at the next start.
		if err := durablefile.Write(liveKey, keyPEM, 0o600); err != nil {
			return "", "", servedCopyInForce, fmt.Errorf("take the issued key into %s: %w", dir, err)
		}
		if err := durablefile.Write(liveCert, certPEM, 0o644); err != nil {
			return "", "", servedCopyInForce, fmt.Errorf("take the issued certificate into %s: %w", dir, err)
		}
	}
	if err := durablefile.Write(keyRecordPath, []byte(issuedKeySum+"\n"), 0o600); err != nil {
		return "", "", servedCopyInForce, fmt.Errorf("record which key the copy was taken for: %w", err)
	}
	if err := durablefile.Write(recordPath, []byte(issuedFrom+"\n"), 0o600); err != nil {
		return "", "", servedCopyInForce, fmt.Errorf("record which issued pair the copy was taken from: %w", err)
	}
	log.Printf("served certificate %s: this node serves its own copy in %s, taken from %s", name, dir, issuedCert)
	return liveCert, liveKey, servedTookIssued, nil
}
