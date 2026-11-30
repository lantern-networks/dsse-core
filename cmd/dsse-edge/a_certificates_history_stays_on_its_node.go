package main

// a_certificates_history_stays_on_its_node.go — the versions of a certificate a node serves are kept by that node,
// beside the certificate, and a private key never leaves it.
//
// ★★★ THE KEY STAYS WHERE IT IS SERVED (seventeenth review of 2026-11-20). A replaced certificate was kept to roll
// back to, with its private key, in the control plane's history of configuration: the generic history answered it
// to whoever could read the organization's configuration; given routes of its own, its list left out one field of
// whatever had been stored — a certificate file may hold its key too — the full version was handed to whoever could
// replace certificates, and every node serving a certificate of one name wrote one series of versions, so a
// rollback on one could restore another's key pair. Each was a property of sending the key away. The versions are
// now kept on the node that served them, beside the certificate's own files and readable by this process alone;
// they are listed without key or PEM, and rolled back to on this node, by this node. The control plane holds no
// certificate's versions, and refuses them (refuseCertificateVersionsHere).

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/durablefile"
)

// certificateHistoryDir is where a node keeps the versions of the certificate it serves from certFile under name.
func certificateHistoryDir(certFile, name string) string {
	return filepath.Join(filepath.Dir(certFile), ".certificate-history", name)
}

// retainedCertificate is a version as it is kept: what it was, and the pair to restore.
type retainedCertificate struct {
	certificateVersion
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

// certificateVersion is a version as it is listed: what it was — never its key, nor its PEM, which may hold one.
type certificateVersion struct {
	VersionNo         int64  `json:"version_no"`
	CreatedAt         string `json:"created_at"`
	Actor             string `json:"actor,omitempty"`
	Note              string `json:"note,omitempty"`
	Subject           string `json:"subject"`
	NotAfter          string `json:"not_after"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
}

// certificatesOnly is the CERTIFICATE blocks of a PEM, and nothing else it held.
func certificatesOnly(raw []byte) []byte {
	var out []byte
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return out
		}
		if block.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		}
	}
}

// describeCertificate is what a version says of the certificate it keeps.
func describeCertificate(certPEM []byte) (subject, notAfter, fingerprint string, err error) {
	block, _ := pem.Decode(certificatesOnly(certPEM))
	if block == nil {
		return "", "", "", fmt.Errorf("no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", "", err
	}
	sum := sha256.Sum256(leaf.Raw)
	return leaf.Subject.String(), leaf.NotAfter.UTC().Format(time.RFC3339), hex.EncodeToString(sum[:]), nil
}

// retainCertificate keeps a version of the certificate served from certFile under name, and answers its number.
func retainCertificate(certFile, name string, certPEM, keyPEM []byte, actor, note string, now time.Time) (int64, error) {
	subject, notAfter, fingerprint, err := describeCertificate(certPEM)
	if err != nil {
		return 0, fmt.Errorf("the certificate to keep cannot be read: %w", err)
	}
	dir := certificateHistoryDir(certFile, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("keep the certificate's version: %w", err)
	}
	listed, err := listRetainedCertificates(certFile, name)
	if err != nil {
		return 0, err
	}
	next := int64(1)
	if len(listed) > 0 {
		next = listed[0].VersionNo + 1
	}
	v := retainedCertificate{certificateVersion: certificateVersion{VersionNo: next, CreatedAt: now.UTC().Format(time.RFC3339Nano),
		Actor: actor, Note: note, Subject: subject, NotAfter: notAfter, FingerprintSHA256: fingerprint},
		CertPEM: string(certificatesOnly(certPEM)), KeyPEM: string(keyPEM)}
	raw, err := json.Marshal(v)
	if err != nil {
		return 0, err
	}
	if err := durablefile.Write(filepath.Join(dir, strconv.FormatInt(next, 10)+".json"), raw, 0o600); err != nil {
		return 0, fmt.Errorf("keep the certificate's version: %w", err)
	}
	return next, nil
}

// listRetainedCertificates is the versions kept of the certificate served from certFile under name, newest first.
func listRetainedCertificates(certFile, name string) ([]certificateVersion, error) {
	entries, err := os.ReadDir(certificateHistoryDir(certFile, name))
	if os.IsNotExist(err) {
		return []certificateVersion{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the certificate's versions: %w", err)
	}
	out := []certificateVersion{}
	for _, e := range entries {
		no, perr := strconv.ParseInt(strings.TrimSuffix(e.Name(), ".json"), 10, 64)
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || perr != nil || no <= 0 {
			continue
		}
		v, ok, err := retainedCertificateVersion(certFile, name, no)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, v.certificateVersion)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VersionNo > out[j].VersionNo })
	return out, nil
}

// retainedCertificateVersion is one kept version, whole, for this node to restore.
func retainedCertificateVersion(certFile, name string, versionNo int64) (retainedCertificate, bool, error) {
	raw, err := os.ReadFile(filepath.Join(certificateHistoryDir(certFile, name), strconv.FormatInt(versionNo, 10)+".json"))
	if os.IsNotExist(err) {
		return retainedCertificate{}, false, nil
	}
	if err != nil {
		return retainedCertificate{}, false, fmt.Errorf("read the certificate's version %d: %w", versionNo, err)
	}
	var v retainedCertificate
	if err := json.Unmarshal(raw, &v); err != nil || v.VersionNo != versionNo {
		return retainedCertificate{}, false, fmt.Errorf("the certificate's version %d cannot be read", versionNo)
	}
	return v, true, nil
}
