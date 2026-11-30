package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/deploymentcrl"
)

// revocationFixture is a deployment directory as the revocation sees it: the deployment root and its issuers with
// their keys, the database's own authority, and a node key with certificates issued for it.
type revocationFixture struct {
	dir, authority         string
	root, management, dbCA *x509.Certificate
	managementKey, dbCAKey *ecdsa.PrivateKey
	nodeKey, otherKey      *ecdsa.PrivateKey
	now                    time.Time
}

func writePEMForTest(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newRevocationFixture(t *testing.T) revocationFixture {
	t.Helper()
	f := revocationFixture{dir: t.TempDir(), now: time.Now().UTC().Truncate(time.Second)}
	f.authority = filepath.Join(f.dir, "authority")
	ca := func(cn string, serial int64) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: f.now.Add(-time.Hour),
			NotAfter: f.now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	}
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootDER, _ := x509.CreateCertificate(rand.Reader, ca("root", 1), ca("root", 1), &rootKey.PublicKey, rootKey)
	f.root, _ = x509.ParseCertificate(rootDER)
	writePEMForTest(t, filepath.Join(f.dir, "root.crt"), "CERTIFICATE", rootDER)
	rootKeyDER, _ := x509.MarshalECPrivateKey(rootKey)
	writePEMForTest(t, filepath.Join(f.authority, "root.key"), "EC PRIVATE KEY", rootKeyDER)
	for i, item := range issuerFiles[1:] {
		if item.optional {
			continue
		}
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.CreateCertificate(rand.Reader, ca(item.cert, int64(100+i)), f.root, &k.PublicKey, rootKey)
		writePEMForTest(t, filepath.Join(f.dir, item.cert), "CERTIFICATE", der)
		keyDER, _ := x509.MarshalECPrivateKey(k)
		keyPath := filepath.Join(f.authority, item.key)
		if item.key == "device-ca.key" || item.key == "lantern_dsse_interception_root_ca.key.pem" {
			keyPath = filepath.Join(f.dir, item.key)
		}
		writePEMForTest(t, keyPath, "EC PRIVATE KEY", keyDER)
		if item.cert == "management-ca.crt" {
			f.management, _ = x509.ParseCertificate(der)
			f.managementKey = k
		}
	}
	// The database's authority is its own root, as the installer mints it (mintDatabaseAuthority).
	f.dbCAKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dbDER, _ := x509.CreateCertificate(rand.Reader, ca("Database CA", 200), ca("Database CA", 200), &f.dbCAKey.PublicKey, f.dbCAKey)
	f.dbCA, _ = x509.ParseCertificate(dbDER)
	writePEMForTest(t, filepath.Join(f.dir, "database-ca.pem"), "CERTIFICATE", dbDER)
	f.nodeKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.otherKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// The deployment's ledger and lists exist before any revocation, as the installer leaves them.
	if err := deploymentcrl.InitializeLedger(f.authority, f.root); err != nil {
		t.Fatal(err)
	}
	if err := run(f.dir, "renew", "", 1, "", "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	return f
}

// issue writes a certificate for key under issuer (signed with issuerKey) at path, and answers it.
func (f revocationFixture) issue(t *testing.T, issuer *x509.Certificate, issuerKey, key *ecdsa.PrivateKey, serial int64, end time.Time, path string) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "node"},
		NotBefore: f.now.Add(-2 * time.Hour), NotAfter: end}, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	if path != "" {
		writePEMForTest(t, path, "CERTIFICATE", der)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func keyOf(k *ecdsa.PrivateKey) string {
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func (f revocationFixture) revoked(t *testing.T, issuer *x509.Certificate) map[string]bool {
	t.Helper()
	serials, _, err := deploymentcrl.RevokedIdentities(f.authority, f.root)
	if err != nil {
		t.Fatal(err)
	}
	return serials[deploymentcrl.Fingerprint(issuer)]
}

// 0.5.0 candidate re-review, P1: revoking a certificate revokes every still-valid certificate of its key under the
// same authority — those in the deployment's files (a renewal kept for another machine, one a renewal replaced) and
// those only the issuing machine's record holds — and nothing of another key, or ended.
func TestRevokingACertificateRevokesItsKeysOtherValidCertificates(t *testing.T) {
	f := newRevocationFixture(t)
	year := f.now.AddDate(1, 0, 0)
	f.issue(t, f.management, f.managementKey, f.nodeKey, 10, year, filepath.Join(f.dir, "management.crt"))
	f.issue(t, f.management, f.managementKey, f.nodeKey, 11, year.AddDate(0, 0, 1), filepath.Join(f.authority, "issued", "node-b", "management.crt.key-0011"))
	f.issue(t, f.management, f.managementKey, f.nodeKey, 12, f.now.AddDate(0, 6, 0), filepath.Join(f.dir, "certificates-before-renewal", "management.crt.20261101T000000Z"))
	f.issue(t, f.management, f.managementKey, f.nodeKey, 13, f.now.Add(-time.Minute), filepath.Join(f.dir, "certificates-before-renewal", "management.crt.20251101T000000Z"))
	f.issue(t, f.management, f.managementKey, f.otherKey, 14, year, filepath.Join(f.dir, "transport.crt"))
	recordOnly := f.issue(t, f.management, f.managementKey, f.nodeKey, 15, year.AddDate(0, 0, 2), "")
	otherRecorded := f.issue(t, f.management, f.managementKey, f.otherKey, 16, year, "")
	lock, err := deploymentcrl.LockIssuance(filepath.Join(f.authority, "issued"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := deploymentcrl.RecordIssuance(lock, f.root, []deploymentcrl.IssuedSerial{
		deploymentcrl.IssuedSerialOf(f.management, recordOnly), deploymentcrl.IssuedSerialOf(f.management, otherRecorded)}, f.now); err != nil {
		t.Fatal(err)
	}
	lock.Unlock()
	if err := run(f.dir, "revoke", filepath.Join(f.dir, "management.crt"), 1, "", "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	got := f.revoked(t, f.management)
	for _, s := range []string{"10", "11", "12", "15"} {
		if !got[s] {
			t.Fatalf("serial %s of the key is not revoked: %v", s, got)
		}
	}
	for _, s := range []string{"13", "14", "16"} {
		if got[s] {
			t.Fatalf("serial %s (ended, or of another key) was revoked: %v", s, got)
		}
	}
}

// 0.5.0 candidate re-review, P1: a revocation decided while a renewal is under way waits for the renewal's lock, and
// revokes the serial that renewal recorded — the serial the revocation, deciding first, used to miss.
func TestARevocationWaitsForARenewalUnderWay(t *testing.T) {
	f := newRevocationFixture(t)
	year := f.now.AddDate(1, 0, 0)
	f.issue(t, f.management, f.managementKey, f.nodeKey, 20, year, filepath.Join(f.dir, "management.crt"))
	lock, err := deploymentcrl.LockIssuance(filepath.Join(f.authority, "issued"), nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- run(f.dir, "revoke", filepath.Join(f.dir, "management.crt"), 1, "", "", "", "", "") }()
	select {
	case err := <-done:
		t.Fatalf("the revocation did not wait for the renewal under way: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	// The renewal, still holding the lock, records the serial it signs and writes it.
	renewed := f.issue(t, f.management, f.managementKey, f.nodeKey, 21, year.AddDate(0, 0, 1), "")
	if err := deploymentcrl.RecordIssuance(lock, f.root, []deploymentcrl.IssuedSerial{deploymentcrl.IssuedSerialOf(f.management, renewed)}, f.now); err != nil {
		t.Fatal(err)
	}
	lock.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := f.revoked(t, f.management); !got["20"] || !got["21"] {
		t.Fatalf("revoked %v, want the certificate named and the renewal signed while the revocation waited", got)
	}
}

// 0.5.0 candidate re-review, P1: a certificate of the database's authority — its own root, outside the deployment's
// lists — can be revoked: its key is retired, so the renewal does not sign it again, and the lists are unchanged.
func TestTheDatabasesCertificateIsRetired(t *testing.T) {
	f := newRevocationFixture(t)
	year := f.now.AddDate(1, 0, 0)
	f.issue(t, f.dbCA, f.dbCAKey, f.nodeKey, 30, year, filepath.Join(f.dir, "database-server.pem"))
	f.issue(t, f.dbCA, f.dbCAKey, f.nodeKey, 31, year.AddDate(0, 0, 1), filepath.Join(f.authority, "issued", "node-b", "database-server.pem.key-0031"))
	if err := run(f.dir, "revoke", filepath.Join(f.dir, "database-server.pem"), 1, "", "", "", "", ""); err != nil {
		t.Fatalf("the database's certificate could not be revoked: %v", err)
	}
	serials, keys, err := deploymentcrl.RevokedIdentities(f.authority, f.root)
	if err != nil {
		t.Fatal(err)
	}
	id := deploymentcrl.Fingerprint(f.dbCA)
	if !serials[id]["30"] || !serials[id]["31"] || !keys[id][keyOf(f.nodeKey)] {
		t.Fatalf("retired %v / %v, want both serials and the key under the database's authority", serials[id], keys[id])
	}
	if err := run(f.dir, "ready", "", 1, "", "", "", "", ""); err != nil {
		t.Fatalf("the lists are not ready after a retirement: %v", err)
	}
}

// 0.5.0 candidate re-review, P1: a place the revocation cannot read stops it, naming the place; nothing is revoked.
func TestARevocationThatCannotReadAPlaceRevokesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every place")
	}
	f := newRevocationFixture(t)
	f.issue(t, f.management, f.managementKey, f.nodeKey, 40, f.now.AddDate(1, 0, 0), filepath.Join(f.dir, "management.crt"))
	hidden := filepath.Join(f.dir, "certificates-before-renewal", "issued")
	f.issue(t, f.management, f.managementKey, f.nodeKey, 41, f.now.AddDate(1, 0, 1), filepath.Join(hidden, "node-b", "management.crt.x"))
	if err := os.Chmod(hidden, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hidden, 0o700) })
	err := run(f.dir, "revoke", filepath.Join(f.dir, "management.crt"), 1, "", "", "", "", "")
	if err == nil || !strings.Contains(err.Error(), hidden) {
		t.Fatalf("a revocation that could not read %s answered %v", hidden, err)
	}
	if got := f.revoked(t, f.management); len(got) != 0 {
		t.Fatalf("a revocation that could not read every place revoked %v", got)
	}
}

// 0.5.0 candidate re-review, P1: an issuance record that cannot be read stops the revocation; nothing is revoked.
func TestARevocationWithAnUnreadableRecordRevokesNothing(t *testing.T) {
	f := newRevocationFixture(t)
	f.issue(t, f.management, f.managementKey, f.nodeKey, 50, f.now.AddDate(1, 0, 0), filepath.Join(f.dir, "management.crt"))
	if err := os.MkdirAll(filepath.Join(f.authority, "issued"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.authority, "issued", ".issued-serials.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(f.dir, "revoke", filepath.Join(f.dir, "management.crt"), 1, "", "", "", "", ""); err == nil {
		t.Fatal("a revocation with an unreadable issuance record succeeded")
	}
	if got := f.revoked(t, f.management); len(got) != 0 {
		t.Fatalf("revoked %v with the record unread", got)
	}
}

// 0.5.0 candidate, third review: a revocation on an issuer whose ledger is missing stops, and writes no ledger in its
// place — one written now would hold this revocation and none of those before it.
func TestARevocationWithoutTheLedgerWritesNothing(t *testing.T) {
	f := newRevocationFixture(t)
	f.issue(t, f.management, f.managementKey, f.nodeKey, 60, f.now.AddDate(1, 0, 0), filepath.Join(f.dir, "management.crt"))
	f.issue(t, f.dbCA, f.dbCAKey, f.otherKey, 61, f.now.AddDate(1, 0, 0), filepath.Join(f.dir, "database-server.pem"))
	ledger := filepath.Join(f.authority, "deployment-crl-ledger.json")
	if err := os.Remove(ledger); err != nil {
		t.Fatal(err)
	}
	for _, cert := range []string{"management.crt", "database-server.pem"} {
		err := run(f.dir, "revoke", filepath.Join(f.dir, cert), 1, "", "", "", "", "")
		if !errors.Is(err, deploymentcrl.ErrLedgerMissing) {
			t.Fatalf("revoking %s without the ledger answered %v", cert, err)
		}
		if _, err := os.Stat(ledger); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("revoking %s wrote a ledger in place of the missing one", cert)
		}
	}
	if err := run(f.dir, "renew", "", 1, "", "", "", "", ""); !errors.Is(err, deploymentcrl.ErrLedgerMissing) {
		t.Fatalf("refreshing the lists without the ledger answered %v", err)
	}
}

// 0.5.0 candidate acceptance: the command runs from the deployment's image, where the directory is the container's,
// and the host does not resolve admin.<deployment>; the hint named both. It names the renewal container's restart,
// which looks at once with the control plane's name and door the container was made with.
func TestTheRevocationSaysHowToWithdrawNowFromWhereverItRan(t *testing.T) {
	f := newRevocationFixture(t)
	cert := f.issue(t, f.dbCA, f.dbCAKey, f.nodeKey, 40, f.now.AddDate(1, 0, 0), filepath.Join(f.dir, "database-server.pem"))
	plan := revocationPlan{issuer: f.dbCA, unlisted: true, revocations: []deploymentcrl.Revocation{{Issuer: f.dbCA, Certificate: cert, Reason: 1}},
		sources: map[string]string{"40": "database-server.pem"}, lastEnd: cert.NotAfter}
	var out strings.Builder
	reportRevocation(&out, "/deployment", plan)
	text := out.String()
	if !strings.Contains(text, "docker compose -p dsse --env-file deployment.env restart dsse-certificate-renewal") {
		t.Fatalf("the report does not say how to withdraw the key at once with the renewal container:\n%s", text)
	}
	for _, wrong := range []string{"admin.<deployment>", "-dir /deployment"} {
		if strings.Contains(text, wrong) {
			t.Fatalf("the report names %q, which does not work where the operator runs it:\n%s", wrong, text)
		}
	}
}
