package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enroll"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// expiredDeviceLeaf is a device certificate for cn under ca, valid from notBefore to notAfter.
func expiredDeviceLeaf(t *testing.T, ca testCA, cn string, notBefore, notAfter time.Time, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// A certificate the doors refuse after a restore (issued in the window, with a key the enrolment did not record)
// is refused on the recovery path too: waiting out its expiry must not be a way to a certificate the doors admit.
func TestTheRecoveryPathRefusesACertificateTheRestoredDeploymentCannotVouchFor(t *testing.T) {
	ca := makeTestCA(t, t.TempDir(), "device-ca", 43)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	backup := time.Now().Add(-6 * 24 * time.Hour).UTC()
	restored := backup.Add(4 * time.Hour)
	withRestoreWindows(t, []restoreWindow{{From: backup.Add(-restoreWindowBefore), Until: restored}})
	withRefusalsRecordedFresh(t)
	ledger := enrolledinventory.NewLedger()
	now := time.Now()
	stamp := now.UTC().Format(time.RFC3339)
	cfg := enrollRenewGraceConfig{Ledger: ledger, Window: 30 * 24 * time.Hour}
	expired := now.Add(-10 * time.Minute) // the test CA is valid from an hour ago

	recorded := newDeviceKey(t)
	if _, _, err := ledger.EnrollDeviceForTenantWithMachineAndKey("laptop", "tenant_a", "", "", stamp, "",
		enroll.DeviceKeySHA256(expiredDeviceLeaf(t, ca, "laptop", backup.Add(-72*time.Hour), expired, recorded))); err != nil {
		t.Fatal(err)
	}

	// Enrolled in the window with another key: the name is enrolled and enabled in the restored ledger.
	other := expiredDeviceLeaf(t, ca, "laptop", backup.Add(time.Hour), expired, newDeviceKey(t))
	if _, err := verifyRecoveringClient(other, nil, pool, cfg, now); err == nil || !strings.Contains(err.Error(), "cannot vouch") {
		t.Fatalf("the recovery path accepted a certificate issued in the restore window with another key: %v", err)
	}
	if got := refusedAtTheDoor.snapshot(); len(got) != 1 || got[0].Identity != "laptop" {
		t.Fatalf("the recovery path's refusal was recorded as %+v", got)
	}

	// A renewal in the window kept the recorded key: it recovers.
	renewed := expiredDeviceLeaf(t, ca, "laptop", backup.Add(time.Hour), expired, recorded)
	if id, err := verifyRecoveringClient(renewed, nil, pool, cfg, now); err != nil || id != "laptop" {
		t.Fatalf("a renewal that kept its key did not recover: %q %v", id, err)
	}
	// A certificate from before the backup recovers whatever its key.
	before := expiredDeviceLeaf(t, ca, "laptop", backup.Add(-72*time.Hour), expired, newDeviceKey(t))
	if _, err := verifyRecoveringClient(before, nil, pool, cfg, now); err != nil {
		t.Fatalf("a certificate from before the backup did not recover: %v", err)
	}
	// With no restore, nothing changes.
	withRestoreWindows(t, nil)
	if _, err := verifyRecoveringClient(other, nil, pool, cfg, now); err != nil {
		t.Fatalf("with no restore the recovery path refused: %v", err)
	}
}
