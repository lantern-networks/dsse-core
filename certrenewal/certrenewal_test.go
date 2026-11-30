package certrenewal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func authorityForTest(t *testing.T, name string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

func leafForTest(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, issued time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{Organization: []string{"Lab"}, CommonName: "management"},
		NotBefore: issued.Add(-time.Hour), NotAfter: issued.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames: []string{"admin.lab.example", "agents.lab.example"}, IPAddresses: []net.IP{net.ParseIP("10.77.0.10")},
		CRLDistributionPoints: []string{"http://crl.lab.example/management.crl"}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert
}

// The renewal of a certificate is the same key, subject, names, purposes and distribution points, signed by the
// same authority with a later expiry — and it is what a node takes up in its place.
func TestARenewalIsTheSameCertificateLater(t *testing.T) {
	ca, caKey := authorityForTest(t, "Management CA")
	issued := time.Now().AddDate(0, -9, 0)
	current := leafForTest(t, ca, caKey, issued)
	now := time.Now()
	if !Due(current, now) {
		t.Fatal("a certificate with three months of its year left is not due")
	}
	if Due(current, issued.AddDate(0, 6, 0)) {
		t.Fatal("a certificate with half its year left is due")
	}
	renewed, err := Resign(current, ca, caKey, now)
	if err != nil {
		t.Fatal(err)
	}
	if PublicKeySHA256(renewed) != PublicKeySHA256(current) || renewed.SerialNumber.Cmp(current.SerialNumber) == 0 {
		t.Fatal("the renewal is not the same key under a new serial")
	}
	if d := renewed.NotAfter.Sub(now) - current.NotAfter.Sub(current.NotBefore); !renewed.NotAfter.After(current.NotAfter) || d > time.Second || d < -time.Second {
		t.Fatalf("the renewal's validity %s..%s", renewed.NotBefore, renewed.NotAfter)
	}
	// Renewed the moment it was issued (a forced renewal, -renew-certificates-now), it still ends later.
	fresh := leafForTest(t, ca, caKey, now)
	again, err := Resign(fresh, ca, caKey, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !again.NotAfter.After(fresh.NotAfter) {
		t.Fatalf("a renewal at once ends %s, not after the original's %s", again.NotAfter, fresh.NotAfter)
	}
	if len(renewed.CRLDistributionPoints) != 1 || renewed.CRLDistributionPoints[0] != current.CRLDistributionPoints[0] {
		t.Fatal("the renewal lost its distribution point")
	}
	if err := Adoptable(current, renewed, ca, now); err != nil {
		t.Fatalf("the renewal cannot be taken up: %v", err)
	}
}

// Renewal extends only what the authority issued, and a node takes up nothing that is not its own certificate
// later.
func TestRenewalExtendsNothingElse(t *testing.T) {
	ca, caKey := authorityForTest(t, "Management CA")
	other, otherKey := authorityForTest(t, "Another CA")
	now := time.Now()
	current := leafForTest(t, ca, caKey, now.AddDate(0, -9, 0))
	if _, err := Resign(current, other, otherKey, now); err == nil {
		t.Fatal("another authority renewed a certificate it did not issue")
	}
	renewed, err := Resign(current, ca, caKey, now)
	if err != nil {
		t.Fatal(err)
	}
	anotherKey := leafForTest(t, ca, caKey, now)
	elsewhere := leafForTest(t, other, otherKey, now)
	elsewhereRenewed, _ := Resign(elsewhere, other, otherKey, now)
	older, _ := Resign(current, ca, caKey, now.AddDate(0, -6, 0))
	for name, c := range map[string]struct {
		current, renewed *x509.Certificate
	}{
		"another key":        {current, anotherKey},
		"another authority":  {current, elsewhereRenewed},
		"not lasting longer": {renewed, current},
		"an earlier renewal": {renewed, older},
	} {
		if err := Adoptable(c.current, c.renewed, ca, now); err == nil {
			t.Errorf("%s was taken up", name)
		}
	}
	notYet, _ := Resign(current, ca, caKey, now.Add(48*time.Hour))
	if err := Adoptable(current, notYet, ca, now); err == nil {
		t.Error("a renewal not valid yet was taken up")
	}
}

// B4 (2026-11-21): a certificate is late for renewal a week after it fell due (a twelfth of its life when shorter),
// and not before.
func TestARenewalIsLateAWeekAfterItFellDue(t *testing.T) {
	start := time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)
	year := &x509.Certificate{NotBefore: start, NotAfter: start.Add(365 * 24 * time.Hour)}
	due := year.NotAfter.Add(-year.NotAfter.Sub(year.NotBefore) / 3)
	if Overdue(year, due.Add(6*24*time.Hour)) {
		t.Fatal("late six days after falling due")
	}
	if !Overdue(year, due.Add(8*24*time.Hour)) {
		t.Fatal("not late eight days after falling due")
	}
	hour := &x509.Certificate{NotBefore: start, NotAfter: start.Add(time.Hour)}
	if !Overdue(hour, start.Add(46*time.Minute)) || Overdue(hour, start.Add(44*time.Minute)) {
		t.Fatal("a short certificate's grace is not a twelfth of its life")
	}
	if Overdue(nil, start) {
		t.Fatal("no certificate is late")
	}
}
