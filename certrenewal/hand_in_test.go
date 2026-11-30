package certrenewal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"testing"
	"time"
)

func rootForTest(t *testing.T, key crypto.Signer, ca bool) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(10, 0, 0), IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A hand-in signed by the deployment's root is accepted against it; a changed body, another key, an authority that
// is not one, or no signature at all is not. Both key types a root may have sign and verify.
func TestAHandInIsCheckedAgainstTheRootThatSignedIt(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	body := []byte(`{"renewals":["a"],"withdrawn":["b"]}`)
	for name, key := range map[string]crypto.Signer{"ecdsa": ecKey, "rsa": rsaKey} {
		t.Run(name, func(t *testing.T) {
			root := rootForTest(t, key, true)
			sig, err := SignHandIn(root, key, body)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyHandIn([]*x509.Certificate{root}, body, sig); err != nil {
				t.Fatalf("the root's own hand-in: %v", err)
			}
			if VerifyHandIn([]*x509.Certificate{root}, []byte(`{"renewals":["a"]}`), sig) == nil {
				t.Fatal("a changed body passed under the signature of the original")
			}
			if VerifyHandIn([]*x509.Certificate{rootForTest(t, otherKey, true)}, body, sig) == nil {
				t.Fatal("another root accepted the hand-in")
			}
			if VerifyHandIn([]*x509.Certificate{root}, body, "") == nil || VerifyHandIn([]*x509.Certificate{root}, body, "%%%") == nil {
				t.Fatal("no signature, or one that is not base64, passed")
			}
			// A signature over the body alone — without the hand-in's domain — is not a hand-in's.
			plain, _ := key.Sign(rand.Reader, digestForTest(body), crypto.SHA256)
			if VerifyHandIn([]*x509.Certificate{root}, body, encodeForTest(plain)) == nil {
				t.Fatal("a signature made for something else passed as a hand-in")
			}
		})
	}
	// A certificate that is no authority does not count, even with the right key.
	leaf := rootForTest(t, ecKey, false)
	sig, err := SignHandIn(leaf, ecKey, body)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyHandIn([]*x509.Certificate{leaf}, body, sig) == nil {
		t.Fatal("a certificate that is no authority accepted a hand-in")
	}
	if VerifyHandIn(nil, body, sig) == nil {
		t.Fatal("a hand-in passed with no root to check it against")
	}
	// The signer must be the root's key.
	if _, err := SignHandIn(rootForTest(t, ecKey, true), otherKey, body); err == nil {
		t.Fatal("a key that is not the root's signed a hand-in")
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := SignHandIn(rootForTest(t, edKey, true), edKey, body); err == nil {
		t.Fatal("a root key of a kind the control plane cannot check signed a hand-in")
	}
}

func digestForTest(body []byte) []byte {
	sum := sha256.Sum256(body)
	return sum[:]
}

func encodeForTest(sig []byte) string { return base64.StdEncoding.EncodeToString(sig) }
