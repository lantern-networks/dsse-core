package deviceca

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// A certificate names the enrolment it is of in its serial number, so that the doors can refuse one of an enrolment
// a permission to enrol again ended. One that names none — issued before certificates did, or by another CA — is
// never read as naming one.
func TestACertificateNamesItsEnrolment(t *testing.T) {
	caCert, caKey := testCA(t)
	signer := NewSigner(caCert, caKey)
	subject := pkix.Name{CommonName: "laptop", Organization: []string{"acme"}}
	leafOf := func(certPEM []byte, err error) *x509.Certificate {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(certPEM)
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	seen := map[string]bool{}
	for _, generation := range []int{0, 1, 7, 1 << 20} {
		leaf := leafOf(signer.SignForEnrolment(testCSR(t, "laptop"), subject, time.Hour, generation))
		if got, named := EnrolmentGenerationOf(leaf); !named || got != generation {
			t.Fatalf("a certificate of enrolment %d names %d (named=%v)", generation, got, named)
		}
		if len(leaf.SerialNumber.Bytes()) > 20 || leaf.SerialNumber.Sign() <= 0 {
			t.Fatalf("serial number %x is not one a certificate may carry", leaf.SerialNumber)
		}
		if seen[leaf.SerialNumber.String()] {
			t.Fatal("two certificates were given one serial number")
		}
		seen[leaf.SerialNumber.String()] = true
		roots := x509.NewCertPool()
		roots.AddCert(caCert)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Fatalf("the certificate no longer chains to its CA: %v", err)
		}
	}
	// Two of one enrolment still differ.
	a := leafOf(signer.SignForEnrolment(testCSR(t, "laptop"), subject, time.Hour, 3))
	b := leafOf(signer.SignForEnrolment(testCSR(t, "laptop"), subject, time.Hour, 3))
	if a.SerialNumber.Cmp(b.SerialNumber) == 0 {
		t.Fatal("two certificates of one enrolment share a serial number")
	}
	// One that names none.
	if _, named := EnrolmentGenerationOf(leafOf(signer.Sign(testCSR(t, "laptop"), subject, time.Hour))); named {
		t.Fatal("a certificate signed without an enrolment is read as naming one")
	}
	for _, serial := range []*big.Int{nil, big.NewInt(0), big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), 127),
		new(big.Int).SetBytes(append([]byte{0x01, 'D', 'S', 'X'}, make([]byte, 16)...)), // twenty octets, another beginning
		new(big.Int).SetBytes(append([]byte{0x01, 'D', 'S', 'E'}, make([]byte, 15)...)), // the beginning, nineteen octets
	} {
		if g, named := EnrolmentGenerationOf(&x509.Certificate{SerialNumber: serial}); named {
			t.Fatalf("serial number %x is read as naming enrolment %d", serial, g)
		}
	}
	if _, named := EnrolmentGenerationOf(nil); named {
		t.Fatal("no certificate names an enrolment")
	}
	if _, err := signer.SignForEnrolment(testCSR(t, "laptop"), subject, time.Hour, -1); err == nil {
		t.Fatal("a certificate was signed for an enrolment that cannot be named")
	}
}
