package enroll

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lantern-networks/dsse-core/deviceca"
)

// The certificate an enrolment issues names which enrolment of the name it is of, when the issuer is told: the doors
// refuse one that a later permission to enrol again ended. An issuer that is not told signs as it did.
func TestAnEnrolmentNamesItselfInItsCertificate(t *testing.T) {
	signer, _ := newDeviceCASigner(t)
	_, csr, err := GenerateKeyAndCSR("laptop", "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(Request{DeviceID: "laptop", Tenant: "tenant-a", CSRPEM: string(csr)})
	if err != nil {
		t.Fatal(err)
	}
	issue := func(issuer Issuer) *x509.Certificate {
		t.Helper()
		w := httptest.NewRecorder()
		issuer.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/enroll", bytes.NewReader(body)))
		var answer Response
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &answer) != nil {
			t.Fatalf("enrolment: HTTP %d %s", w.Code, w.Body)
		}
		block, _ := pem.Decode([]byte(answer.CertPEM))
		if block == nil {
			t.Fatal("no certificate was issued")
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	issuer := Issuer{Signer: signer,
		Assign: func(Request) (string, string, string, bool) { return "tenant-a", "", "", true },
		Record: func(string, string, string) error { return nil }}
	if _, named := deviceca.EnrolmentGenerationOf(issue(issuer)); named {
		t.Fatal("an issuer that was told no enrolment named one")
	}
	asked := ""
	issuer.GenerationFor = func(_ context.Context, device, tenant string) (int, bool) {
		asked = device + " of " + tenant
		return 2, true
	}
	if generation, named := deviceca.EnrolmentGenerationOf(issue(issuer)); !named || generation != 2 || asked != "laptop of tenant-a" {
		t.Fatalf("the certificate names enrolment %d (named=%v), asked for %q", generation, named, asked)
	}
}
