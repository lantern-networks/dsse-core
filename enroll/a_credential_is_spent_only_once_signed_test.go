package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lantern-networks/dsse-core/deviceca"
)

// What an assignment registers with ConsumeOnceSigned is spent only when there is a certificate to hand over: every
// refusal the issuer makes leaves it unspent, a failed spend sends no certificate and records nothing, and the
// spend comes before the record.
func TestACredentialIsSpentOnlyOnceTheCertificateIsSigned(t *testing.T) {
	signer, _ := newDeviceCASigner(t)
	_, csr, err := GenerateKeyAndCSR("laptop", "acme")
	if err != nil {
		t.Fatal(err)
	}
	body := func(csrText string) []byte {
		b, err := json.Marshal(Request{DeviceID: "laptop", CSRPEM: csrText})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	type run struct {
		spent, recorded int
		order           []string
	}
	issuerFor := func(r *run, signerFor func(string) *deviceca.Signer, spend error) Issuer {
		return Issuer{
			Signer:    signer,
			SignerFor: signerFor,
			AssignContext: func(ctx context.Context, req Request) (string, string, string, bool) {
				ConsumeOnceSigned(ctx, func(context.Context) error {
					r.spent++
					r.order = append(r.order, "spend")
					return spend
				})
				return "acme", "", "", true
			},
			RecordWithMachineContext: func(context.Context, string, string, string, string) error {
				r.recorded++
				r.order = append(r.order, "record")
				return nil
			},
		}
	}
	post := func(iss Issuer, b []byte) (int, Response) {
		w := httptest.NewRecorder()
		iss.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/enroll", bytes.NewReader(b)))
		var resp Response
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		return w.Code, resp
	}
	noAuthority := func(string) *deviceca.Signer { return nil }

	for name, c := range map[string]struct {
		signerFor func(string) *deviceca.Signer
		signer    *deviceca.Signer
		csr       string
		want      int
	}{
		"no authority for the organization": {signerFor: noAuthority, signer: signer, csr: string(csr), want: http.StatusForbidden},
		"no authority at all":               {signer: nil, csr: string(csr), want: http.StatusServiceUnavailable},
		"a request that cannot be signed":   {signer: signer, csr: "not a request", want: http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			r := &run{}
			iss := issuerFor(r, c.signerFor, nil)
			iss.Signer = c.signer
			code, resp := post(iss, body(c.csr))
			if code != c.want || resp.CertPEM != "" {
				t.Fatalf("status %d (want %d), cert %d bytes", code, c.want, len(resp.CertPEM))
			}
			if r.spent != 0 || r.recorded != 0 {
				t.Fatalf("a refusal before issuing spent the credential %d time(s) and recorded %d", r.spent, r.recorded)
			}
		})
	}

	t.Run("a spend that fails sends nothing", func(t *testing.T) {
		r := &run{}
		code, resp := post(issuerFor(r, nil, Refusal{Reason: "invalid or missing eligibility token"}), body(string(csr)))
		if code != http.StatusForbidden || resp.CertPEM != "" || resp.Error != "invalid or missing eligibility token" {
			t.Fatalf("status %d, cert %d bytes, error %q", code, len(resp.CertPEM), resp.Error)
		}
		if r.recorded != 0 {
			t.Fatal("an enrolment whose credential could not be spent was recorded")
		}
	})

	t.Run("a spend that fails without a reason for the caller says only not eligible", func(t *testing.T) {
		r := &run{}
		code, resp := post(issuerFor(r, nil, errors.New("the token store said why")), body(string(csr)))
		if code != http.StatusForbidden || resp.Error != "not eligible" {
			t.Fatalf("status %d, error %q", code, resp.Error)
		}
	})

	t.Run("the spend comes before the record", func(t *testing.T) {
		r := &run{}
		code, resp := post(issuerFor(r, nil, nil), body(string(csr)))
		if code != http.StatusOK || resp.CertPEM == "" {
			t.Fatalf("status %d, error %q", code, resp.Error)
		}
		if len(r.order) != 2 || r.order[0] != "spend" || r.order[1] != "record" {
			t.Fatalf("order %v, want [spend record]", r.order)
		}
	})
}
