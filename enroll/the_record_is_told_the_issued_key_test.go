package enroll

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The record of an enrolment is told the key of the certificate it issued (2026-12-05: a restored deployment could
// not tell its own device's certificate from one issued to another machine under the same name).
func TestTheRecordIsToldTheKeyOfTheCertificateItIssued(t *testing.T) {
	signer, caPin := newDeviceCASigner(t)
	recorded := ""
	iss := Issuer{
		Signer: signer,
		AssignContext: func(ctx context.Context, req Request) (string, string, string, bool) {
			return "acme", "", "", true
		},
		RecordWithMachineContext: func(ctx context.Context, deviceID, tenant, group, machineRef string) error {
			recorded = IssuedDeviceKeySHA256(ctx)
			return nil
		},
	}
	srv := httptest.NewServer(iss.Handler())
	defer srv.Close()
	res, err := Run(context.Background(), srv.URL, "laptop", "acme", caPin, Eligibility{Mode: "token", Token: "t"}, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(res.CertPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if want := DeviceKeySHA256(cert); recorded == "" || recorded != want {
		t.Fatalf("the record was told %q, the certificate issued has key %q", recorded, want)
	}
	if IssuedDeviceKeySHA256(context.Background()) != "" {
		t.Fatal("a context of no enrolment has a key")
	}
}
