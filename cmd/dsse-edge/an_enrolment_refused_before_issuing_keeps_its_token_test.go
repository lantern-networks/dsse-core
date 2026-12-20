package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/deviceca"
	"github.com/lantern-networks/dsse-core/enroll"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/enrolltoken"
)

// An enrolment the deployment refuses before it has issued anything must leave the administrator's one-time
// token as it was. The token used to be spent as soon as eligibility said yes, and the refusals that came after —
// the authority for that organization could not sign, the request could not be signed — turned a machine away
// with its approval already gone. The next attempt with the same token was then refused as "invalid or missing
// eligibility token", which names the wrong problem.

// enrolmentCAForTest is a device-identity CA: its certificate and the key that signs under it.
func enrolmentCAForTest(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test device CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}
	return caCert, key
}

// aSigningServiceThatDoesNotAnswer is a CA key held somewhere that is not answering — the shape of an HSM
// sidecar that is down. It names the right public key and signs nothing.
type aSigningServiceThatDoesNotAnswer struct{ public crypto.PublicKey }

func (k aSigningServiceThatDoesNotAnswer) Public() crypto.PublicKey { return k.public }
func (k aSigningServiceThatDoesNotAnswer) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("the signing service did not answer")
}

func enrolmentMuxForTokenTests(signer *deviceca.Signer, ledger *enrolledinventory.Ledger, tokens *enrolltoken.Store) *http.ServeMux {
	mux := http.NewServeMux()
	registerEnrollEndpointWithIdP(mux, signer, ledger, tokens, nil,
		"", "tenant_test", "default", time.Hour, nil, nil, nil, nil, nil)
	return mux
}

func enrolWithCSRText(t *testing.T, mux *http.ServeMux, deviceID, csr, secret string) (int, enroll.Response) {
	t.Helper()
	body, err := json.Marshal(enroll.Request{DeviceID: deviceID, CSRPEM: csr,
		Eligibility: enroll.Eligibility{Mode: "token", Token: secret}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/enroll", bytes.NewReader(body)))
	var resp enroll.Response
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec.Code, resp
}

func TestAnEnrolmentTheAuthorityCannotSignKeepsItsToken(t *testing.T) {
	caCert, caKey := enrolmentCAForTest(t)
	ledger, tokens := enrolledinventory.NewLedger(), enrolltoken.NewStore()
	secret := mintOneTimeToken(t, tokens)

	down := enrolmentMuxForTokenTests(deviceca.NewSigner(caCert, aSigningServiceThatDoesNotAnswer{public: caKey.Public()}), ledger, tokens)
	code, resp := enrolPost(t, down, "laptop-01", secret)
	if code == http.StatusOK || resp.CertPEM != "" {
		t.Fatalf("an authority that cannot sign issued something: code=%d", code)
	}
	if n := tokens.Outstanding("tenant_test", time.Now().UTC()); n != 1 {
		t.Fatalf("an enrolment refused before anything was issued spent the token: %d outstanding, want 1", n)
	}
	if ledger.IsAdmitted("laptop-01") {
		t.Fatal("a device nothing was issued to is in the ledger")
	}

	// The signing service answers again, and the machine enrols with the token it already holds.
	up := enrolmentMuxForTokenTests(deviceca.NewSigner(caCert, caKey), ledger, tokens)
	if code, resp := enrolPost(t, up, "laptop-01", secret); code != http.StatusOK || resp.CertPEM == "" {
		t.Fatalf("the kept token did not enrol once the authority could sign: code=%d err=%q", code, resp.Error)
	}
	if n := tokens.Outstanding("tenant_test", time.Now().UTC()); n != 0 {
		t.Fatalf("the enrolment that was issued did not spend the token: %d outstanding", n)
	}
}

func TestAnEnrolmentWhoseRequestCannotBeSignedKeepsItsToken(t *testing.T) {
	caCert, caKey := enrolmentCAForTest(t)
	ledger, tokens := enrolledinventory.NewLedger(), enrolltoken.NewStore()
	secret := mintOneTimeToken(t, tokens)
	mux := enrolmentMuxForTokenTests(deviceca.NewSigner(caCert, caKey), ledger, tokens)

	code, resp := enrolWithCSRText(t, mux, "laptop-02", "-----BEGIN CERTIFICATE REQUEST-----\nbm90IGEgcmVxdWVzdA==\n-----END CERTIFICATE REQUEST-----\n", secret)
	if code != http.StatusBadRequest || resp.CertPEM != "" {
		t.Fatalf("a request that cannot be signed: code=%d err=%q", code, resp.Error)
	}
	if n := tokens.Outstanding("tenant_test", time.Now().UTC()); n != 1 {
		t.Fatalf("a request that could not be signed spent the token: %d outstanding, want 1", n)
	}
	if code, resp := enrolPost(t, mux, "laptop-02", secret); code != http.StatusOK || resp.CertPEM == "" {
		t.Fatalf("the kept token did not enrol with a request that can be signed: code=%d err=%q", code, resp.Error)
	}
}

// The token is spent after signing now, so the spend is what decides between copies of one installer
// configuration enrolling at the same moment: exactly one machine is issued a certificate and recorded.
func TestOneTokenUsedByManyMachinesAtOnceEnrolsExactlyOne(t *testing.T) {
	caCert, caKey := enrolmentCAForTest(t)
	ledger, tokens := enrolledinventory.NewLedger(), enrolltoken.NewStore()
	secret := mintOneTimeToken(t, tokens)
	mux := enrolmentMuxForTokenTests(deviceca.NewSigner(caCert, caKey), ledger, tokens)

	const machines = 16
	type outcome struct {
		code int
		cert bool
	}
	// Each machine's request is built before the start, so the goroutines only send.
	bodies := make([][]byte, machines)
	for i := range bodies {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("device key: %v", err)
		}
		id := fmt.Sprintf("copied-%02d", i)
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: id}}, key)
		if err != nil {
			t.Fatalf("csr: %v", err)
		}
		bodies[i], _ = json.Marshal(enroll.Request{DeviceID: id,
			CSRPEM:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
			Eligibility: enroll.Eligibility{Mode: "token", Token: secret}})
	}
	start := make(chan struct{})
	results := make(chan outcome, machines)
	var wg sync.WaitGroup
	for i := 0; i < machines; i++ {
		wg.Add(1)
		go func(body []byte) {
			defer wg.Done()
			<-start
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/enroll", bytes.NewReader(body)))
			var resp enroll.Response
			_ = json.Unmarshal(rec.Body.Bytes(), &resp)
			results <- outcome{code: rec.Code, cert: resp.CertPEM != ""}
		}(bodies[i])
	}
	close(start)
	wg.Wait()
	close(results)

	issued := 0
	for r := range results {
		if r.code == http.StatusOK && r.cert {
			issued++
			continue
		}
		if r.cert {
			t.Fatalf("a refused enrolment carried a certificate (code=%d)", r.code)
		}
	}
	if issued != 1 {
		t.Fatalf("%d machines were issued a certificate with one token, want 1", issued)
	}
	admitted := 0
	for i := 0; i < machines; i++ {
		if ledger.IsAdmitted(fmt.Sprintf("copied-%02d", i)) {
			admitted++
		}
	}
	if admitted != 1 {
		t.Fatalf("%d machines are in the ledger with one token, want 1", admitted)
	}
	if n := tokens.Outstanding("tenant_test", time.Now().UTC()); n != 0 {
		t.Fatalf("the token is still outstanding after it enrolled a machine: %d", n)
	}
}
