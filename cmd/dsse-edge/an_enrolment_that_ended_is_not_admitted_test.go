package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/deviceca"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// A device is lost and an administrator removes it: every door refuses its certificate, which is good for weeks
// yet. Its replacement is to have the same name, so the administrator permits the name to enrol again. From that
// moment the lost device's certificate passed every door again — the doors admitted on the name — and went on
// passing after the replacement enrolled, and POST /enroll/renew signed it a new certificate when it asked. A
// certificate names the enrolment it is of, and one of an enrolment a later permission ended is admitted by no
// door, carries no more flows on a connection already open, and is not renewed. The replacement's certificate is
// admitted, on an Edge that has not heard of its enrolment as well.
//
// ★ THE CERTIFICATE HERE IS ISSUED TEN SECONDS BEFORE THE PERMISSION. The first form of the check went by the
// certificate's date, and a certificate is dated a minute before it is issued: one issued or renewed in the half
// minute before the permission passed, and could then be renewed for good.
func TestTheCertificateOfARemovedDeviceDoesNotComeBackWithItsName(t *testing.T) {
	const tenant = "tenant_a"
	dir := t.TempDir()
	ca := makeTestCA(t, dir, "device-ca", 71)
	reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{tenant: ca.pemPath}))
	if err != nil {
		t.Fatal(err)
	}
	signer := deviceca.NewSigner(ca.cert, ca.key)
	now := time.Now().UTC()
	stamp := func(at time.Time) string { return at.Format(time.RFC3339) }
	ledger := enrolledinventory.NewLedger()
	for _, id := range []string{"lost-pc", "other-pc", "legacy-pc"} {
		if _, _, err := ledger.EnrollForTenantAs(id, tenant, "", "enrolled with a token", stamp(now.Add(-time.Minute)), "", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	csrFor := func(id string) []byte {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: id}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})
	}
	stateOf := func(certPEM []byte) tls.ConnectionState {
		t.Helper()
		block, _ := pem.Decode(certPEM)
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca.cert}}}
	}
	// issued signs a certificate now, as an enrolment into the name's present count of permissions does.
	issued := func(id string, generation int) tls.ConnectionState {
		t.Helper()
		certPEM, err := signer.SignForEnrolment(csrFor(id), pkix.Name{CommonName: id, Organization: []string{tenant}}, time.Hour, generation)
		if err != nil {
			t.Fatal(err)
		}
		return stateOf(certPEM)
	}
	lost := issued("lost-pc", 0)
	other := issued("other-pc", 0)

	withRefusalsRecordedFresh(t)
	oldDoor, oldRefused := agentDoorAdmission, agentIdentityRefused
	t.Cleanup(func() { agentDoorAdmission, agentIdentityRefused = oldDoor, oldRefused })
	setAgentDoorAdmission(reg, ledger, nil)
	transport, err := buildSecureTransportTLSConfig(secureTransportConfig{ListenAddr: "127.0.0.1:0", LabAutoCert: true,
		LabMode: true, RequireEnrolledIdentity: true, EnrolledLedger: ledger, TenantCARegistry: reg})
	if err != nil || transport.VerifyConnection == nil {
		t.Fatalf("the transport door has no check: %v", err)
	}
	doors := map[string]func(tls.ConnectionState) error{"the agent door": agentDoorAdmission, "the transport door": transport.VerifyConnection}
	admitted := func(when string, cs tls.ConnectionState, want bool) {
		t.Helper()
		for name, door := range doors {
			if err := door(cs); (err == nil) != want {
				t.Errorf("%s, %s: admitted=%v, want %v (%v)", when, name, err == nil, want, err)
			}
		}
	}
	admitted("while the device is enrolled", lost, true)

	// Removed five seconds after its certificate was issued, and the name permitted to enrol again five later.
	if _, err := ledger.RemoveChecked("lost-pc", stamp(now.Add(5*time.Second))); err != nil {
		t.Fatal(err)
	}
	admitted("removed", lost, false)
	if _, _, err := ledger.AllowReenrolment("lost-pc", tenant, stamp(now.Add(10*time.Second))); err != nil {
		t.Fatal(err)
	}
	admitted("permitted to enrol again, the certificate of the enrolment before", lost, false)
	// The replacement, on an Edge that has not heard of its enrolment yet.
	replacement := issued("lost-pc", 1)
	admitted("the replacement's certificate, before this Edge hears of its enrolment", replacement, true)
	if _, _, err := ledger.EnrollForTenantAs("lost-pc", tenant, "", "enrolled with a token", stamp(now.Add(time.Minute)), "", "", ""); err != nil {
		t.Fatal(err)
	}
	admitted("the replacement's certificate, enrolled", replacement, true)
	admitted("the certificate of the enrolment before, after the replacement enrolled", lost, false)
	admitted("a device that was never permitted to enrol again", other, true)

	// Neither is it renewed, into a certificate of the enrolment that followed or of any.
	previous := tenantDeviceIdentity
	t.Cleanup(func() { tenantDeviceIdentity = previous })
	tenantDeviceIdentity = &tenantDeviceSigners{}
	renew := func(id string, cs tls.ConnectionState) (int, tls.ConnectionState) {
		t.Helper()
		mux := http.NewServeMux()
		registerEnrollRenewEndpointWithIdentity(mux, signer, ledger, tenant, time.Hour,
			func(*http.Request) (string, bool) { return id, true }, nil)
		body, _ := json.Marshal(map[string]string{"csr_pem": string(csrFor(id))})
		r := httptest.NewRequest(http.MethodPost, "/enroll/renew", bytes.NewReader(body))
		r.TLS = &cs
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		var answer renewResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &answer) != nil || answer.CertPEM == "" {
			return rec.Code, tls.ConnectionState{}
		}
		return rec.Code, stateOf([]byte(answer.CertPEM))
	}
	if code, _ := renew("lost-pc", lost); code != http.StatusForbidden {
		t.Errorf("the certificate of the enrolment before was renewed: HTTP %d", code)
	}
	code, renewed := renew("lost-pc", replacement)
	if code != http.StatusOK {
		t.Fatalf("the replacement could not renew: HTTP %d", code)
	}
	if generation, named := deviceca.EnrolmentGenerationOf(renewed.PeerCertificates[0]); !named || generation != 1 {
		t.Errorf("the replacement's renewed certificate names enrolment %d (named=%v), want 1", generation, named)
	}
	admitted("the replacement's certificate, renewed", renewed, true)

	// A certificate issued before certificates named their enrolment is judged by its date, and its renewal names
	// the enrolment in force.
	legacy := func(id string, dated time.Time) tls.ConnectionState {
		leaf, chains := deviceLeafFrom(t, ca, id, dated, nil)
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}
	}
	old := legacy("legacy-pc", now.Add(-240*time.Hour))
	admitted("a certificate that names no enrolment, of a device never permitted to enrol again", old, true)
	code, renewed = renew("legacy-pc", old)
	if code != http.StatusOK {
		t.Fatalf("a certificate that names no enrolment could not renew: HTTP %d", code)
	}
	if generation, named := deviceca.EnrolmentGenerationOf(renewed.PeerCertificates[0]); !named || generation != 0 {
		t.Errorf("its renewal names enrolment %d (named=%v), want 0", generation, named)
	}
	if _, err := ledger.RemoveChecked("legacy-pc", stamp(now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ledger.AllowReenrolment("legacy-pc", tenant, stamp(now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	admitted("a certificate that names no enrolment, dated before the permission", old, false)
	admitted("the renewal of it, which names the enrolment the permission ended", renewed, false)
	admitted("a certificate that names no enrolment, dated after the permission", legacy("legacy-pc", now.Add(-10*time.Minute)), true)

	// The recovery path, a connection already open and a first enrolment ask the same question.
	for file, call := range map[string]string{
		"enroll_renew_grace_listener.go": `refuseAnEnrolmentThatEnded("enroll_renew_grace", leaf, chains, identity, cfg.Ledger)`,
		"main.go":                        `ofAnEnrolmentThatEnded(r.TLS.PeerCertificates[0], transportDeviceID, config.EnrolledLedger)`,
		"enroll_endpoint.go":             `GenerationFor: func(_ context.Context, deviceID, _ string) (int, bool) {`,
	} {
		if src, err := os.ReadFile(file); err != nil || !strings.Contains(string(src), call) {
			t.Errorf("%s does not ask, or say, which enrolment a certificate is of (%v)", file, err)
		}
	}
	if got := refusedAtTheDoor.snapshot(); len(got) == 0 {
		t.Error("the refusals were not recorded for the administrator")
	}
}
