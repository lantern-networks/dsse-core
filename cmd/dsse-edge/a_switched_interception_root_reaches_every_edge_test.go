package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/inspectioncrl"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// stagedCRLAuthorityForTest makes a second root and issuing authority for tenant_customer in the shape
// crlRouteFixture uses: the issuing certificate names its revocation lists, and the root's list is given.
func stagedCRLAuthorityForTest(t *testing.T, now time.Time) (rootPEM, issuingPEM, keyPEM string, rootCRL []byte) {
	t.Helper()
	root, rootKey := interceptionTestCA(t, "Offline Tenant Root 2", nil, nil, now)
	issuing, key := interceptionTestCA(t, "Tenant Issuing 2", root, rootKey, now)
	template := *issuing
	points, err := inspectioncrl.URLs([]string{"http://192.0.2.1:80", "http://192.0.2.2:80", "http://192.0.2.3:80"}, "tenant_customer", root)
	if err != nil {
		t.Fatal(err)
	}
	template.CRLDistributionPoints = points
	der, err := x509.CreateCertificate(rand.Reader, &template, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	issuing, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	rootCRL, err = inspectioncrl.Sign(root, rootKey, big.NewInt(1), nil, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return certPEMForTest(root), certPEMForTest(issuing), ecKeyPEMForTest(t, key), rootCRL
}

// Measured 2026-12-05: an authority staged at 15:00 and promoted at 17:11 could not be issued to any Edge until
// the CRL timer next ran, because its issuing list had been signed for five minutes at staging and nothing kept
// it fresh while it waited. Promotion must leave it issuable at once.
func TestAPromotedInterceptionAuthorityIsIssuableAtOnceAfterALongStaging(t *testing.T) {
	a, _, _, _, _, now, _ := crlRouteFixture(t)
	rootPEM, issuingPEM, keyPEM, rootCRL := stagedCRLAuthorityForTest(t, now)
	if _, err := a.Import("tenant_customer", rootPEM, issuingPEM, keyPEM, rootCRL); err != nil {
		t.Fatal(err)
	}
	if !a.IsStaged("tenant_customer") {
		t.Fatal("the second authority was not staged; the test would prove nothing about promotion")
	}
	later := now.Add(2 * time.Hour)
	a.now = func() time.Time { return later }
	// The timer ran while it was staged, as it does on a control plane: it keeps the authority in force fresh.
	if err := a.refreshIssuingCRLs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.IssueFor("tenant_customer", "edge-1", time.Hour); err != nil {
		t.Fatalf("the authority in force is not issuable before the switch: %v", err)
	}
	promoted, err := a.Promote("tenant_customer")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(promoted.IssuingCertPEM) != strings.TrimSpace(issuingPEM) {
		t.Fatal("the promoted row is not the staged authority")
	}
	mat, err := a.IssueFor("tenant_customer", "edge-1", time.Hour)
	if err != nil {
		t.Fatalf("an Edge asking right after the switch was refused the new authority's material: %v", err)
	}
	if !strings.Contains(mat.RootPEM, strings.TrimSpace(strings.Split(rootPEM, "\n")[1])) {
		t.Fatal("the material issued after the switch is not under the promoted root")
	}
}

// An answer that refuses material an organization has an authority for must not hand the Edge a generation to
// record, or the Edge is told "unchanged" from then on and never receives it. A refusal for an organization
// with nothing at that tier is complete and keeps its generation.
func TestAnAnswerMissingInterceptionMaterialCarriesNoGeneration(t *testing.T) {
	a, _, _, _, _, now, _ := crlRouteFixture(t)
	tr := newTenantTransportAuthority(nil, nil, time.Now) // tenant_customer is on the shared certificate
	// tenant_other has its own transport name and no interception authority: its interception refusal is the
	// ordinary one and must not withhold the generation.
	if _, err := tr.EnsureCA("tenant_other", "other.dsse.invalid"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerTenantTransportMaterialRoute(mux, tr, a, nil, "test-token", time.Hour, tenantca.NewTenantCARegistry(), true)
	type answer struct {
		Generation   uint64                       `json:"generation"`
		Unchanged    bool                         `json:"unchanged"`
		Interception []tenantInterceptionMaterial `json:"interception"`
		Refused      []string                     `json:"refused"`
	}
	ask := func(g uint64) answer {
		t.Helper()
		req := httptest.NewRequest("POST", "/tenant-edge-material", strings.NewReader(fmt.Sprintf(`{"known_generation":%d}`, g)))
		req.Header.Set("Authorization", "Bearer test-token")
		// An Edge's operator-issued certificate, which resolves to no organization: interception material is
		// delegated to a named Edge only.
		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "dsse-edge-fleet"}}
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf},
			VerifiedChains: [][]*x509.Certificate{{leaf}}}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
		}
		var out answer
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// The issuing list has run out (no timer ran for an hour), so this organization's material is refused.
	a.now = func() time.Time { return now.Add(time.Hour) }
	missing := ask(0)
	if len(missing.Interception) != 0 || !strings.Contains(strings.Join(missing.Refused, "\n"), "interception issuing CRL is unavailable") {
		t.Fatalf("the case did not refuse interception material: %+v", missing.Refused)
	}
	if missing.Generation != 0 {
		t.Fatalf("an answer missing this organization's interception material carried generation %d, which an Edge "+
			"records as holding everything", missing.Generation)
	}
	if err := a.refreshIssuingCRLs(context.Background()); err != nil {
		t.Fatal(err)
	}
	complete := ask(missing.Generation)
	if len(complete.Interception) != 1 || complete.Generation == 0 {
		t.Fatalf("after the list was signed the Edge did not get the material with a generation: %d material(s), "+
			"generation %d, refused %q", len(complete.Interception), complete.Generation, complete.Refused)
	}
	// Still refused at the transport tier (shared certificate), and that does not withhold the generation.
	if !strings.Contains(strings.Join(complete.Refused, "\n"), "no transport authority") {
		t.Fatalf("the control case lost its steady refusal: %+v", complete.Refused)
	}
	if !strings.Contains(strings.Join(complete.Refused, "\n"), "interception tenant_other") {
		t.Fatalf("the control organization was not asked about at the interception tier: %+v", complete.Refused)
	}
	if !ask(complete.Generation).Unchanged {
		t.Fatal("a complete answer's generation does not give the cheap answer back")
	}
}
