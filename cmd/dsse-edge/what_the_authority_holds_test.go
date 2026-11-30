package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/delegatedgrant"
	"github.com/lantern-networks/dsse-core/grantstore"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// Eighteenth review of 2026-11-20: only the control plane's whole set says what it holds; an answer speaks for the
// epoch its request was made in, and only until the next whole set (what_the_authority_holds.go).
func TestAnAnswerSpeaksForItsEpochOnly(t *testing.T) {
	v := newAuthorityView()
	one, two := [32]byte{1}, [32]byte{2}
	v.HoldsExactly(map[string][32]byte{"a": one})
	asked := v.Epoch()
	v.Answered(asked, "b", one)
	if !v.Holds("a", one) || !v.Holds("b", one) || v.Holds("a", two) {
		t.Fatal("the whole set, or this epoch's answer, is not held")
	}
	late := v.Epoch()
	v.HoldsExactly(map[string][32]byte{"a": one}) // a new whole set, without b
	if v.Holds("b", one) {
		t.Fatal("an answer from before the last whole set still speaks")
	}
	v.Answered(late, "c", one) // asked before the last whole set, answered after it
	if v.Holds("c", one) {
		t.Fatal("an answer to a request made before the last whole set was recorded")
	}
}

// Eighteenth review of 2026-11-20, P2-12: a report's success from the control plane that led before a failover arrived
// after the new one's whole set had been applied, and was added to the new one's record; the new one, missing the
// grant, was not sent it. The success speaks for the epoch the report was made in: it is not recorded, and the grant
// is sent again.
func TestALateSuccessFromTheControlPlaneThatLedBeforeIsSentAgain(t *testing.T) {
	grantsTheAuthorityHolds.HoldsExactly(nil)
	t.Cleanup(func() { grantsTheAuthorityHolds.HoldsExactly(nil) })
	now := time.Now().UTC()
	store := grantstore.NewStore()
	mine := accessIngestGrant("mine", now)
	mine.TenantID = "acme"
	mintedHere(mine)
	if _, err := store.Mint(mine, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	received := 0
	failover := true
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received++
		if failover {
			// While the report is in flight, leadership moves and the new control plane's whole set — without the
			// grant — is applied here; then the old one answers.
			failover = false
			theAuthorityHoldsExactly(nil)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer cp.Close()
	reporter := &grantCPReporter{url: cp.URL + "/grant-report", client: cp.Client(), grants: func() *grantstore.Store { return store }}
	reporter.report(context.Background())
	reporter.report(context.Background())
	if received != 2 {
		t.Fatalf("the grant the new control plane does not hold was not sent again: %d report(s)", received)
	}
	// Answered in this epoch, it is not sent a third time.
	reporter.report(context.Background())
	if received != 2 {
		t.Fatalf("a grant the control plane answered for in this epoch was sent again: %d report(s)", received)
	}
}

// Eighteenth review of 2026-11-20, P1-4: a revocation the control plane took was recorded as taken for good, and a
// control plane restored from before it — its whole set showing the delegated grant active — was never told again.
func TestARevocationIsSentAgainToAControlPlaneThatDoesNotShowIt(t *testing.T) {
	delegatedRevocationsTheAuthorityHolds.HoldsExactly(nil)
	t.Cleanup(func() { delegatedRevocationsTheAuthorityHolds.HoldsExactly(nil) })
	local := delegatedgrant.NewStore(0)
	grant := delegatedFixture("acme", "delegation-1")
	if _, err := local.Upsert(grant); err != nil {
		t.Fatal(err)
	}
	if _, err := local.RevokeForTenantContext(context.Background(), "acme", "delegation-1", "requested", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	received := 0
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received++
		var body delegatedRevocationReport
		_ = json.NewDecoder(r.Body).Decode(&body)
		writeJSON(w, http.StatusOK, map[string]string{"tenant_id": body.TenantID, "grant_id": body.GrantID, "status": "revoked"})
	}))
	defer cp.Close()
	reporter := &delegatedRevocationReporter{url: cp.URL + "/delegated-grant-revocations", client: cp.Client()}
	reporter.reconcileOnce(context.Background(), local)
	reporter.reconcileOnce(context.Background(), local)
	if received != 1 {
		t.Fatalf("the revocation was not sent once: %d", received)
	}
	// The control plane is restored from before the revocation: its whole set shows the grant active.
	theAuthorityHoldsTheseDelegatedGrants([]model.DelegatedAccessGrant{grant})
	reporter.reconcileOnce(context.Background(), local)
	if received != 2 {
		t.Fatalf("the restored control plane was not told the revocation again: %d", received)
	}
	// A whole set that shows it revoked is what holds it; nothing more is sent.
	revoked := grant
	revoked.Status = "revoked"
	theAuthorityHoldsTheseDelegatedGrants([]model.DelegatedAccessGrant{revoked})
	reporter.reconcileOnce(context.Background(), local)
	if received != 2 {
		t.Fatalf("a revocation the control plane's whole set shows was sent again: %d", received)
	}
}

// Eighteenth review of 2026-11-20, P1-3: an Edge applying an erasure order left the organization's authentication
// grants in the store it reports from — the erasure was not given it — and then reported them as grants the control
// plane had lost; the control plane recorded them again. The Edge's erasure takes them and counts them, and the control
// plane takes no report for an organization that is deleted or erased.
func TestAnErasedOrganizationsGrantsDoNotComeBack(t *testing.T) {
	now := time.Now().UTC()
	store := grantstore.NewStore()
	gone := accessIngestGrant("gone-org-grant", now)
	gone.TenantID = "gone-org"
	if _, err := store.Mint(gone, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	previous := theGrantStore.Load()
	theGrantStore.Store(store)
	t.Cleanup(func() { theGrantStore.Store(previous) })
	applyCarriedTenantPurges(context.Background(), configApplyTargets{},
		configBundlePayload{Tenants: &tenantModelBundle{PurgeOrders: []tenantPurgeOrder{{TenantID: "gone-org"}}}, signatureVerified: true}, "edge-test", now)
	if store.CountForTenant("gone-org") != 0 {
		t.Fatal("the Edge's erasure left the organization's authentication grants")
	}

	// The control plane, whose registry holds the organization's deletion, takes no report for it.
	registry, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "tenants.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Put(context.Background(), adminTenantModel{TenantID: "gone-org", Status: "active"}, now); err != nil {
		t.Fatal(err)
	}
	if err := registry.Delete(context.Background(), "gone-org"); err != nil {
		t.Fatal(err)
	}
	authority := grantstore.NewStore()
	mux := http.NewServeMux()
	registerGrantReportRoute(mux, authority, nil, "", true, registry)
	body, _ := json.Marshal(map[string]any{"grants": []grantstore.Grant{gone}})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/grant-report", bytes.NewReader(body)))
	if rec.Code != http.StatusGone || authority.CountForTenant("gone-org") != 0 {
		t.Fatalf("a report for a deleted organization was taken: %d, %d grant(s)", rec.Code, authority.CountForTenant("gone-org"))
	}
	// And once its erasure is ordered and its deletion's record is gone, still not.
	if err := registry.OrderPurge("gone-org", "", now); err != nil {
		t.Fatal(err)
	}
	// The erasure completed and took the record of the deletion with it; the order stands.
	registry.mu.Lock()
	delete(registry.deleted, "gone-org")
	registry.mu.Unlock()
	if gone, err := theOrganizationIsGone(context.Background(), registry, "gone-org"); err != nil || !gone {
		t.Fatalf("an organization ordered erased is not gone: %v %v", gone, err)
	}
	// An organization this deployment never held is not gone: it has no lifetime here.
	if gone, err := theOrganizationIsGone(context.Background(), registry, "never-held"); err != nil || gone {
		t.Fatalf("an organization never held reads as gone: %v %v", gone, err)
	}
}

// Eighteenth review of 2026-11-20, P2-13: the delegated revocation route took the audit door's judgement, which —
// with no -audit-ingest-authority map — takes any certificate the listener verified as its organization's sender. It
// takes an Edge the map names, as the grant report does.
func TestADelegatedRevocationIsTakenFromAnEdgeTheMapNames(t *testing.T) {
	previous := auditIngestAuthorityMap
	t.Cleanup(func() { auditIngestAuthorityMap = previous })
	store := delegatedgrant.NewStore(0)
	if _, err := store.Upsert(delegatedFixture("acme", "delegation-1")); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerDelegatedRevocationReport(mux, store, nil, "", false, nil)
	url, clientFor := machineDoorForTest(t, mux)
	revoke := func() int {
		body, _ := json.Marshal(delegatedRevocationReport{TenantID: "acme", GrantID: "delegation-1", Reason: "requested"})
		resp, err := clientFor("edge-a", false).Post(url+"/delegated-grant-revocations", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	auditIngestAuthorityMap = nil
	if code := revoke(); code != http.StatusForbidden {
		t.Fatalf("with no map, a certificate was taken as an Edge's: %d", code)
	}
	if g, _ := store.GetForTenant("acme", "delegation-1"); g.Status == "revoked" {
		t.Fatal("the delegation was revoked by a sender the map does not name")
	}
	auditIngestAuthorityMap = &auditIngestAuthority{byEdge: map[string][]string{"edge-a": {"acme"}}}
	if code := revoke(); code != http.StatusOK {
		t.Fatalf("an Edge the map names was refused: %d", code)
	}
}

// The rules above are where the program asks them: the control plane's whole set of delegated grants, and a part of its
// grants asked for at an epoch, are recorded where they are applied; the Edge's erasure, and its count of what an
// erasure left, are given the authentication grants it holds; the served pairs are this node's copies before anything
// reads them; and the directory report is made wherever there is a machine door.
func TestTheAuthoritysAnswersAreRecordedWhereTheyArrive(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	sync := read("config_bundle_sync.go")
	if !strings.Contains(sync, "theAuthorityHoldsTheseDelegatedGrants(payload.DelegatedGrants.Grants)") {
		t.Error("the control plane's whole set of delegated grants is not recorded where it is applied")
	}
	if strings.Count(sync, "ClientlessGrants: theGrantStore.Load(),") != 2 {
		t.Error("the Edge's erasure, or its count of what was left, is not given the authentication grants it holds")
	}
	if !strings.Contains(read("auth_grant_refresh.go"), "applyGrantPart(store, snapshot.Grants, time.Now().UTC(), true, asked)") {
		t.Error("one device's grants are not recorded as an answer of the epoch they were asked in")
	}
	main := read("main.go")
	adopt := strings.Index(main, "*transportTLSCert, *transportTLSKey = servedPairKeptByThisNode(")
	recoverAt := strings.Index(main, "recoverConfiguredCertificatePairs(")
	if !strings.Contains(main, "*mainTLSCert, *mainTLSKey = servedPairKeptByThisNode(") || adopt < 0 || recoverAt < adopt {
		t.Error("the served pairs are not this node's copies before they are read")
	}
	if !regexp.MustCompile(`if hasMachineDoor \{\s*directoryCPReport = &directoryCPReporter\{\s*url:\s*doorBase,`).MatchString(main) {
		t.Error("the directory report is not made wherever there is a machine door")
	}
}

// And with no map, an organization's device certificate — which the audit door takes as its organization's sender —
// revokes none of its organization's delegations (eighteenth review of 2026-11-20, P2-13).
func TestADeviceOfTheOrganizationRevokesNoDelegation(t *testing.T) {
	previous := auditIngestAuthorityMap
	auditIngestAuthorityMap = nil
	t.Cleanup(func() { auditIngestAuthorityMap = previous })
	store := delegatedgrant.NewStore(0)
	if _, err := store.Upsert(delegatedFixture("acme", "delegation-1")); err != nil {
		t.Fatal(err)
	}
	orgCA, orgKey, orgPEM := testAdmissionCA(t)
	registry := tenantca.NewTenantCARegistry()
	if _, err := registry.Register("acme", []byte(orgPEM)); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerDelegatedRevocationReport(mux, store, registry, "", false, nil)
	pool := x509.NewCertPool()
	pool.AddCert(orgCA)
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "laptop"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, orgCA, &key.PublicKey, orgKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der, orgCA.Raw}, PrivateKey: key}}
	device := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	body, _ := json.Marshal(delegatedRevocationReport{TenantID: "acme", GrantID: "delegation-1", Reason: "requested"})
	resp, err := device.Post(server.URL+"/delegated-grant-revocations", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if g, _ := store.GetForTenant("acme", "delegation-1"); resp.StatusCode != http.StatusForbidden || g.Status == "revoked" {
		t.Fatalf("an organization's device revoked its delegation: %d, %q", resp.StatusCode, g.Status)
	}
}

// A change an Edge makes to a grant the control plane's last whole set holds — a single-use grant consumed here — is
// reported, so that no other Edge can use it again; a grant the control plane no longer holds is not (the lifecycle
// design of 2026-11-20).
func TestAChangeMadeHereToAHeldGrantIsReported(t *testing.T) {
	grantsTheAuthorityHolds.HoldsExactly(nil)
	t.Cleanup(func() { grantsTheAuthorityHolds.HoldsExactly(nil) })
	now := time.Now().UTC()
	store := grantstore.NewStore()
	var sent []string
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Grants          []grantstore.Grant `json:"grants"`
			ProtectedGrants []grantstore.Grant `json:"protected_grants"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, g := range append(body.Grants, body.ProtectedGrants...) {
			sent = append(sent, g.GrantID)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer cp.Close()
	held := accessIngestGrant("held-there", now)
	held.TenantID = "org"
	gone := accessIngestGrant("gone-there", now)
	gone.TenantID = "org"
	if _, _, err := applyGrantBundleEvidence(store, &grantBundle{Grants: []grantstore.Grant{held, gone}, Complete: true}, now, true); err != nil {
		t.Fatal(err)
	}
	reporter := &grantCPReporter{url: cp.URL + "/grant-report", client: cp.Client(), grants: func() *grantstore.Store { return store }}
	reporter.report(context.Background())
	if len(sent) != 0 {
		t.Fatalf("grants the control plane sent were sent back as they were: %v", sent)
	}
	// The control plane's next whole set no longer holds one of them; the other is changed here.
	if _, _, err := applyGrantBundleEvidence(store, &grantBundle{Grants: []grantstore.Grant{held}, Complete: true}, now, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.RevokeForTenant("org", "held-there"); err != nil {
		t.Fatal(err)
	}
	reporter.report(context.Background())
	if !slices.Contains(sent, "held-there") {
		t.Fatalf("a change made here to a grant the control plane holds was not reported: %v", sent)
	}
	if slices.Contains(sent, "gone-there") {
		t.Fatalf("a grant the control plane no longer holds was sent back to it: %v", sent)
	}
}
