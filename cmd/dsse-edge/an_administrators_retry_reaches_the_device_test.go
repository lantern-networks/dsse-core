package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentrollout"
	"github.com/lantern-networks/dsse-core/agenttelemetry"
	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// an_administrators_retry_reaches_the_device_test.go — the Console's "try again" (2026-12-08), driven through
// both ends the way the plan gate tests drive the halt: the administrator's POST, then the plan a device reads.

type retryGate struct {
	mux     *http.ServeMux
	retries *agentrollout.RetryStore
	ledger  *enrolledinventory.Ledger
	logDir  string
}

// retryGateOffer is the release the test deployment offers acme's Windows devices.
const retryGateOffer = "0.5.4+source-0123abcd"

func newRetryGate(t *testing.T, pulling bool) *retryGate {
	return newRetryGateSourced(t, pulling, "")
}

func newRetryGateSourced(t *testing.T, pulling bool, configSourceURL string) *retryGate {
	t.Helper()
	offeredTo := func(_ context.Context, tenant, _ string, _ time.Time) (agentDeviceOffer, error) {
		if tenant == "acme" {
			return agentDeviceOffer{Target: "windows/amd64", Version: retryGateOffer, CPUReported: true}, nil
		}
		return agentDeviceOffer{}, nil
	}
	return newRetryGateOffering(t, pulling, configSourceURL, offeredTo)
}

func newRetryGateOffering(t *testing.T, pulling bool, configSourceURL string,
	offeredTo func(ctx context.Context, tenantID, device string, now time.Time) (agentDeviceOffer, error)) *retryGate {
	t.Helper()
	logDir := t.TempDir()
	writer, err := logs.NewWriter(logDir)
	if err != nil {
		t.Fatal(err)
	}
	ledger := enrolledinventory.NewLedger()
	if _, err := ledger.Enroll("laptop-1", "acme", "", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Enroll("other-1", "globex", "", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	g := &retryGate{mux: http.NewServeMux(), retries: agentrollout.NewRetryStore(), ledger: ledger, logDir: logDir}
	evaluator := decision.Evaluator{}
	config := serverConfig{
		AgentRolloutPlans:  agentrollout.NewAgentRolloutStore(),
		AgentUpdateRetries: g.retries,
		PublishedUpdates:   &publishedUpdates{byTarget: map[string]publishedUpdate{}},
		RolloutControlPath: t.TempDir() + "/rollout.json",
		Evaluator:          evaluator,
		EnrolledLedger:     ledger,
	}
	open := func(_ string, fn http.HandlerFunc) http.HandlerFunc { return fn }
	registerAgentUpdateRetryRoutes(g.mux, open, g.retries, pulling, configSourceURL, ledger, offeredTo, evaluator, writer, nil)
	registerSteerAgentUpdatePlanRoutes(g.mux, config, agentUpdatePlanTenant{id: "acme"})
	return g
}

func (g *retryGate) ask(t *testing.T, tenant, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/admin/agent/device-updates/retry", strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), adminIdentityContextKey{},
		adminIdentity{PrincipalID: "adm_retry", TenantID: tenant, AuthMethod: "admin_session"}))
	rec := httptest.NewRecorder()
	g.mux.ServeHTTP(rec, req)
	return rec
}

// planAs reads the plan as a Windows (64-bit) device with a verified client certificate, naming what it reads in
// accepts.
func (g *retryGate) planAs(t *testing.T, identity, accepts string) []byte {
	t.Helper()
	return g.planFor(t, identity, "windows", "amd64", accepts)
}

// planFor reads the plan as a device that says it is platform/arch.
func (g *retryGate) planFor(t *testing.T, identity, platform, arch, accepts string) []byte {
	t.Helper()
	url := "/steer/agent-update-plan?platform=" + platform + "&arch=" + arch
	if accepts != "" {
		url += "&" + agentupdate.PlanAcceptsParam + "=" + accepts
	}
	req := httptest.NewRequest(http.MethodGet, url, nil)
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: identity}}
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	rec := httptest.NewRecorder()
	g.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("the device could not read its plan: %d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

func TestAnAdministratorsRetryReachesTheDevicesPlan(t *testing.T) {
	g := newRetryGate(t, false)
	if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusOK {
		t.Fatalf("the retry was refused: %d %s", rec.Code, rec.Body.String())
	}
	// The device decodes what it is served the way it always does — strictly.
	plan, err := agentupdate.DecodeRolloutPlan(g.planAs(t, "laptop-1", agentupdate.PlanAcceptsRetry))
	if err != nil {
		t.Fatalf("the device could not read the plan carrying its retry: %v", err)
	}
	if plan.Retry == nil || plan.Retry.Version != retryGateOffer {
		t.Fatalf("the administrator's retry did not reach the device's plan: %+v", plan.Retry)
	}
}

// ★ THE DEVICE THAT CANNOT READ IT IS NEVER SENT IT. A build before this field refuses a plan with it, whole —
// and with it a freeze.
func TestADeviceThatDidNotAskForRetriesGetsAPlanItCanRead(t *testing.T) {
	g := newRetryGate(t, false)
	if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusOK {
		t.Fatalf("the retry was refused: %d %s", rec.Code, rec.Body.String())
	}
	body := g.planAs(t, "laptop-1", "")
	if strings.Contains(string(body), `"retry"`) {
		t.Fatalf("a device that did not name retries was sent one: %s", body)
	}
	// What an older device does with it: an unknown field refuses the whole document.
	type olderPlan struct {
		SchemaVersion  string                  `json:"schema_version"`
		TenantID       string                  `json:"tenant_id,omitempty"`
		DeviceIdentity string                  `json:"device_identity,omitempty"`
		Frozen         bool                    `json:"frozen"`
		FrozenReason   string                  `json:"frozen_reason,omitempty"`
		EligibleSince  string                  `json:"eligible_since,omitempty"`
		WaveReason     string                  `json:"wave_reason,omitempty"`
		TargetVersion  string                  `json:"target_version,omitempty"`
		Window         *agentupdate.PlanWindow `json:"window,omitempty"`
		GeneratedAt    string                  `json:"generated_at,omitempty"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	var old olderPlan
	if err := dec.Decode(&old); err != nil {
		t.Fatalf("a device built before retries could not read its plan: %v", err)
	}
}

func TestARetryIsOnlyForADeviceOfTheAskingOrganization(t *testing.T) {
	g := newRetryGate(t, false)
	if rec := g.ask(t, "acme", `{"device_id":"other-1","version":"0.5.4"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("a device of another organization was retried: %d %s", rec.Code, rec.Body.String())
	}
	if rec := g.ask(t, "", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("a retry outside any organization was accepted: %d", rec.Code)
	}
	if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":" "}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("a retry naming no version was accepted: %d", rec.Code)
	}
	set, _ := g.retries.SnapshotChecked()
	if len(set) != 0 {
		t.Fatalf("a refused request was stored: %v", set)
	}
}

func TestAnEdgeThatPullsItsStateRefusesARetry(t *testing.T) {
	g := newRetryGate(t, true)
	if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusConflict {
		t.Fatalf("a pulling edge accepted a retry it would never serve: %d", rec.Code)
	}
	sourced := newRetryGateSourced(t, false, "https://cp.example.test")
	if rec := sourced.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusConflict {
		t.Fatalf("an edge that pulls its config accepted a retry: %d", rec.Code)
	}
	if set, _ := sourced.retries.SnapshotChecked(); len(set) != 0 {
		t.Fatalf("a refused retry was stored: %v", set)
	}
}

// An enforcing Edge pulls the set and serves it from there.
func TestAPullingEdgeServesTheRetriesItWasTold(t *testing.T) {
	cp := newRetryGate(t, false)
	if rec := cp.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusOK {
		t.Fatalf("the retry was refused: %d", rec.Code)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{},
			adminIdentity{PrincipalID: "fleet", TenantID: "", AuthMethod: adminFleetAuthMethod, Scopes: fleetCredentialScopes}))
		cp.mux.ServeHTTP(w, r)
	}))
	defer srv.Close()
	cache := &agentRetryCache{}
	set, served, err := agentRetrySource{url: srv.URL, token: "t", client: srv.Client()}.fetch(context.Background())
	if err != nil || !served {
		t.Fatalf("the edge could not pull the retries: served=%v err=%v", served, err)
	}
	cache.replace(set)
	edge := serverConfig{AgentRolloutCache: &agentRolloutCache{}, AgentUpdateRetriesPulled: cache}
	if r, ok := retryForDevice(edge, "acme", "LAPTOP-1", "windows", "amd64"); !ok || r.Version != retryGateOffer {
		t.Fatalf("the pulled retry is not what the edge would serve: %+v %v", r, ok)
	}
	// An older control plane has no such route: no retries, and no error.
	old := httptest.NewServer(http.NotFoundHandler())
	defer old.Close()
	if _, served, err := (agentRetrySource{url: old.URL, token: "t", client: old.Client()}).fetch(context.Background()); served || err != nil {
		t.Fatalf("an older control plane was not read as having no retries: served=%v err=%v", served, err)
	}
}

// A customer reading the set is answered its own organization's requests and nobody else's.
func TestACustomerReadsOnlyItsOwnRetries(t *testing.T) {
	g := newRetryGate(t, false)
	if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusOK {
		t.Fatalf("the retry was refused: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/admin/agent-update-retries", nil)
	req = req.WithContext(context.WithValue(req.Context(), adminIdentityContextKey{},
		adminIdentity{PrincipalID: "adm_globex", TenantID: "globex", AuthMethod: "admin_session"}))
	rec := httptest.NewRecorder()
	g.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "laptop-1") {
		t.Fatalf("another organization's retries were shown: %d %s", rec.Code, rec.Body.String())
	}
}

// ★ THE BUTTON IS OFFERED ONLY WHERE IT CHANGES SOMETHING. The reasons below are the ones a device actually
// writes: Run's refusal of a version its failures poisoned, and of one it was rolled back from.
func TestOnlyADeviceStoppedByItsOwnFailuresIsOfferedARetry(t *testing.T) {
	offering := map[string]string{"windows/amd64": "0.5.4"}
	dev := model.Device{ID: "laptop-1"}
	refusal := func(reason string) model.AgentUpdateEvent {
		return model.AgentUpdateEvent{ID: "aue_1", DeviceID: "laptop-1", UpdateStatus: "refused", CurrentAgentVersion: "0.5.3",
			TargetAgentVersion: "0.5.4", FailureReason: &reason, Metadata: map[string]any{"platform": "windows", "arch": "amd64", "refused": true}}
	}
	for name, c := range map[string]struct {
		event model.AgentUpdateEvent
		want  bool
	}{
		"poisoned by failures": {refusal(poisonedRefusalReason(t, false)), true},
		"rolled back from":     {refusal(poisonedRefusalReason(t, true)), false},
		"unverified manifest":  {refusal("refusing a release document that does not verify"), false},
		"failed": {model.AgentUpdateEvent{ID: "aue_2", DeviceID: "laptop-1", UpdateStatus: "failed", CurrentAgentVersion: "0.5.3",
			TargetAgentVersion: "0.5.4", Metadata: map[string]any{"platform": "windows", "arch": "amd64"}}, true},
		// R14-3: a failure of an earlier release is not cleared by trying the one offered now.
		"failed, an earlier release": {model.AgentUpdateEvent{ID: "aue_4", DeviceID: "laptop-1", UpdateStatus: "failed",
			CurrentAgentVersion: "0.5.2", TargetAgentVersion: "0.5.3", Metadata: map[string]any{"platform": "windows", "arch": "amd64"}}, false},
		// R14-3: a device that cannot read a retry in its plan is not offered one.
		"failed, a device that reads no retry": {model.AgentUpdateEvent{ID: "aue_5", DeviceID: "laptop-1", UpdateStatus: "failed",
			CurrentAgentVersion: "0.5.0", TargetAgentVersion: "0.5.4", Metadata: map[string]any{"platform": "windows", "arch": "amd64"}}, false},
		"up to date": {model.AgentUpdateEvent{ID: "aue_3", DeviceID: "laptop-1", UpdateStatus: "installed", CurrentAgentVersion: "0.5.4",
			Metadata: map[string]any{"platform": "windows", "arch": "amd64"}}, false},
	} {
		if got := agentDeviceUpdateFor(dev, c.event, offering).Retryable; got != c.want {
			t.Errorf("%s: retryable = %v, want %v", name, got, c.want)
		}
	}
}

// poisonedRefusalReason is the sentence agentupdate.Run itself writes for a poisoned offered version.
func poisonedRefusalReason(t *testing.T, rolledBack bool) string {
	t.Helper()
	j := agentupdate.NewJournal()
	if rolledBack {
		j.Refuse("0.5.4", "rolled back to 0.5.3 by an operator")
	} else {
		j.Begin("0.5.4", "0.5.3", time.Now())
		for i := 0; i < agentupdate.DefaultMaxAttempts; i++ {
			j.RecordFailure("the hold could not be placed", agentupdate.DefaultMaxAttempts, time.Now())
		}
		j.Enter(agentupdate.PhaseIdle, time.Now())
	}
	m := agentupdate.Manifest{Version: "0.5.4"}
	out, err := agentupdate.Run(j, m, agentupdate.Config{}, nil, func(*agentupdate.Journal) error { return nil }, time.Now())
	if err != nil || out.Action != agentupdate.ActionRefused || !strings.Contains(out.Reason, "poisoned") {
		t.Fatalf("could not obtain Run's own refusal: %+v %v", out, err)
	}
	return out.Reason
}

// An organization's erasure takes its retry requests with it, and its footprint counts them until then.
func TestAnOrganizationsErasureTakesItsRetries(t *testing.T) {
	store := agentrollout.NewRetryStore()
	for _, tenant := range []string{"acme", "globex"} {
		if _, err := store.Request(context.Background(), tenant, "laptop-1", "0.5.4", "windows/amd64", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	extra := adminTenantExtraStores{AgentUpdateRetries: store}
	f := adminTenantFootprint{TenantID: "acme"}
	extra.count(&f)
	counted := false
	for _, row := range f.Stores {
		if row.Store == "agent_update_retries" && row.Count == 1 {
			counted = true
		}
	}
	if !counted {
		t.Fatalf("the organization's retry was not in its footprint: %+v", f)
	}
	r := adminTenantPurgeResult{TenantID: "acme"}
	extra.erase(&r)
	if _, ok := store.For("acme", "laptop-1"); ok || len(r.Failures) != 0 {
		t.Fatalf("the erasure left the organization's retry behind (failures %v)", r.Failures)
	}
	if _, ok := store.For("globex", "laptop-1"); !ok {
		t.Fatal("the erasure took another organization's retry")
	}
}

// ★ AN EDGE IS ANSWERED THE SET, THROUGH THE DOOR IT REALLY USES (fourteenth review, R14-1). The propagation test
// above stands in for authentication, so it passed while every Edge of the standard layout was refused: the
// fleet's credential carries a list of the calls an Edge makes, and the pull was not on it. Here the server as it
// is served is asked with the fleet's credential and the permissions it holds in production — the GET answers,
// and an administrator's write in the same family is still refused to it.
func TestTheFleetsCredentialPullsRetriesAndCannotAskForOne(t *testing.T) {
	ev := testEvaluator()
	useTheFleetCredentialForTest(t, "the-fleets-secret", ev.PolicyBundle.TenantID, fleetCredentialScopes...)
	retries := agentrollout.NewRetryStore()
	if _, err := retries.Request(context.Background(), "acme", "laptop-1", "0.5.4", "windows/amd64", time.Now()); err != nil {
		t.Fatal(err)
	}
	ledger := enrolledinventory.NewLedger()
	if _, err := ledger.Enroll("laptop-1", "acme", "", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	handler := newServerWithConfig(serverConfig{Evaluator: ev, AdminAuth: newAdminAuthStore(),
		AgentUpdateRetries: retries, EnrolledLedger: ledger})
	ask := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer the-fleets-secret")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := ask(http.MethodGet, "/admin/agent-update-retries", ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "laptop-1") {
		t.Fatalf("an Edge could not pull the retries with the fleet's credential: %d %s", rec.Code, rec.Body.String())
	}
	if rec := ask(http.MethodPost, "/admin/agent/device-updates/retry?tenant_id=acme",
		`{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("the fleet's credential asked for a retry: %d %s", rec.Code, rec.Body.String())
	}
}

// ★ BEING IN THE OPERATING ORGANIZATION IS NOT A ROLE (fourteenth review, R14-2). A member of the operator's
// organization who holds only a read role was answered every customer's devices, versions and request times.
// Every organization goes to the fleet and to an operator who may act across organizations; anybody else is
// answered their own.
func TestAReaderInTheOperatorsOrganizationSeesOnlyItsOwnRetries(t *testing.T) {
	old := operatorTenantConfigured()
	operatorTenantAuthority.Store("operator")
	t.Cleanup(func() { operatorTenantAuthority.Store(old) })
	g := newRetryGate(t, false)
	if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusOK {
		t.Fatalf("the retry was refused: %d", rec.Code)
	}
	read := func(id adminIdentity) string {
		req := httptest.NewRequest(http.MethodGet, "/admin/agent-update-retries", nil)
		req = req.WithContext(context.WithValue(req.Context(), adminIdentityContextKey{}, id))
		rec := httptest.NewRecorder()
		g.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("the read failed: %d %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	if body := read(adminIdentity{PrincipalID: "aud", TenantID: "operator", Roles: []string{"auditor"},
		AuthMethod: "admin_session"}); strings.Contains(body, "laptop-1") {
		t.Fatalf("a reader in the operating organization was shown a customer's retries: %s", body)
	}
	if body := read(adminIdentity{PrincipalID: "op", TenantID: "operator", Roles: []string{"super_admin"},
		AuthMethod: "admin_session"}); !strings.Contains(body, "laptop-1") {
		t.Fatalf("the operator, answering for the deployment, was not shown the retries: %s", body)
	}
}

// ★ A RETRY IS FOR THE RELEASE BEING OFFERED, IN THAT RELEASE'S OWN WORDS (fourteenth review, R14-4). Any
// non-empty string was stored and signed into the device's plan; one oversized value made every later plan too
// large for the device to accept, freezes included.
func TestARetryIsBoundToTheReleaseBeingOffered(t *testing.T) {
	g := newRetryGate(t, false)
	for _, refused := range []string{"0.5.9", strings.Repeat("9", 4096), "not-a-version"} {
		if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":"`+refused+`"}`); rec.Code != http.StatusConflict {
			t.Fatalf("a retry of %.20q, which is not offered, was accepted: %d", refused, rec.Code)
		}
	}
	if set, _ := g.retries.SnapshotChecked(); len(set) != 0 {
		t.Fatalf("a refused retry was stored: %v", set)
	}
	if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusOK {
		t.Fatalf("a retry of the offered release was refused: %d %s", rec.Code, rec.Body.String())
	}
	if r, ok := g.retries.For("acme", "laptop-1"); !ok || r.Version != retryGateOffer {
		t.Fatalf("the stored version is not the release's own: %+v", r)
	}
}

// ★ ONE RELEASE, A BUILD IDENTIFIER PER PLATFORM (fifteenth review, R14-3). The Windows and macOS artifacts of 0.5.2
// carry different build identifiers, and a Windows device refuses its Windows build after failing it. The request
// was bound to the first of the organization's releases that compared equal, build identifiers ignored, so it was
// stored, and signed into the device's plan, in the macOS build's words about as often as not. Asked many times
// here, so that the order a map is read in cannot pass it by luck.
func TestARetryIsStoredInTheBuildOfTheDevicesOwnPlatform(t *testing.T) {
	const windowsBuild, macOSBuild = "0.5.2+0123abcd", "0.5.2+20261210093000"
	offering := map[string]string{"windows/amd64": windowsBuild, "darwin/arm64": macOSBuild}
	telemetry := agenttelemetry.NewStore()
	g := newRetryGateOffering(t, false, "", func(ctx context.Context, tenant, device string, _ time.Time) (agentDeviceOffer, error) {
		return agentUpdateOfferedToDevice(ctx, nil, telemetry, offering, tenant, device)
	})
	for _, id := range []string{"mac-1", "unknown-1"} {
		if _, err := g.ledger.Enroll(id, "acme", "", time.Now().UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}

	// The Windows device's own refusal, in the words agentupdate.Run writes it.
	now := time.Now().UTC()
	journal := agentupdate.NewJournal()
	journal.Begin(windowsBuild, "0.5.1", now)
	for i := 0; i < agentupdate.DefaultMaxAttempts; i++ {
		journal.RecordFailure("the installer failed", agentupdate.DefaultMaxAttempts, now)
	}
	refusal, err := agentupdate.Run(journal, agentupdate.Manifest{Version: windowsBuild}, agentupdate.Config{}, nil,
		func(*agentupdate.Journal) error { return nil }, now)
	if err != nil || refusal.Action != agentupdate.ActionRefused {
		t.Fatalf("could not obtain Run's own refusal: %+v %v", refusal, err)
	}
	events := []model.AgentUpdateEvent{
		{ID: "aue_win", TenantID: "acme", DeviceID: "laptop-1", UpdateStatus: "refused", CurrentAgentVersion: "0.5.1",
			TargetAgentVersion: windowsBuild, FailureReason: &refusal.Reason, Timestamp: now.Format(time.RFC3339),
			Metadata: map[string]any{"platform": "windows", "arch": "amd64", "refused": true}},
		{ID: "aue_mac", TenantID: "acme", DeviceID: "mac-1", UpdateStatus: "failed", CurrentAgentVersion: "0.5.1",
			TargetAgentVersion: macOSBuild, Timestamp: now.Format(time.RFC3339),
			Metadata: map[string]any{"platform": "darwin", "arch": "arm64"}},
	}
	for _, ev := range events {
		if err := telemetry.RecordUpdate(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}

	// What the Console shows for each device, and sends back when "try again" is pressed.
	row := agentDeviceUpdateFor(model.Device{ID: "laptop-1"}, events[0], offering)
	if row.TargetVersion != windowsBuild || !row.Retryable {
		t.Fatalf("the Windows device's row does not offer a retry of its own build: %+v", row)
	}
	for i := 0; i < 32; i++ {
		for device, want := range map[string]string{"laptop-1": windowsBuild, "mac-1": macOSBuild} {
			for _, asked := range []string{want, "0.5.2"} {
				if rec := g.ask(t, "acme", `{"device_id":"`+device+`","version":"`+asked+`"}`); rec.Code != http.StatusOK {
					t.Fatalf("a retry of %s for %s was refused: %d %s", asked, device, rec.Code, rec.Body.String())
				}
				if r, ok := g.retries.For("acme", device); !ok || r.Version != want {
					t.Fatalf("a retry of %s for %s was stored as %+v, not in its own platform's build %s", asked, device, r, want)
				}
			}
		}
	}

	// A device this node cannot place is not given some platform's build.
	if rec := g.ask(t, "acme", `{"device_id":"unknown-1","version":"0.5.2"}`); rec.Code != http.StatusConflict {
		t.Fatalf("a retry for a device of unknown platform was accepted: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := g.retries.For("acme", "unknown-1"); ok {
		t.Fatal("a retry for a device of unknown platform was stored")
	}

	// And the Windows device, reading its plan, is handed its own build and clears its own refusal.
	plan, err := agentupdate.DecodeRolloutPlan(g.planAs(t, "laptop-1", agentupdate.PlanAcceptsRetry))
	if err != nil || plan.Retry == nil || plan.Retry.Version != windowsBuild {
		t.Fatalf("the device's plan does not carry the retry in its own build's words: %+v %v", plan.Retry, err)
	}
	if cleared, why := journal.HonourRetry(*plan.Retry, windowsBuild, now.Add(time.Minute)); !cleared {
		t.Fatalf("the device did not act on the retry: %s", why)
	}
	if poisoned, why := journal.IsPoisoned(windowsBuild); poisoned {
		t.Fatalf("the Windows build is still refused after the retry: %s", why)
	}
}

// ★ THE ATTEMPT AND THE RESULT ARE TWO EVENTS (fourteenth review, R14-5). They shared one id, and the shared audit
// queue keeps one record per id, so the central log kept "attempted" and lost the outcome.
func TestARetrysAttemptAndResultAreTwoAuditEvents(t *testing.T) {
	g := newRetryGate(t, false)
	if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusOK {
		t.Fatalf("the retry was refused: %d", rec.Code)
	}
	ids, requests := map[string]string{}, map[string]string{}
	_ = filepath.WalkDir(g.logDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, _ := os.ReadFile(path)
		for _, line := range strings.Split(string(raw), "\n") {
			var ev model.AuditLog
			if json.Unmarshal([]byte(line), &ev) != nil || !strings.HasPrefix(ev.EventType, "agent_update_retry_") {
				continue
			}
			ids[ev.EventType] = ev.ID
			requests[ev.EventType], _ = ev.Metadata["request_id"].(string)
		}
		return nil
	})
	a, b := ids["agent_update_retry_attempted"], ids["agent_update_retry_requested"]
	if a == "" || b == "" || a == b {
		t.Fatalf("the attempt and the result are not two events with their own ids: %v", ids)
	}
	if ra, rb := requests["agent_update_retry_attempted"], requests["agent_update_retry_requested"]; ra == "" || ra != rb {
		t.Fatalf("the two events are not tied by one request id: %v", requests)
	}
}

// memoryRetryBlob is a shared store for a test that needs a large set without writing it one request at a time.
type memoryRetryBlob struct{ raw []byte }

func (m *memoryRetryBlob) Load() ([]byte, error) { return m.raw, nil }
func (m *memoryRetryBlob) Save(b []byte) error   { m.raw = b; return nil }

// retryServerForTest serves set to the fleet's identity the way a control plane does, and counts the requests.
func retryServerForTest(t *testing.T, set agentrollout.RetriesByTenant, failPage int) (*httptest.Server, *int) {
	t.Helper()
	raw, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	store := agentrollout.NewRetryStore()
	if err := store.LoadFromPersister(&memoryRetryBlob{raw: raw}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	open := func(_ string, fn http.HandlerFunc) http.HandlerFunc { return fn }
	registerAgentUpdateRetryRoutes(mux, open, store, false, "", enrolledinventory.NewLedger(), nil, decision.Evaluator{}, nil, nil)
	pages := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		if pages == failPage {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{},
			adminIdentity{PrincipalID: "fleet", AuthMethod: adminFleetAuthMethod, Scopes: fleetCredentialScopes}))
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &pages
}

// ★ ONE ORGANIZATION'S MANY REQUESTS DO NOT STOP ANOTHER'S (fifteenth review, R14-4). The whole deployment's
// requests came in one answer read up to maxPublishedSetBytes, so enough of one organization's requests made the
// answer unreadable and every other organization's new requests stopped reaching its devices. In pages, the Edge
// reads them all.
func TestOneOrganizationsManyRetriesDoNotStopAnothers(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	set := agentrollout.RetriesByTenant{"flood": {}, "zeta": {"laptop-z": {Version: retryGateOffer, RequestedAt: now}}}
	long := strings.Repeat("v", 120)
	for i := 0; i < 30000; i++ {
		set["flood"][fmt.Sprintf("device-%036d", i)] = agentrollout.Retry{Version: "0.5.4+" + long, RequestedAt: now}
	}
	if raw, _ := json.Marshal(set); int64(len(raw)) <= maxPublishedSetBytes {
		t.Fatalf("the set is %d bytes, not more than one answer may carry: this test measures nothing", len(raw))
	}
	srv, pages := retryServerForTest(t, set, 0)
	got, served, err := agentRetrySource{url: srv.URL, token: "t", client: srv.Client()}.fetch(context.Background())
	if err != nil || !served {
		t.Fatalf("the Edge could not read the set: served=%v err=%v", served, err)
	}
	if r, ok := got["zeta"]["laptop-z"]; !ok || r.Version != retryGateOffer {
		t.Fatalf("another organization's request did not arrive: %+v", got["zeta"])
	}
	if len(got["flood"]) != 30000 || *pages < 2 {
		t.Fatalf("the set did not arrive whole and in pages: %d requests in %d pages", len(got["flood"]), *pages)
	}
}

// A pull that fails part way keeps the last whole set rather than replacing it with half of one.
func TestAPullThatFailsPartWayIsNoSet(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	set := agentrollout.RetriesByTenant{"acme": {}}
	for i := 0; i < 2*agentRetryPageSize+10; i++ {
		set["acme"][fmt.Sprintf("device-%05d", i)] = agentrollout.Retry{Version: retryGateOffer, RequestedAt: now}
	}
	srv, _ := retryServerForTest(t, set, 2)
	if got, _, err := (agentRetrySource{url: srv.URL, token: "t", client: srv.Client()}).fetch(context.Background()); err == nil {
		t.Fatalf("a pull whose second page failed was taken as a set of %d", len(got["acme"]))
	}
	whole, _ := retryServerForTest(t, set, 0)
	got, _, err := agentRetrySource{url: whole.URL, token: "t", client: whole.Client()}.fetch(context.Background())
	if err != nil || len(got["acme"]) != 2*agentRetryPageSize+10 {
		t.Fatalf("the whole set did not arrive across its pages: %d (%v)", len(got["acme"]), err)
	}
}

// A request older than RetryKeepFor is not served, even before the next request takes it away.
func TestAnExpiredRetryIsNotServed(t *testing.T) {
	old := time.Now().Add(-agentrollout.RetryKeepFor - time.Hour).UTC().Format(time.RFC3339)
	srv, _ := retryServerForTest(t, agentrollout.RetriesByTenant{"acme": {"laptop-1": {Version: retryGateOffer, RequestedAt: old}}}, 0)
	got, _, err := agentRetrySource{url: srv.URL, token: "t", client: srv.Client()}.fetch(context.Background())
	if err != nil || len(got["acme"]) != 0 {
		t.Fatalf("an expired request was served: %v (%v)", got, err)
	}
}

// ★ PAGES ARE CUT BY SIZE TOO (sixteenth review, R14-4). Counted alone, a page of long names could pass what a reader
// takes of one answer before it reached the count, and the Edge would keep its last set — every other organization's
// new requests with it. Here 1,000 requests carry names of 8 KB (more than one answer may carry in one counted page),
// and the organization after them still arrives, through pages that each fit.
func TestPagesOfLongNamesStillFitAndTheNextOrganizationArrives(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	set := agentrollout.RetriesByTenant{"longnames": {}, "zeta": {"laptop-z": {Version: retryGateOffer, RequestedAt: now}}}
	for i := 0; i < agentRetryPageSize; i++ {
		set["longnames"][fmt.Sprintf("%05d-%s", i, strings.Repeat("n", 8<<10))] = agentrollout.Retry{Version: retryGateOffer, RequestedAt: now}
	}
	srv, pages := retryServerForTest(t, set, 0)
	got, served, err := agentRetrySource{url: srv.URL, token: "t", client: srv.Client()}.fetch(context.Background())
	if err != nil || !served {
		t.Fatalf("the Edge could not read the set: %v", err)
	}
	if _, ok := got["zeta"]["laptop-z"]; !ok || len(got["longnames"]) != agentRetryPageSize {
		t.Fatalf("not every request arrived: %d long, zeta %v", len(got["longnames"]), got["zeta"])
	}
	if *pages < 8 {
		t.Fatalf("8 MB of requests came in %d pages, so a page was larger than it may be", *pages)
	}
}

// One request always fits a page: a retry for a name longer than any device certificate's is refused when asked.
func TestARetryForAnOverlongNameIsRefused(t *testing.T) {
	g := newRetryGate(t, false)
	long := strings.Repeat("x", agentRetryMaxDeviceBytes+1)
	if rec := g.ask(t, "acme", `{"device_id":"`+long+`","version":"0.5.4"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("a retry for a %d-byte name was not refused: %d", len(long), rec.Code)
	}
}

// ★ AN EXPIRED REQUEST IS NOT SIGNED INTO A PLAN FROM EITHER SOURCE (sixteenth review): a control plane's own store,
// and an Edge's last pulled set kept after a failed pull.
func TestAnExpiredRetryIsNotPutInAPlan(t *testing.T) {
	old := agentrollout.Retry{Version: retryGateOffer, RequestedAt: time.Now().Add(-agentrollout.RetryKeepFor - time.Hour).UTC().Format(time.RFC3339), Target: "windows/amd64"}
	fresh := agentrollout.Retry{Version: retryGateOffer, RequestedAt: time.Now().UTC().Format(time.RFC3339), Target: "windows/amd64"}
	for name, r := range map[string]agentrollout.Retry{"expired": old, "fresh": fresh} {
		cache := &agentRetryCache{}
		cache.replace(agentrollout.RetriesByTenant{"acme": {"laptop-1": r}})
		raw, _ := json.Marshal(agentrollout.RetriesByTenant{"acme": {"laptop-1": r}})
		store := agentrollout.NewRetryStore()
		if err := store.LoadFromPersister(&memoryRetryBlob{raw: raw}); err != nil {
			t.Fatal(err)
		}
		_, fromEdge := retryForDevice(serverConfig{AgentRolloutCache: &agentRolloutCache{}, AgentUpdateRetriesPulled: cache}, "acme", "laptop-1", "windows", "amd64")
		_, fromCP := retryForDevice(serverConfig{AgentUpdateRetries: store}, "acme", "laptop-1", "windows", "amd64")
		if want := name == "fresh"; fromEdge != want || fromCP != want {
			t.Fatalf("%s request: in an Edge's plan %v, in a control plane's plan %v; want %v", name, fromEdge, fromCP, want)
		}
	}
}

// ★ NOT FOR A CPU TYPE THIS NODE WOULD HAVE TO GUESS (2026-12-19). A device that never reported its CPU type was
// placed on a guess (arm64 for a Mac), so an Intel Mac's retry was bound to the Apple silicon build, stored, and
// the administrator told it was asked for. Refused now, with a code the Console words, and nothing stored. The
// same device is retried once its report names its CPU type.
func TestARetryForADeviceThatNeverReportedItsCPUTypeIsRefused(t *testing.T) {
	const appleSilicon, intel = "0.5.2+20261210093000", "0.5.2+20261210093001"
	offering := map[string]string{"darwin/arm64": appleSilicon, "darwin/amd64": intel}
	telemetry := agenttelemetry.NewStore()
	g := newRetryGateOffering(t, false, "", func(ctx context.Context, tenant, device string, _ time.Time) (agentDeviceOffer, error) {
		return agentUpdateOfferedToDevice(ctx, nil, telemetry, offering, tenant, device)
	})
	if _, err := g.ledger.Enroll("intel-mac", "acme", "", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	report := func(id string, meta map[string]any) {
		t.Helper()
		if err := telemetry.RecordUpdate(context.Background(), model.AgentUpdateEvent{ID: id,
			TenantID: "acme", DeviceID: "intel-mac", UpdateStatus: "failed", CurrentAgentVersion: "0.5.1",
			TargetAgentVersion: intel, Timestamp: now.Format(time.RFC3339), Metadata: meta}); err != nil {
			t.Fatal(err)
		}
	}
	// It says it is a Mac, and not which CPU it has.
	report("aue_1", map[string]any{"platform": "darwin"})
	rec := g.ask(t, "acme", `{"device_id":"intel-mac","version":"0.5.2"}`)
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusConflict || body["code"] != agentRetryCPUTypeNotReportedCode {
		t.Fatalf("a retry for a device that has not reported its CPU type was not refused with its code: %d %s", rec.Code, rec.Body.String())
	}
	if r, ok := g.retries.For("acme", "intel-mac"); ok {
		t.Fatalf("a retry bound to a guessed CPU type was stored: %+v", r)
	}

	// Once it has said, the request is bound to its own build and target.
	now = now.Add(time.Minute)
	report("aue_2", map[string]any{"platform": "darwin", "arch": "amd64"})
	if rec := g.ask(t, "acme", `{"device_id":"intel-mac","version":"0.5.2"}`); rec.Code != http.StatusOK {
		t.Fatalf("a retry for a device that reported its CPU type was refused: %d %s", rec.Code, rec.Body.String())
	}
	if r, ok := g.retries.For("acme", "intel-mac"); !ok || r.Version != intel || r.Target != "darwin/amd64" {
		t.Fatalf("the retry was not stored for the device's own build and target: %+v", r)
	}
}

// ★ A RETRY IS SERVED ONLY TO A PLAN ASKED FOR ITS OWN TARGET (2026-12-19). It was put in any plan the device
// asked for, whatever platform and CPU type the plan request named, so a request bound to one build reached a
// plan for another. A request stored before targets were kept names none and is not served at all.
func TestARetryIsServedOnlyToThePlanOfItsOwnTarget(t *testing.T) {
	g := newRetryGate(t, false)
	if rec := g.ask(t, "acme", `{"device_id":"laptop-1","version":"0.5.4"}`); rec.Code != http.StatusOK {
		t.Fatalf("the retry was refused: %d %s", rec.Code, rec.Body.String())
	}
	read := func(platform, arch string) *agentupdate.PlanRetry {
		t.Helper()
		plan, err := agentupdate.DecodeRolloutPlan(g.planFor(t, "laptop-1", platform, arch, agentupdate.PlanAcceptsRetry))
		if err != nil {
			t.Fatalf("the device could not read its plan: %v", err)
		}
		return plan.Retry
	}
	if r := read("windows", "amd64"); r == nil || r.Version != retryGateOffer {
		t.Fatalf("the retry did not reach the plan of its own target: %+v", r)
	}
	for _, other := range [][2]string{{"windows", "arm64"}, {"darwin", "amd64"}} {
		if r := read(other[0], other[1]); r != nil {
			t.Fatalf("a retry bound to windows/amd64 was put in a plan for %s/%s: %+v", other[0], other[1], r)
		}
	}

	// A request stored without a target, as one written before targets were kept.
	raw, _ := json.Marshal(agentrollout.RetriesByTenant{"acme": {"laptop-1": {Version: retryGateOffer,
		RequestedAt: time.Now().UTC().Format(time.RFC3339)}}})
	legacy := agentrollout.NewRetryStore()
	if err := legacy.LoadFromPersister(&memoryRetryBlob{raw: raw}); err != nil {
		t.Fatal(err)
	}
	if r, ok := retryForDevice(serverConfig{AgentUpdateRetries: legacy}, "acme", "laptop-1", "windows", "amd64"); ok {
		t.Fatalf("a request that names no target was served: %+v", r)
	}
}
