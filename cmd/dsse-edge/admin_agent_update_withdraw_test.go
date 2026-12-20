package main

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// admin_agent_update_withdraw_test.go — DELETE /admin/agent-updates through the mux: a release published for one
// tenant is taken back, and the tenant is offered the release published for every tenant again.

type withdrawHarness struct {
	mux          *http.ServeMux
	store        *publishedAgentUpdateStore
	signer       *agentpolicy.Signer
	deviceFacing *publishedUpdates
	logDir       string
}

func newWithdrawHarness(t *testing.T, enforcingEdge bool) *withdrawHarness {
	t.Helper()
	logDir := t.TempDir()
	writer, err := logs.NewWriter(logDir)
	if err != nil {
		t.Fatal(err)
	}
	h := &withdrawHarness{mux: http.NewServeMux(), store: newPublishedAgentUpdateStore(), signer: updateSigner(t),
		deviceFacing: &publishedUpdates{byTarget: map[string]publishedUpdate{}}, logDir: logDir}
	registerAgentUpdateWithdrawRoutes(h.mux, func(_ string, fn http.HandlerFunc) http.HandlerFunc { return fn },
		h.store, []string{h.signer.PublicKeyHex()}, enforcingEdge, writer, decision.Evaluator{}, h.deviceFacing)
	return h
}

// publishActive stores a release for scope as published and active, as a publish with its package does.
func (h *withdrawHarness) publishActive(t *testing.T, scope, version string) {
	t.Helper()
	now := time.Now().UTC()
	m := publishableManifest(now)
	m.Version = version
	env, err := agentupdate.Sign(h.signer, m, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, active, _, err := h.store.Publish(scope, env, []string{h.signer.PublicKeyHex()}, now,
		func(agentupdate.Manifest) bool { return true }); err != nil || !active {
		t.Fatalf("publish %s for %s: active=%v %v", version, scope, active, err)
	}
	refreshDeviceFacingPublished(h.deviceFacing, h.store, scope, []string{h.signer.PublicKeyHex()})
}

func (h *withdrawHarness) withdraw(t *testing.T, tenant, query string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/admin/agent-updates?"+query, nil)
	req = req.WithContext(context.WithValue(req.Context(), adminIdentityContextKey{},
		adminIdentity{PrincipalID: "adm_withdraw", TenantID: tenant, AuthMethod: "admin_session"}))
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (h *withdrawHarness) offered(t *testing.T, tenant string) string {
	t.Helper()
	env, ok := h.store.ForTenant(tenant)["windows/amd64"]
	if !ok {
		return ""
	}
	m, err := agentupdate.Open(env, []string{h.signer.PublicKeyHex()}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return m.Version
}

func (h *withdrawHarness) auditEvents(t *testing.T) []string {
	t.Helper()
	var events []string
	_ = filepath.WalkDir(h.logDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, _ := os.ReadFile(path)
		for _, line := range strings.Split(string(raw), "\n") {
			var ev model.AuditLog
			if json.Unmarshal([]byte(line), &ev) == nil && strings.HasPrefix(ev.EventType, "agent_update_withdraw") {
				events = append(events, ev.EventType)
			}
		}
		return nil
	})
	return events
}

// ★ A TENANT GIVEN ITS OWN RELEASE CAN BE RETURNED TO THE SHARED ONE (2026-12-19). Nothing took a tenant's own
// release back, so a tenant given one early build stayed off the deployment's releases for that kind of device.
func TestWithdrawingATenantsOwnReleaseReturnsItToTheSharedRelease(t *testing.T) {
	h := newWithdrawHarness(t, false)
	h.publishActive(t, agentUpdateCatalogueScope, "0.5.4")
	h.publishActive(t, "tenant_a", "0.6.0")
	h.publishActive(t, "tenant_b", "0.6.1")
	if v := h.offered(t, "tenant_a"); v != "0.6.0" {
		t.Fatalf("setup: tenant_a is offered %s", v)
	}
	if got := h.store.OwnTargetsFor("tenant_a"); len(got) != 1 || got[0] != "windows/amd64" {
		t.Fatalf("the tenant's own target is not listed: %v", got)
	}

	code, body := h.withdraw(t, "tenant_a", "platform=windows&arch=amd64&expected_tenant_id=tenant_a")
	if code != http.StatusOK {
		t.Fatalf("the withdrawal was refused: HTTP %d %v", code, body)
	}
	if body["offered"] != "0.5.4" {
		t.Fatalf("the answer does not say what the tenant is offered now: %v", body)
	}
	if w, _ := body["withdrawn"].(map[string]any); w == nil || w["platform"] != "windows" || w["arch"] != "amd64" {
		t.Fatalf("the answer does not say what was withdrawn: %v", body)
	}
	if v := h.offered(t, "tenant_a"); v != "0.5.4" {
		t.Fatalf("after the withdrawal tenant_a is offered %s, not the release published for every tenant", v)
	}
	if got := h.store.OwnTargetsFor("tenant_a"); len(got) != 0 {
		t.Fatalf("the withdrawn target is still listed as the tenant's own: %v", got)
	}
	// What a device of the tenant is handed changes too, and another tenant's own release is untouched.
	if u, ok := h.deviceFacing.forTenantTarget("tenant_a", "windows", "amd64"); !ok || u.Manifest.Version != "0.5.4" {
		t.Fatalf("a device of tenant_a is still handed %+v", u.Manifest.Version)
	}
	if v := h.offered(t, "tenant_b"); v != "0.6.1" {
		t.Fatalf("another tenant's own release was withdrawn with it: %s", v)
	}
	if got := h.auditEvents(t); strings.Join(got, ",") != "agent_update_withdraw_attempted,agent_update_withdrawn" {
		t.Fatalf("the withdrawal was not audited as an attempt and an outcome: %v", got)
	}

	// Nothing left to withdraw.
	if code, body := h.withdraw(t, "tenant_a", "platform=windows&arch=amd64"); code != http.StatusNotFound {
		t.Fatalf("a second withdrawal was not answered 404: HTTP %d %v", code, body)
	}
}

// A release waiting for its package is the tenant's own too, and is withdrawn with the active one.
func TestWithdrawingTakesAPendingTenantReleaseToo(t *testing.T) {
	h := newWithdrawHarness(t, false)
	now := time.Now().UTC()
	m := publishableManifest(now)
	m.Version = "0.7.0"
	env, err := agentupdate.Sign(h.signer, m, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, active, _, err := h.store.Publish("tenant_a", env, []string{h.signer.PublicKeyHex()}, now, nil); err != nil || active {
		t.Fatalf("setup: active=%v %v", active, err)
	}
	if code, body := h.withdraw(t, "tenant_a", "platform=windows&arch=amd64"); code != http.StatusOK {
		t.Fatalf("a pending release was not withdrawn: HTTP %d %v", code, body)
	}
	if len(h.store.PendingFor("tenant_a")) != 0 {
		t.Fatal("the pending release is still waiting for its package")
	}
}

// ★ THE RELEASE PUBLISHED FOR EVERY TENANT IS NOT WITHDRAWN HERE. Withdrawing it would stop every tenant's devices of
// that kind at once; it is replaced by publishing another. An enforcing Edge refuses, as it refuses publishing.
func TestTheSharedReleaseIsNotWithdrawnAndAnEdgeRefuses(t *testing.T) {
	h := newWithdrawHarness(t, false)
	h.publishActive(t, agentUpdateCatalogueScope, "0.5.4")
	code, body := h.withdraw(t, "", "platform=windows&arch=amd64")
	if code != http.StatusConflict || body["code"] != agentUpdateWithdrawNotATenantCode {
		t.Fatalf("a withdrawal outside a tenant was not refused with its code: HTTP %d %v", code, body)
	}
	if v := h.offered(t, agentUpdateCatalogueScope); v != "0.5.4" {
		t.Fatalf("the shared release was touched: %s", v)
	}
	if _, err := h.store.WithdrawTenantTarget(context.Background(), agentUpdateCatalogueScope, "windows", "amd64"); err == nil {
		t.Fatal("the store withdrew the shared release")
	}
	if code, _ := h.withdraw(t, "tenant_a", "platform=linux&arch=amd64"); code != http.StatusBadRequest {
		t.Fatalf("an unknown kind of device was not refused: HTTP %d", code)
	}
	if code, _ := h.withdraw(t, "tenant_a", "platform=windows&arch=amd64&expected_tenant_id=tenant_b"); code != http.StatusConflict {
		t.Fatalf("a changed scope was not refused: HTTP %d", code)
	}
	edge := newWithdrawHarness(t, true)
	edge.publishActive(t, "tenant_a", "0.6.0")
	if code, _ := edge.withdraw(t, "tenant_a", "platform=windows&arch=amd64"); code != http.StatusConflict {
		t.Fatalf("an enforcing Edge withdrew a release: HTTP %d", code)
	}
}
