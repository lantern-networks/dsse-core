package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/tenantrestriction"
)

// A rule written on Internet Access compiles to a policy with no inspection profile, and a new deployment has no
// profile at all. The restriction was shown as on and never reached the service, because the plan asked for one;
// the test beside this one supplies a profile, so it could not see it. This one drives the request handler with
// what a deployment really holds, and reads what the service received and what the access log says.
func TestARuleFromTheConsoleCarriesTheTenantRestriction(t *testing.T) {
	defer func(was bool) { accessLogAllDecisions = was }(accessLogAllDecisions)
	accessLogAllDecisions = true // what the command starts with
	const context = "22222222-2222-4222-8222-222222222222"
	allowed := map[string]string{"google_workspace": "company.example", "microsoft_365": "company.example", "anthropic_claude": "11111111-1111-4111-8111-111111111111", "openai_chatgpt": "wsp_Aa123"}
	restrictionHeaders := []string{"X-GoogApps-Allowed-Domains", "Restrict-Access-To-Tenants", "Restrict-Access-Context", "anthropic-allowed-org-ids", "chatgpt-allowed-workspace-id", tenantrestriction.PersonalMicrosoftHeader}

	send := func(t *testing.T, provider, host, flowTenant, method string, on bool) (http.Header, string) {
		t.Helper()
		store := policy.NewStore(nil)
		_ = store.SetRuntimeStatePath(filepath.Join(t.TempDir(), "admin.json"))
		value, ctxID := allowed[provider], context
		patch := policy.TenantRestrictionPatch{AllowedValue: &value, Enabled: &on}
		if provider == "microsoft_365" {
			patch.ContextTenantID = &ctxID
		}
		if err := store.SaveTenantRestriction("customer", provider, patch); err != nil {
			t.Fatal(err)
		}
		for _, tenant := range []string{"customer", "different"} {
			store.ReplaceTenant(tenant, []model.Policy{{ID: "rule-egress-allow-any", TenantID: tenant, Status: "active", Priority: 50, Conditions: map[string]any{"destination_port": "443"}, Action: model.PolicyAction{Decision: "allow"}}}, time.Now())
		}
		dir := t.TempDir()
		writer, err := logs.NewWriter(dir)
		if err != nil {
			t.Fatal(err)
		}
		var got http.Header
		h := newEdgeSWGHTTPEgressHandler(edgeSWGHTTPEgressHandlerConfig{
			Evaluator: decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: "tenant_default"}}, PolicyStore: store,
			Writer: writer, DeviceStore: devicestore.NewStore(), DeviceAuthenticatedInProcess: true,
			DecisionStore: newAccessDecisionStore(), InspectionEvents: newInspectionEventStore(),
			ProxyClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				got = r.Header.Clone()
				return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			})},
		})
		r := httptest.NewRequest(method, edgeplane.EdgeSWGHTTPEgressPath, nil)
		r.Header.Set(edgeplane.EdgeSWGHTTPEgressTargetURLHeader, "https://"+host+"/")
		r.Header.Set(tenantrestriction.Providers()[0].Header, "forged.example")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(edgeplane.WithTransportDevice(edgeplane.WithFlowTenant(r.Context(), flowTenant), "dev-1")))
		writer.Close()
		if w.Code != http.StatusNoContent || got == nil {
			t.Fatalf("%s for %s: status %d (%s)", host, flowTenant, w.Code, w.Body.String())
		}
		var log strings.Builder
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.Contains(filepath.Base(p), "access") {
				raw, _ := os.ReadFile(p)
				log.Write(raw)
			}
			return nil
		})
		return got, log.String()
	}
	const sentCode, sentFlag = `"swg_tenant_restriction_header_injection_planned"`, `"swg_tenant_restriction_header_injection_applied":true`

	for _, c := range []struct {
		provider, host string
		want           map[string]string
	}{
		{"google_workspace", "gemini.google.com", map[string]string{"X-GoogApps-Allowed-Domains": "company.example"}},
		{"google_workspace", "accounts.google.com", map[string]string{"X-GoogApps-Allowed-Domains": "company.example"}},
		{"microsoft_365", "login.microsoftonline.com", map[string]string{"Restrict-Access-To-Tenants": "company.example", "Restrict-Access-Context": context}},
		{"microsoft_365", "login.live.com", map[string]string{tenantrestriction.PersonalMicrosoftHeader: "restrict-msa"}},
		{"anthropic_claude", "claude.ai", map[string]string{"anthropic-allowed-org-ids": allowed["anthropic_claude"]}},
		{"openai_chatgpt", "chatgpt.com", map[string]string{"chatgpt-allowed-workspace-id": allowed["openai_chatgpt"]}},
	} {
		t.Run(c.host, func(t *testing.T) {
			check := func(got http.Header, want map[string]string) {
				t.Helper()
				for _, name := range restrictionHeaders {
					if got.Get(name) != want[name] {
						t.Errorf("%s = %q, want %q", name, got.Get(name), want[name])
					}
				}
			}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				got, log := send(t, c.provider, c.host, "customer", method, true)
				check(got, c.want)
				if !strings.Contains(log, sentCode) || !strings.Contains(log, sentFlag) {
					t.Errorf("the access log does not say the header went out: %s", log)
				}
				if strings.Contains(log, allowed[c.provider]) {
					t.Errorf("the access log holds the allowed value: %s", log)
				}
			}
			for name, s := range map[string]struct {
				tenant string
				on     bool
			}{"turned off": {"customer", false}, "another organization": {"different", true}} {
				got, log := send(t, c.provider, c.host, s.tenant, http.MethodGet, s.on)
				check(got, nil)
				if log == "" || strings.Contains(log, sentCode) || strings.Contains(log, sentFlag) {
					t.Errorf("%s: the access log says a header went out, or says nothing: %s", name, log)
				}
			}
		})
	}
	// A site no restriction covers gets none.
	got, log := send(t, "google_workspace", "files.example", "customer", http.MethodGet, true)
	for _, name := range restrictionHeaders {
		if got.Get(name) != "" {
			t.Errorf("files.example received %s", name)
		}
	}
	if strings.Contains(log, sentCode) {
		t.Errorf("files.example: %s", log)
	}
}
