package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// builtInDestinations resolves a rule's subjects as a deployment does: devices by ID, destinations from the catalog
// the product ships.
type builtInDestinations struct{}

func (builtInDestinations) SourceDeviceTokens(_ string, ids []string) []string { return ids }
func (builtInDestinations) ServicePorts(string, string) []int                  { return nil }
func (builtInDestinations) EndpointAddresses(_ string, ids []string) (out []string) {
	endpoints, groups := builtInCatalogAssets()
	for _, g := range groups {
		for _, id := range ids {
			if g.ID != id {
				continue
			}
			for _, e := range endpoints {
				for _, m := range g.StaticMembers {
					if e.ID == m {
						out = append(out, e.Address)
					}
				}
			}
		}
	}
	return out
}

type oneDLPPolicy struct{ onMatch, scope string }

func (p oneDLPPolicy) Get(_, id string) (model.DLPPolicyObject, bool) {
	return model.DLPPolicyObject{ID: id, Identifiers: []string{"credit_card"}, OnMatch: p.onMatch, MinCount: 1, InstanceScope: p.scope}, id == "lists"
}

var companySettings = map[string]policy.TenantRestrictionPatch{
	"google_workspace": {AllowedValue: stringPtr("company.example")},
	"microsoft_365":    {AllowedValue: stringPtr("company.example,company.onmicrosoft.com"), ContextTenantID: stringPtr("22222222-2222-4222-8222-222222222222")},
	"anthropic_claude": {AllowedValue: stringPtr("11111111-1111-4111-8111-111111111111")},
	"openai_chatgpt":   {AllowedValue: stringPtr("wsp_Aa123")},
}

// The restriction is off for the organization as a whole. One rule asks for it, for one device: that device's requests
// carry it and another device's do not. A list is stopped, except on the company account when the rule says so.
func TestARuleRestrictsAServiceToCompanyAccounts(t *testing.T) {
	const list = `{"text":"4111 1111 1111 1111"}`
	type sent struct {
		status  int
		header  http.Header
		finding map[string]any
	}
	send := func(t *testing.T, action policyrule.Action, settings map[string]policy.TenantRestrictionPatch, device, target string, dlpPolicy oneDLPPolicy) sent {
		t.Helper()
		if !strings.Contains(target, "://") {
			target = "https://" + target
		}
		store := policy.NewStore(nil)
		_ = store.SetRuntimeStatePath(filepath.Join(t.TempDir(), "admin.json"))
		for provider, patch := range settings {
			if err := store.SaveTenantRestriction("customer", provider, patch); err != nil {
				t.Fatal(err)
			}
		}
		rules := []policyrule.Rule{
			{ID: "company", TenantID: "customer", Plane: policyrule.PlaneEgress, Status: policyrule.StatusActive, Priority: 10, Source: []string{"dev-1"},
				Destination: []string{"bi-grp-anthropic", "bi-grp-openai", "bi-grp-google_workspace", "bi-grp-microsoft_365"}, Action: action},
			{ID: "rest", TenantID: "customer", Plane: policyrule.PlaneEgress, Status: policyrule.StatusActive, Priority: 50, Source: []string{policyrule.SubjectAny},
				Destination: []string{policyrule.SubjectAny}, Action: policyrule.Action{Access: policyrule.AccessAllow, Inspection: policyrule.InspectionInspect}},
		}
		store.SetCompiledPolicies("customer", policyrule.CompileEgressPolicies("customer", rules, builtInDestinations{}))
		writer, err := logs.NewWriter(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		var got http.Header
		events := newInspectionEventStore()
		h := newEdgeSWGHTTPEgressHandler(edgeSWGHTTPEgressHandlerConfig{
			Evaluator: decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: "tenant_default"}}, PolicyStore: store,
			Writer: writer, DeviceStore: devicestore.NewStore(), DeviceAuthenticatedInProcess: true, DLPPolicies: dlpPolicy,
			DecisionStore: newAccessDecisionStore(), InspectionEvents: events,
			ProxyClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				got = r.Header.Clone()
				_, _ = io.Copy(io.Discard, r.Body)
				return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			})},
		})
		r := httptest.NewRequest(http.MethodPost, edgeplane.EdgeSWGHTTPEgressPath, strings.NewReader(list))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(edgeplane.EdgeSWGHTTPEgressTargetURLHeader, target)
		r.Header.Set("chatgpt-allowed-workspace-id", "wsp_forged") // what a device claims never counts
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(edgeplane.WithTransportDevice(edgeplane.WithFlowTenant(r.Context(), "customer"), device)))
		out := sent{status: w.Code, header: got}
		for _, e := range events.ListByTenant("customer") {
			if *e.FindingType == "dlp_match" {
				out.finding = e.Metadata
			}
		}
		return out
	}
	allow := policyrule.Action{Access: policyrule.AccessAllow, Inspection: policyrule.InspectionInspect, SaaSTenantRestriction: true}
	block := oneDLPPolicy{onMatch: "block"}

	for target, header := range map[string]string{
		"claude.ai/api/chat": "anthropic-allowed-org-ids", "api.anthropic.com/v1/messages": "anthropic-allowed-org-ids",
		"chatgpt.com/backend-api/conversation": "chatgpt-allowed-workspace-id", "drive.google.com/": "X-GoogApps-Allowed-Domains",
		"login.microsoftonline.com/": "Restrict-Access-To-Tenants", "login.live.com/": "sec-Restrict-Tenant-Access-Policy",
		"company.sharepoint.com/": "",
	} {
		for _, device := range []string{"dev-1", "dev-2"} {
			got := send(t, allow, companySettings, device, target, block)
			if got.status != http.StatusNoContent {
				t.Fatalf("%s from %s: %d", target, device, got.status)
			}
			for _, name := range []string{"anthropic-allowed-org-ids", "chatgpt-allowed-workspace-id", "X-GoogApps-Allowed-Domains", "Restrict-Access-To-Tenants", "sec-Restrict-Tenant-Access-Policy"} {
				if want := name == header && device == "dev-1"; (got.header.Get(name) != "") != want {
					t.Errorf("%s from %s: %s = %q", target, device, name, got.header.Get(name))
				}
			}
		}
	}
	// Without the organization's accounts, the request is refused and does not go out unrestricted.
	if got := send(t, allow, nil, "dev-1", "claude.ai/", block); got.header != nil || got.status < 400 {
		t.Errorf("no accounts registered: status %d, sent %v", got.status, got.header != nil)
	}

	// ChatGPT does not apply the restriction to people who have not signed in, so the rule refuses that use itself, for
	// its own sources, and leaves the pages a person signs in from.
	plain := allow
	plain.SaaSTenantRestriction = false
	askFirst := allow
	askFirst.Access = policyrule.AccessAuthenticate
	for _, c := range []struct {
		action         policyrule.Action
		device, target string
		refused        bool
	}{
		{allow, "dev-1", "chatgpt.com/backend-anon/conversation", true}, {allow, "dev-1", "chatgpt.com/%62ackend-anon/me", true},
		{allow, "dev-1", "chatgpt.com/", false}, {allow, "dev-1", "chatgpt.com/auth/login", false}, {allow, "dev-1", "claude.ai/backend-anon", false},
		{allow, "dev-2", "chatgpt.com/backend-anon/conversation", false}, {plain, "dev-1", "chatgpt.com/backend-anon/conversation", false},
		{askFirst, "dev-1", "chatgpt.com/backend-anon/conversation", true},
	} {
		got := send(t, c.action, companySettings, c.device, c.target, oneDLPPolicy{})
		if (got.status == http.StatusForbidden && got.header == nil) != c.refused || !c.refused && got.status != http.StatusNoContent {
			t.Errorf("%s from %s: status %d, sent %t", c.target, c.device, got.status, got.header != nil)
		}
	}

	withDLP := func(recordOnly bool) policyrule.Action {
		a := allow
		a.DLP = &model.DLPSpec{PolicyID: "lists", CompanyAccountRecordOnly: recordOnly}
		return a
	}
	for target, company := range map[string]bool{
		"claude.ai/api/chat": true, "chatgpt.com/backend-api/conversation": true, "company.sharepoint.com/upload": true, "company-my.sharepoint.com/upload": true,
		"files.oaiusercontent.com/f": false, "a.claudeusercontent.com/f": false, "drive.google.com/upload": false,
		"other.sharepoint.com/upload": false, "onedrive.live.com/upload": false, "outlook.office.com/": false,
		"http://company.sharepoint.com/upload": false, "http://claude.ai/api/chat": false,
	} {
		for _, recordOnly := range []bool{false, true} {
			got := send(t, withDLP(recordOnly), companySettings, "dev-1", target, block)
			passes := company && recordOnly
			if (got.status == http.StatusNoContent) != passes {
				t.Errorf("%s, record only %t: status %d", target, recordOnly, got.status)
			}
			want := "block"
			if passes {
				want = "observe"
			}
			if got.finding["dlp_action"] != want || (got.finding["dlp_company_account"] == true) != passes {
				t.Errorf("%s, record only %t: finding %v", target, recordOnly, got.finding)
			}
		}
	}
	// A policy that applies to outside accounts only still leaves its record on the company account.
	if got := send(t, withDLP(true), companySettings, "dev-1", "claude.ai/", oneDLPPolicy{onMatch: "authenticate", scope: "personal"}); got.status != http.StatusNoContent || got.finding["dlp_action"] != "observe" {
		t.Errorf("status %d, finding %v", got.status, got.finding)
	}
}

// The accounts cannot be taken from under a rule in force, and can once the rule is gone.
func TestTheAccountsARuleRestrictsToAreNotTakenFromUnderIt(t *testing.T) {
	store := policy.NewStore(nil)
	_ = store.SetRuntimeStatePath(filepath.Join(t.TempDir(), "admin.json"))
	if store.TenantRestrictionUsable("customer", "anthropic_claude") {
		t.Fatal("usable before anything is registered")
	}
	save := func(value string, on bool) error {
		return store.SaveTenantRestriction("customer", "anthropic_claude", policy.TenantRestrictionPatch{AllowedValue: &value, Enabled: &on})
	}
	const org = "11111111-1111-4111-8111-111111111111"
	if err := save(org, false); err != nil || !store.TenantRestrictionUsable("customer", "anthropic_claude") || store.TenantRestrictionUsable("other", "anthropic_claude") {
		t.Fatal(err)
	}
	store.SetCompiledPolicies("customer", []model.Policy{{ID: "r", TenantID: "customer", SaaSTenantRestriction: []string{"anthropic_claude"}}})
	if err := save("", false); !errors.Is(err, policy.ErrTenantRestrictionInUse) {
		t.Fatalf("cleared from under the rule: %v", err)
	}
	if w := managedTRRequest(managedTRRoutes(t, store, ""), "customer", "POST", `{"provider":"anthropic_claude","allowed_value":""}`); w.Code != http.StatusConflict {
		t.Fatalf("status %d", w.Code)
	}
	if err := save(org, true); err != nil {
		t.Fatal(err)
	}
	store.SetCompiledPolicies("customer", nil)
	if err := save("", false); err != nil {
		t.Fatal(err)
	}
}
