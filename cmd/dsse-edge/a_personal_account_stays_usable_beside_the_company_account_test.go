package main

import (
	"bytes"
	"compress/gzip"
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

const (
	companyOrg  = "11111111-1111-4111-8111-111111111111"
	personalOrg = "99999999-9999-4999-8999-999999999999"
	cardList    = `{"text":"4111 1111 1111 1111"}`
)

// recordingWithoutRestriction is a deployment whose one rule lets every account use the services, blocks a list, and
// only records it on the company account.
func recordingWithoutRestriction(t *testing.T, answer func(*http.Request) *http.Response) (*policy.Store, func(device, method, target, body string, header ...string) (int, http.Header, map[string]any)) {
	t.Helper()
	store := policy.NewStore(nil)
	_ = store.SetRuntimeStatePath(filepath.Join(t.TempDir(), "admin.json"))
	for provider, patch := range companySettings {
		if err := store.SaveTenantRestriction("customer", provider, patch); err != nil {
			t.Fatal(err)
		}
	}
	rule := policyrule.Rule{ID: "r", TenantID: "customer", Plane: policyrule.PlaneEgress, Status: policyrule.StatusActive, Priority: 10, Source: []string{policyrule.SubjectAny},
		Destination: []string{"bi-grp-anthropic", "bi-grp-openai", "bi-grp-google_workspace", "bi-grp-microsoft_365"},
		Action:      policyrule.Action{Access: policyrule.AccessAllow, Inspection: policyrule.InspectionInspect, DLP: &model.DLPSpec{PolicyID: "lists", CompanyAccountRecordOnly: true}}}
	store.SetCompiledPolicies("customer", policyrule.CompileEgressPolicies("customer", []policyrule.Rule{rule}, builtInDestinations{}))
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	events := newInspectionEventStore()
	var got http.Header
	seen := map[string]bool{}
	h := newEdgeSWGHTTPEgressHandler(edgeSWGHTTPEgressHandlerConfig{
		Evaluator: decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: "tenant_default"}}, PolicyStore: store,
		Writer: writer, DeviceStore: devicestore.NewStore(), DeviceAuthenticatedInProcess: true, DLPPolicies: oneDLPPolicy{onMatch: "block"},
		DecisionStore: newAccessDecisionStore(), InspectionEvents: events,
		ProxyClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			got = r.Header.Clone()
			_, _ = io.Copy(io.Discard, r.Body)
			return answer(r), nil
		})},
	})
	return store, func(device, method, target, body string, header ...string) (int, http.Header, map[string]any) {
		got = nil
		r := httptest.NewRequest(method, edgeplane.EdgeSWGHTTPEgressPath, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(edgeplane.EdgeSWGHTTPEgressTargetURLHeader, target)
		for i := 0; i < len(header); i += 2 {
			r.Header.Add(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(edgeplane.WithTransportDevice(edgeplane.WithFlowTenant(r.Context(), "customer"), device)))
		var finding map[string]any
		for _, e := range events.ListByTenant("customer") {
			if seen[e.ID] {
				continue
			}
			seen[e.ID] = true
			if *e.FindingType == "dlp_match" {
				finding = e.Metadata
			} else {
				t.Errorf("%s: recorded %s, though nothing is restricted", target, *e.FindingType)
			}
		}
		return w.Code, got, finding
	}
}

func answered(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
}

// Every account may use the service. The same list is recorded on the company account and blocked on any other, and only
// a request that says it is for the company account is held to it.
func TestAPersonalAccountStaysUsableBesideTheCompanyAccount(t *testing.T) {
	_, send := recordingWithoutRestriction(t, func(*http.Request) *http.Response { return answered(http.StatusNoContent, "") })
	const orgIDs, workspaces = "anthropic-allowed-org-ids", "chatgpt-allowed-workspace-id"
	rpc := "https://claude.ai/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/PerformAction"
	for _, c := range []struct {
		target  string
		header  []string
		company bool
		sent    string // the restriction the request must carry
	}{
		{rpc, []string{"x-organization-uuid", companyOrg}, true, orgIDs},
		{rpc, []string{"x-organization-uuid", strings.ToUpper(companyOrg)}, true, orgIDs},
		{rpc, []string{"x-organization-uuid", personalOrg}, false, ""},
		{rpc, []string{"x-organization-uuid", companyOrg, "x-organization-uuid", personalOrg}, false, ""},
		{rpc, nil, false, ""},
		{rpc, []string{orgIDs, companyOrg}, false, ""},
		{"https://claude.ai/api/" + companyOrg + "/upload", nil, true, orgIDs},
		{"https://claude.ai/api/organizations/" + companyOrg + "/chat_conversations/x/completion", nil, true, orgIDs},
		{"https://claude.ai/api/" + personalOrg + "/upload", nil, false, ""},
		{"https://claude.ai/api/" + personalOrg + "/upload", []string{"x-organization-uuid", companyOrg}, false, ""},
		{"https://claude.ai/api/convert/" + companyOrg, nil, false, ""},
		{"http://claude.ai/api/" + companyOrg + "/upload", nil, false, ""},
		{"https://a.claudeusercontent.com/api/" + companyOrg + "/upload", nil, false, ""},
		{"https://chatgpt.com/backend-api/f/conversation", []string{"chatgpt-account-id", "wsp_Aa123"}, true, workspaces},
		{"https://chatgpt.com/backend-api/f/conversation", []string{"chatgpt-account-id", personalOrg}, false, ""},
		{"https://chatgpt.com/backend-api/f/conversation", nil, false, ""},
		{"https://chatgpt.com/backend-anon/f/conversation", []string{"chatgpt-account-id", "wsp_Aa123"}, false, ""},
		{"https://files.oaiusercontent.com/f", []string{"chatgpt-account-id", "wsp_Aa123"}, false, ""},
		{"https://company-my.sharepoint.com/upload", nil, true, ""},
		{"https://onedrive.live.com/upload", nil, false, ""},
		{"https://push.clients6.google.com/upload/", nil, false, ""},
	} {
		status, sent, finding := send("dev-1", http.MethodPost, c.target, cardList, c.header...)
		want, action := http.StatusForbidden, "block"
		if c.company {
			want, action = http.StatusNoContent, "observe"
		}
		if status != want || finding["dlp_action"] != action || (finding["dlp_company_account"] == true) != c.company {
			t.Errorf("%s %v: status %d, finding %v", c.target, c.header, status, finding)
		}
		if c.company {
			for _, name := range []string{orgIDs, workspaces} {
				if (sent.Get(name) != "") != (name == c.sent) {
					t.Errorf("%s %v: sent %s %q", c.target, c.header, name, sent.Get(name))
				}
			}
			continue
		}
		// An ordinary question passes, and goes out without a restriction that would shut the person out.
		status, sent, finding = send("dev-1", http.MethodPost, c.target, `{"text":"2+3"}`, c.header...)
		if status != http.StatusNoContent || finding != nil || sent.Get(orgIDs)+sent.Get(workspaces) != "" {
			t.Errorf("%s %v: an ordinary question: status %d, sent %v", c.target, c.header, status, sent)
		}
	}
}

// ChatGPT takes a file at an address it gave out beforehand. The file follows the account that asked for the address, on
// the device that asked.
func TestAFileFollowsTheChatGPTAccountThatAskedForItsAddress(t *testing.T) {
	const address = "https://sdmnt.oaiusercontent.com/files/1/raw?se=2026&sig=a%2Fb"
	give, coding := address, ""
	body := func() string { return `{"status":"success","upload_url":"` + give + `","file_id":"f"}` }
	store, send := recordingWithoutRestriction(t, func(r *http.Request) *http.Response {
		if r.Method == http.MethodPut {
			return answered(http.StatusCreated, "")
		}
		resp := answered(http.StatusOK, body())
		if coding == "gzip" {
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			_, _ = z.Write([]byte(body()))
			_ = z.Close()
			resp.Body = io.NopCloser(&b)
			resp.Header.Set("Content-Encoding", "gzip")
		}
		return resp
	})
	ask := func(device, account string) {
		t.Helper()
		if status, _, _ := send(device, http.MethodPost, "https://chatgpt.com/backend-api/files", `{"file_name":"list.csv"}`, "chatgpt-account-id", account, "Accept-Encoding", "gzip"); status != http.StatusOK {
			t.Fatalf("asking for an address: %d", status)
		}
	}
	put := func(device, target string) bool {
		t.Helper()
		status, _, finding := send(device, http.MethodPut, target, cardList)
		passed := status == http.StatusCreated
		if passed != (finding["dlp_action"] == "observe") || finding == nil {
			t.Errorf("%s: status %d, finding %v", target, status, finding)
		}
		return passed
	}
	ask("dev-1", personalOrg)
	if put("dev-1", address) {
		t.Error("a file of a personal account passed")
	}
	ask("dev-1", "wsp_Aa123")
	if !put("dev-1", address) || !put("dev-1", address) {
		t.Error("a file of the company account was blocked")
	}
	if put("dev-2", address) || put("dev-1", strings.Replace(address, "sig=a", "sig=b", 1)) || put("dev-1", strings.Replace(address, "files/1", "files/2", 1)) {
		t.Error("another device, or another address, passed")
	}
	give, coding = strings.Replace(address, "files/1", "files/3", 1), "gzip"
	ask("dev-1", "wsp_Aa123")
	if !put("dev-1", give) {
		t.Error("an address in a compressed answer was not read")
	}
	// Taking the workspace out of the registration ends what was given out under it.
	other := "wsp_other"
	if err := store.SaveTenantRestriction("customer", "openai_chatgpt", policy.TenantRestrictionPatch{AllowedValue: &other}); err != nil {
		t.Fatal(err)
	}
	if put("dev-1", give) {
		t.Error("an address given out to a workspace that is no longer registered passed")
	}
	if err := store.SaveTenantRestriction("customer", "openai_chatgpt", companySettings["openai_chatgpt"]); err != nil {
		t.Fatal(err)
	}
	// Whatever the answer says, only ChatGPT's own file host counts.
	give, coding = "https://a.claudeusercontent.com/files/1", ""
	ask("dev-1", "wsp_Aa123")
	if put("dev-1", give) {
		t.Error("an address outside ChatGPT's file host passed")
	}
}

// The answer reaches the device as it came, whatever its length.
func TestTheAnswerWithTheAddressIsRelayedWhole(t *testing.T) {
	long := `{"pad":"` + strings.Repeat("x", companyUploadAnswerBytes) + `"}`
	dec := model.AccessDecision{TenantID: "customer", Actions: []model.DecisionAction{{Type: "dlp_inspect", Metadata: map[string]any{"record_only": true}}}}
	r := httptest.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/files", nil)
	for _, body := range []string{long, `{"upload_url":"https://a.oaiusercontent.com/f"}`, `not json`, ``} {
		resp := answered(http.StatusOK, body)
		(&companyUploads{}).learn(dec, "wsp_Aa123", "dev-1", http.MethodPost, r.URL, resp)
		if got, err := io.ReadAll(resp.Body); err != nil || string(got) != body {
			t.Errorf("%d bytes came back as %d: %v", len(body), len(got), err)
		}
	}
}
