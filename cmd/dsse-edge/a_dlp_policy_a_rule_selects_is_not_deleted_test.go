package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// A policy a rule selects is refused with the rules' names; one no rule selects is deleted.
func TestADLPPolicyARuleSelectsIsNotDeleted(t *testing.T) {
	s := newDLPPolicyObjectStore()
	s.Upsert(policyLibraryFixture("own", "protect"))
	s.Upsert(policyLibraryFixture("own", "spare"))
	s.SetSelectedBy(func(tenant, id string) []string {
		if tenant == "own" && id == "protect" {
			return []string{"Block uploads to file sharing"}
		}
		return nil
	})
	w := libraryRequest(policyLibraryHandler(s, nil, nil), "DELETE", "/admin/dlp-policies?id=protect", "", "own")
	var body struct {
		Code  string   `json:"code"`
		Rules []string `json:"rules"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != 409 || body.Code != "policy_in_use" || len(body.Rules) != 1 || body.Rules[0] != "Block uploads to file sharing" {
		t.Fatalf("deleting a selected policy: %d %s", w.Code, w.Body)
	}
	if _, ok := s.Get("own", "protect"); !ok {
		t.Fatal("a refused delete removed the policy")
	}
	if w := libraryRequest(policyLibraryHandler(s, nil, nil), "DELETE", "/admin/dlp-policies?id=spare", "", "own"); w.Code != 200 {
		t.Fatalf("deleting a policy no rule selects: %d %s", w.Code, w.Body)
	}
}

func TestInternetAccessRuleShowsMissingDLPPolicyUntilEdited(t *testing.T) {
	tenant := testEvaluator().PolicyBundle.TenantID
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: tenant, AdminAuth: newAdminAuthStore()})
	post := func(path, body string) {
		t.Helper()
		resp := doAdmin(t, h, "POST", path, body)
		if resp.Code != 200 {
			t.Fatalf("POST %s: %d %s", path, resp.Code, resp.Body)
		}
	}
	post("/admin/dlp-policies", `{"id":"replacement","name":"Replacement","identifiers":["credit_card"],"on_match":"block"}`)
	rule := `{"id":"uploads","name":"Uploads","plane":"egress","priority":4,"source":["*"],"destination":["*"],"action":{"access":"allow","inspection":"inspect","dlp":{"policy_id":"removed"}}}`
	for _, tc := range []struct{ id, warning string }{{"removed", "missing"}, {"replacement", ""}} {
		post("/admin/rules", strings.Replace(rule, "removed", tc.id, 1))
		resp := doAdmin(t, h, "GET", "/admin/egress-effective-rules", "")
		var list effectiveEgressRuleListResponse
		if err := json.Unmarshal(resp.Body.Bytes(), &list); err != nil || resp.Code != 200 {
			t.Fatalf("effective rules: %d %s", resp.Code, resp.Body)
		}
		found := false
		for _, row := range list.Rules {
			if row.ID == "uploads" && row.Rule != nil && row.Rule.TenantID == tenant && row.Rule.Action.DLP != nil && row.Rule.Action.DLP.PolicyID == tc.id {
				found = true
				if !row.Editable || row.DLPPolicyWarning != tc.warning {
					t.Fatalf("rule using %s: %+v", tc.id, row)
				}
			}
		}
		if !found {
			t.Fatalf("missing saved reference %s from rule list", tc.id)
		}
	}
}

// The server wires the question to the rules it enforces: Internet Access rules whose DLP names the policy.
func TestTheServerAsksItsRulesWhichSelectADLPPolicy(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	at := strings.Index(text, "dlpPolicyObjects.SetSelectedBy(")
	if at < 0 || !strings.Contains(text[at:at+400], "ruleStore.List(tenant, policyrule.PlaneEgress)") || !strings.Contains(text[at:at+400], "rule.Action.DLP.PolicyID") {
		t.Fatal("the DLP policy store is not told which rules select a policy")
	}
}
