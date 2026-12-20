package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policycandidate"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// Sites to Bypass showed a site as registered for as long as its candidate said "materialized", although the
// bypass is the Egress rule the registration wrote. With the rule gone, the site is decrypted again, and the screen
// must not say it is registered: it reads as approved, and registering it again writes the rule again.
func TestARegisteredSiteIsRegisteredOnlyWhileItsRuleExists(t *testing.T) {
	ctx := context.Background()
	tenant := testEvaluator().PolicyBundle.TenantID
	candidates, rules, assets := policycandidate.NewStore(), policyrule.NewStore(), assetcatalog.NewStore()
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, PolicyCandidateStore: candidates, RuleStore: rules, AssetStore: assets})
	call := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	approved := func(host string) policycandidate.Candidate {
		t.Helper()
		c, err := candidates.ObserveCertPinFailure(ctx, tenant, host, host, 443, "interception_handshake_rejected", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if c, _, err = candidates.Review(ctx, tenant, c.CandidateID, policycandidate.ReviewRequest{Decision: "approved"}, time.Now()); err != nil {
			t.Fatal(err)
		}
		return c
	}
	listed := func(query string) map[string]string {
		t.Helper()
		rec := call(http.MethodGet, "/admin/policy-candidates?candidate_type=bypass_policy"+query)
		if rec.Code != http.StatusOK {
			t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Candidates []policyCandidateView `json:"candidates"`
			Count      int                   `json:"count"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, c := range body.Candidates {
			out[c.Host] = c.Status
		}
		if body.Count != len(out) {
			t.Fatalf("count %d for %d rows", body.Count, len(out))
		}
		return out
	}
	one := func(c policycandidate.Candidate) string {
		t.Helper()
		rec := call(http.MethodGet, "/admin/policy-candidates/"+c.CandidateID)
		var got policycandidate.Candidate
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
			t.Fatalf("get = %d %s", rec.Code, rec.Body.String())
		}
		return got.Status
	}
	register := func(c policycandidate.Candidate) {
		t.Helper()
		if rec := call(http.MethodPost, "/admin/policy-candidates/"+c.CandidateID+"/materialize"); rec.Code != http.StatusOK {
			t.Fatalf("register %s = %d %s", c.Host, rec.Code, rec.Body.String())
		}
	}

	// Registered through the screen: the rule is written, and the site reads as registered.
	removed := approved("removed.example")
	register(removed)
	deleted := approved("deleted.example")
	register(deleted)
	// A registration that stopped after the candidate was saved: no rule was ever written.
	unwritten := approved("unwritten.example")
	if _, _, err := candidates.Materialize(ctx, tenant, unwritten.CandidateID, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := listed(""); got["removed.example"] != "materialized" || got["deleted.example"] != "materialized" {
		t.Fatalf("registered sites = %v", got)
	}

	// The rule removed where the candidate was not told: by another server of the control plane, or a bundle.
	if _, err := rules.DeleteContext(ctx, tenant, "certpin-rule-"+removed.CandidateID); err != nil {
		t.Fatal(err)
	}
	// The rule deleted in Internet Access.
	if rec := call(http.MethodDelete, "/admin/rules/certpin-rule-"+deleted.CandidateID); rec.Code != http.StatusOK {
		t.Fatalf("delete rule = %d %s", rec.Code, rec.Body.String())
	}

	got := listed("")
	for _, host := range []string{"removed.example", "deleted.example", "unwritten.example"} {
		if got[host] == "materialized" {
			t.Errorf("%s reads as registered with no rule: %v", host, got)
		}
	}
	if got["removed.example"] != "approved" || got["unwritten.example"] != "approved" {
		t.Fatalf("a registration without its rule = %v, want approved (accepted, not in effect)", got)
	}
	if s := one(removed); s != "approved" {
		t.Fatalf("the candidate read alone = %q, want approved", s)
	}
	// A filter is applied to the status as read.
	if got := listed("&status=materialized"); len(got) != 0 {
		t.Fatalf("status=materialized lists %v", got)
	}
	if got := listed("&status=approved"); got["removed.example"] != "approved" || got["unwritten.example"] != "approved" {
		t.Fatalf("status=approved lists %v", got)
	}

	// Registering again writes the rule again, and the site reads as registered.
	register(removed)
	if _, ok := rules.Get(tenant, "certpin-rule-"+removed.CandidateID); !ok {
		t.Fatal("registering again did not write the rule")
	}
	if got := listed(""); got["removed.example"] != "materialized" {
		t.Fatalf("registered again = %v", got)
	}
	// The stored history is not rewritten by reading it.
	if stored, _, _ := candidates.Get(ctx, tenant, unwritten.CandidateID); stored.Status != "materialized" {
		t.Fatalf("reading rewrote the stored status: %q", stored.Status)
	}
}
