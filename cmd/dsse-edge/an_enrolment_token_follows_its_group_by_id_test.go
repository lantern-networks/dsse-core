package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/enrolltoken"
)

// A token issued for Finance records the group's id. Finance is renamed Accounting while the token is unused: the
// rename is not refused for it, the token is listed under Accounting, and the device it enrols joins Accounting.
// A token issued before ids were recorded names Finance by name alone, and still holds the rename back.
func TestATokenIssuedForAGroupFollowsItsRename(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	code, body := call("POST", "/admin/enrolment-tokens", map[string]any{"label": "kitting", "group": "Finance", "group_id": f.finance.ID, "expires_in_hours": 24})
	if code != 200 {
		t.Fatalf("issue: %d %v", code, body)
	}
	issued, _ := body["token"].(map[string]any)
	if issued["group_id"] != f.finance.ID || issued["group"] != "Finance" {
		t.Fatalf("the issued token does not carry its group's id: %v", issued)
	}
	// A request that names the group without its id records the id the registry gives.
	if code, body := call("POST", "/admin/enrolment-tokens", map[string]any{"group": "finance", "expires_in_hours": 24}); code != 200 {
		t.Fatalf("issue by name: %d %v", code, body)
	} else if tok, _ := body["token"].(map[string]any); tok["group_id"] != f.finance.ID || tok["group"] != "Finance" {
		t.Fatalf("a token issued by name does not carry the group's id: %v", tok)
	}

	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"}); code != 200 {
		t.Fatalf("a token that carries the group's id held the rename back: %d %v", code, body)
	}
	code, body = call("GET", "/admin/enrolment-tokens", nil)
	if code != 200 {
		t.Fatalf("list: %d %v", code, body)
	}
	listed, _ := body["tokens"].([]any)
	if len(listed) != 2 {
		t.Fatalf("listed %d tokens", len(listed))
	}
	for _, raw := range listed {
		if tok, _ := raw.(map[string]any); tok["group"] != "Accounting" {
			t.Fatalf("a token is listed under %v, not the name its group has now", tok["group"])
		}
	}

	// A token issued before ids were recorded names the group by its name alone.
	now := time.Now().UTC()
	legacy, _, err := f.tokens.Issue(enrolltoken.DefaultPolicy(), namedGroupTenant, "Accounting", "", "steering-admin", "admin", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	code, body = call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Treasury"})
	if code != 409 || body["code"] != groupHasEnrolmentTokensCode || !slices.Equal(toStrings(body["enrolment_tokens"]), []string{legacy.ID}) {
		t.Fatalf("a token without an id did not hold the rename back, or the ones with an id did: %d %v", code, body)
	}
	// A delete is still refused while any unused token names the group, by its id or by its name.
	if code, body := call("DELETE", "/admin/device-groups/"+f.finance.ID, nil); code != 409 || len(toStrings(body["enrolment_tokens"])) != 3 {
		t.Fatalf("a delete with unused tokens: %d %v", code, body)
	}
}

// The device a token enrols joins the group with the token's id under the name it has when the token is spent, and
// is refused, with the token left unspent, once no group of the organization has that id.
func TestAnEnrolmentJoinsTheGroupTheTokenNamesByID(t *testing.T) {
	ledger := enrolledinventory.NewLedger()
	mux, tokens, _ := newTokenEnrolTestMuxWith(t, ledger, nil)
	stamp := time.Now().UTC().Format(time.RFC3339)
	finance, err := ledger.CreateGroup("Finance", "tenant_test", "", "", stamp)
	if err != nil {
		t.Fatal(err)
	}
	// Another organization's group with the same id cannot be reached: ids are the registry's own, so only the
	// organization is checked here.
	sales, err := ledger.CreateGroup("Sales", "tenant_test", "", "", stamp)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_, renamedSecret, err := tokens.IssueForGroup(enrolltoken.DefaultPolicy(), "tenant_test", "Finance", finance.ID, "", "adm_alice", "", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	gone, goneSecret, err := tokens.IssueForGroup(enrolltoken.DefaultPolicy(), "tenant_test", "Sales", sales.ID, "", "adm_alice", "", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	accounting := "Accounting"
	if _, _, err := ledger.UpdateGroup(finance.ID, &accounting, nil, nil, stamp); err != nil {
		t.Fatal(err)
	}
	if code, resp := enrolPost(t, mux, "laptop-fin", renamedSecret); code != http.StatusOK || resp.Group != "Accounting" {
		t.Fatalf("the device did not join the renamed group: %d group=%q err=%q", code, resp.Group, resp.Error)
	}
	if g, _ := ledger.GroupFor("laptop-fin"); g != "Accounting" {
		t.Fatalf("the device is recorded in %q", g)
	}

	if removed, err := ledger.DeleteGroup(sales.ID); err != nil || !removed {
		t.Fatalf("delete: %v %v", removed, err)
	}
	// A later group given the old name is another group.
	if _, err := ledger.CreateGroup("Sales", "tenant_test", "", "", stamp); err != nil {
		t.Fatal(err)
	}
	if code, resp := enrolPost(t, mux, "laptop-sales", goneSecret); code != http.StatusForbidden || resp.CertPEM != "" {
		t.Fatalf("a token whose group is gone enrolled a device: %d group=%q", code, resp.Group)
	}
	if _, ok := ledger.GroupFor("laptop-sales"); ok {
		t.Fatal("the refused device was recorded")
	}
	for _, tok := range tokens.List("tenant_test") {
		if tok.ID == gone.ID && tok.UsedAt != "" {
			t.Fatal("the refused enrolment spent the token")
		}
	}
}

// An Edge reports the name from its own copy of the registry, which can be older than a rename made at the control
// plane; the control plane records the device under the name the group with the reported id has there.
func TestAnEnrolmentReportIsRecordedUnderTheGroupsNameNow(t *testing.T) {
	ledger := enrolledinventory.NewLedger()
	stamp := time.Now().UTC().Format(time.RFC3339)
	finance, err := ledger.CreateGroup("Finance", "tenant_a", "", "", stamp)
	if err != nil {
		t.Fatal(err)
	}
	accounting := "Accounting"
	if _, _, err := ledger.UpdateGroup(finance.ID, &accounting, nil, nil, stamp); err != nil {
		t.Fatal(err)
	}
	made, err := ledger.EnrollGroupForTenant("new-device", "tenant_a", "tenant_a", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	h := http.NewServeMux()
	registerEnrolmentReportRoute(h, ledger, nil, "", true, nil)
	req := httptest.NewRequest("POST", "/enrolment-report", strings.NewReader(`{"identity":"new-device","tenant_id":"tenant_a","group":"Finance","group_id":"`+
		finance.ID+`","registration":"`+made.Registration+`","grant":0}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("report: %d %s", w.Code, w.Body.String())
	}
	if g, _ := ledger.GroupFor("new-device"); g != "Accounting" {
		t.Fatalf("the reported device is recorded in %q", g)
	}
}
