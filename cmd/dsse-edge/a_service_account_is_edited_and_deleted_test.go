package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	nhi "github.com/lantern-networks/dsse-core/nhi"
)

// A service account could only be added or replaced whole: its expiry and the applications it may use could not
// be set, so every new account read High risk, and an account nobody needed could not be deleted. PATCH changes
// the fields it names; DELETE keeps the record revoked, so the deletion reaches every Edge, and leaves it out of
// the administrator's lists.
func TestAServiceAccountIsEditedAndDeleted(t *testing.T) {
	tenant := testEvaluator().PolicyBundle.TenantID
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	accounts := nhi.NewStore()
	outbox := &recordingAdminAuditOutboxDeadReader{}
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: connector.NewRegistry(), AdminAuth: newAdminAuthStore(), AdminAuditOutbox: outbox, NonHumanIdentities: accounts})
	riskOf := func(id string) (string, bool) {
		rec := doAdmin(t, handler, http.MethodGet, "/admin/non-human-identities/risk", "")
		var report nhi.RiskReport
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &report) != nil {
			t.Fatalf("risk report: %d %s", rec.Code, rec.Body.String())
		}
		for _, row := range report.Identities {
			if row.ID == id {
				return row.Severity, true
			}
		}
		return "", false
	}
	listed := func() []model.NonHumanIdentity {
		rec := doAdmin(t, handler, http.MethodGet, "/admin/non-human-identities", "")
		var list nhi.ListResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil {
			t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
		}
		return list.Identities
	}

	if rec := doAdmin(t, handler, http.MethodPost, "/admin/non-human-identities", `{"id":"ci-bot","name":"CI bot","nhi_type":"service_account","owner_user_id":"alice","status":"active"}`); rec.Code != http.StatusOK {
		t.Fatalf("add: %d %s", rec.Code, rec.Body.String())
	}
	if severity, _ := riskOf("ci-bot"); severity != "high" {
		t.Fatalf("a new account without expiry or applications reads %q, want high", severity)
	}

	// Edit: the fields named change, the rest stay.
	expires := time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	rec := doAdmin(t, handler, http.MethodPatch, "/admin/non-human-identities/ci-bot", `{"name":"Build bot","expires_at":"`+expires+`","allowed_application_ids":["payroll","payroll"," "]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body.String())
	}
	got := listed()
	if len(got) != 1 || got[0].Name != "Build bot" || got[0].OwnerUserID != "alice" || got[0].NHIType != "service_account" || got[0].Status != "active" ||
		got[0].ExpiresAt == nil || *got[0].ExpiresAt != expires || strings.Join(got[0].AllowedApplicationIDs, ",") != "payroll" {
		t.Fatalf("after the edit: %#v", got)
	}
	if severity, _ := riskOf("ci-bot"); severity != "medium" {
		t.Fatalf("an expiring account limited to an application reads %q, want medium (unused only)", severity)
	}
	if rec := doAdmin(t, handler, http.MethodPatch, "/admin/non-human-identities/ci-bot", `{"expires_at":null,"status":"suspended"}`); rec.Code != http.StatusOK {
		t.Fatalf("clearing the expiry: %d %s", rec.Code, rec.Body.String())
	}
	if got := listed(); got[0].ExpiresAt != nil || got[0].Status != "suspended" || got[0].Name != "Build bot" {
		t.Fatalf("after clearing the expiry: %#v", got[0])
	}
	for _, refused := range []struct{ path, body string }{
		{"/admin/non-human-identities/ci-bot", `{"status":"revoked"}`},
		{"/admin/non-human-identities/ci-bot", `{"tenant_id":"tenant_other"}`},
		{"/admin/non-human-identities/ci-bot", `{"expires_at":"tomorrow"}`},
		{"/admin/non-human-identities/ci-bot", `{"name":""}`},
	} {
		if rec := doAdmin(t, handler, http.MethodPatch, refused.path, refused.body); rec.Code != http.StatusBadRequest {
			t.Fatalf("PATCH %s: %d %s, want 400", refused.body, rec.Code, rec.Body.String())
		}
	}
	if rec := doAdmin(t, handler, http.MethodPatch, "/admin/non-human-identities/nobody", `{"name":"x"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("editing an account that does not exist: %d, want 404", rec.Code)
	}

	// Delete: revoked and kept, gone from the lists, the ID not given out again.
	if rec := doAdmin(t, handler, http.MethodDelete, "/admin/non-human-identities/ci-bot", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if got := listed(); len(got) != 0 {
		t.Fatalf("a deleted account is still listed: %#v", got)
	}
	if _, found := riskOf("ci-bot"); found {
		t.Fatal("a deleted account is still in the risk report")
	}
	kept, _ := accounts.List(context.Background(), tenant)
	if len(kept) != 1 || kept[0].Status != "revoked" || !nhi.Removed(kept[0]) {
		t.Fatalf("the store holds %#v, want the record kept, revoked and removed, so it reaches every Edge", kept)
	}
	if rec := doAdmin(t, handler, http.MethodDelete, "/admin/non-human-identities/ci-bot", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("deleting twice: %d, want 404", rec.Code)
	}
	if rec := doAdmin(t, handler, http.MethodPatch, "/admin/non-human-identities/ci-bot", `{"status":"active"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("editing a deleted account: %d, want 404", rec.Code)
	}
	rec = doAdmin(t, handler, http.MethodPost, "/admin/non-human-identities", `{"id":"ci-bot","name":"Again","nhi_type":"service_account","owner_user_id":"alice","status":"active"}`)
	var refusal map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &refusal)
	if rec.Code != http.StatusConflict || refusal["code"] != "account_removed" {
		t.Fatalf("adding under a deleted account's ID: %d %s, want 409 account_removed", rec.Code, rec.Body.String())
	}
	if kept, _ := accounts.List(context.Background(), tenant); kept[0].Status != "revoked" {
		t.Fatalf("the refused add changed the deleted account: %#v", kept[0])
	}
	delegation := `{"id":"grant-1","actor_nhi_id":"ci-bot","subject_user_id":"alice","tool_ids":["read_repo"],"status":"active"}`
	if rec := doAdmin(t, handler, http.MethodPost, "/admin/delegated-grants", delegation); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "service_account_not_found") {
		t.Fatalf("a delegation naming a deleted account: %d %s, want 400 service_account_not_found", rec.Code, rec.Body.String())
	}

	events := map[string]int{}
	for _, audit := range outbox.insertedAudits {
		events[audit.EventType]++
	}
	if events["non_human_identity_upserted"] != 3 || events["non_human_identity_removed"] != 1 {
		t.Fatalf("audit events = %v, want the add, two edits and the deletion", events)
	}
}
