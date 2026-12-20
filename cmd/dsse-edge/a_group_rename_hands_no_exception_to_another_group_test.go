package main

import (
	"slices"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolltoken"
	"github.com/lantern-networks/dsse-core/model"
)

// Review R2-4 and R2-5 (2026-12-18). Three ways an incoming exception or an enrolment token, written for one device
// group, reached another after the group was renamed: an editor opened before the rename saved the old name back,
// a group renamed to "*" (which every Windows device applies) carried its allow to every device, and a token issued
// before the rename enrolled its device into the old name, outside the group's deny.

func TestAnEditorOpenedBeforeARenameCannotPutTheExceptionBackOnTheOldName(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	if err := f.incoming.SetServerInitiatedEnabledConfirmed(namedGroupTenant, true); err != nil {
		t.Fatal(err)
	}
	// The editor is opened: it offers Finance, by its id.
	exception := map[string]any{"id": "in_allow", "source_server": "10.0.9.9", "device_group": "Finance", "device_group_id": f.finance.ID,
		"business_owner": "facilities", "mode": "allow", "protocol": "tcp", "port": 3389,
		"expires_at": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 200 {
		t.Fatalf("save: %d %v", code, body)
	}
	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"}); code != 200 {
		t.Fatalf("rename: %d %v", code, body)
	}
	if got := f.incomingGroup(t, namedGroupTenant, "in_allow"); got != "Accounting" {
		t.Fatalf("the rename left the exception on %q", got)
	}

	// The same editor, still showing Finance, saves another change.
	exception["business_owner"] = "it"
	code, body := call("POST", "/admin/legacy-exceptions", exception)
	if code != 409 || body["code"] != incomingDeviceGroupStaleCode {
		t.Fatalf("a save from before the rename: %d %v", code, body)
	}
	// The API, naming a group the organization no longer has.
	delete(exception, "device_group_id")
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 409 || body["code"] != incomingDeviceGroupStaleCode {
		t.Fatalf("a save naming a group nobody has: %d %v", code, body)
	}
	// A group given the old name since then is another group: the editor's id still does not carry the name.
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := f.ledger.CreateGroup("Finance", namedGroupTenant, "", "", now); err != nil {
		t.Fatal(err)
	}
	exception["device_group_id"] = f.finance.ID
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 409 || body["code"] != incomingDeviceGroupStaleCode {
		t.Fatalf("a save from before the rename, after a new group took the old name: %d %v", code, body)
	}
	if got := f.incomingGroup(t, namedGroupTenant, "in_allow"); got != "Accounting" {
		t.Fatalf("a refused save moved the exception to %q", got)
	}
	if _, err := f.ledger.EnrollGroup("laptop-newfin", namedGroupTenant, "Finance", "", now); err != nil {
		t.Fatal(err)
	}
	if got := rulesFor(f.deviceExport(t, "laptop-newfin")); len(got) != 0 {
		t.Fatalf("the new group of the old name received %v", got)
	}

	// An editor opened now offers Accounting by the same id, and saves.
	exception["device_group"] = "Accounting"
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 200 {
		t.Fatalf("a save from an editor opened after the rename: %d %v", code, body)
	}
	// A save that keeps the group it had needs no id (an exception written before ids were sent).
	delete(exception, "device_group_id")
	exception["business_owner"] = "facilities"
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 200 {
		t.Fatalf("a save that keeps the group: %d %v", code, body)
	}
}

func TestNoGroupIsNamedEveryDevice(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_allow", SourceServer: "10.0.9.9", DeviceGroup: "Finance", Mode: "allow", Protocol: "tcp", Port: 3389})
	for _, name := range []string{"*", " * "} {
		if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": name}); code != 409 {
			t.Fatalf("rename to %q: %d %v", name, code, body)
		}
		if code, body := call("POST", "/admin/device-groups", map[string]any{"name": name}); code != 409 {
			t.Fatalf("create %q: %d %v", name, code, body)
		}
	}
	if got := f.incomingGroup(t, namedGroupTenant, "in_allow"); got != "Finance" {
		t.Fatalf("a refused rename moved the exception to %q", got)
	}
	if got := f.scopeOf(t, "sx_fin", namedGroupTenant); got != "Finance" {
		t.Fatalf("a refused rename moved the exclusion to %q", got)
	}
	// An exception for every device is not moved by renaming a group (one named "*" before the name was refused).
	if _, _, err := f.incoming.RenameLegacyExceptionDeviceGroupContext(t.Context(), namedGroupTenant, "Finance", "*"); err == nil {
		t.Fatal("exceptions were moved onto \"*\"")
	}
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_every", SourceServer: "10.0.8.8", DeviceGroup: "*", Mode: "deny"})
	if before, _, err := f.incoming.RenameLegacyExceptionDeviceGroupContext(t.Context(), namedGroupTenant, "*", "Finance"); err != nil || len(before) != 0 {
		t.Fatalf("an exception for every device was moved to one group: %v %v", before, err)
	}
	if got := f.incomingGroup(t, namedGroupTenant, "in_every"); got != "*" {
		t.Fatalf("the exception for every device now names %q", got)
	}
}

func TestAGroupAnUnusedTokenNamesKeepsItsName(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	now := time.Now().UTC()
	tok, _, err := f.tokens.Issue(enrolltoken.DefaultPolicy(), namedGroupTenant, "finance", "kitting", "steering-admin", "admin", now.Add(24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	// Another organization's token for its own Finance holds nothing here.
	if _, _, err := f.tokens.Issue(enrolltoken.DefaultPolicy(), "tenant_other", "Finance", "", "other-admin", "other", now.Add(24*time.Hour), now); err != nil {
		t.Fatal(err)
	}

	code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"})
	if code != 409 || body["code"] != groupHasEnrolmentTokensCode || !slices.Equal(toStrings(body["enrolment_tokens"]), []string{tok.ID}) {
		t.Fatalf("rename with an unused token: %d %v", code, body)
	}
	if got := f.scopeOf(t, "sx_fin", namedGroupTenant); got != "Finance" {
		t.Fatalf("a refused rename moved the exclusion to %q", got)
	}
	// A rename that keeps the name (its case) does not strand the token.
	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"description": "kept"}); code != 200 {
		t.Fatalf("an edit that keeps the name: %d %v", code, body)
	}
	if _, ok := f.tokens.Revoke(tok.ID, "steering-admin", now); !ok {
		t.Fatal("revoke")
	}
	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"}); code != 200 {
		t.Fatalf("rename once the token is revoked: %d %v", code, body)
	}
}

func TestAGroupAnUnusedTokenNamesIsNotDeleted(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	now := time.Now().UTC().Format(time.RFC3339)
	g, err := f.ledger.CreateGroup("Kitting", namedGroupTenant, "", "", now)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	tok, _, err := f.tokens.Issue(enrolltoken.DefaultPolicy(), namedGroupTenant, "Kitting", "", "steering-admin", "admin", at.Add(24*time.Hour), at)
	if err != nil {
		t.Fatal(err)
	}
	code, body := call("DELETE", "/admin/device-groups/"+g.ID, nil)
	if code != 409 || body["code"] != groupInUseCode || !slices.Equal(toStrings(body["enrolment_tokens"]), []string{tok.ID}) {
		t.Fatalf("delete with an unused token: %d %v", code, body)
	}
	if _, err := f.tokens.Spend(tok.ID, namedGroupTenant, "laptop-kit", at); err != nil {
		t.Fatal(err)
	}
	if code, body := call("DELETE", "/admin/device-groups/"+g.ID, nil); code != 200 {
		t.Fatalf("delete once the token is spent: %d %v", code, body)
	}
}
