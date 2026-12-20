package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// Review R1-1 (2026-12-14). The Windows agent applies an incoming exception scoped to a device group to the devices
// the ledger puts in that group, matched by name. A rename left the exception on the old name, so the group's
// devices dropped a deny at their next sync, and a group given the old name later took over its allows and denies.

func (f *namedGroupFixture) addIncoming(t *testing.T, tenant string, ex model.LegacyException) {
	t.Helper()
	ex.TenantID, ex.Status, ex.BusinessOwner = tenant, "active", "facilities"
	ex.ExpiresAt = time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	if err := f.incoming.UpsertLegacyExceptionConfirmed(tenant, ex); err != nil {
		t.Fatal(err)
	}
}

func (f *namedGroupFixture) incomingGroup(t *testing.T, tenant, id string) string {
	t.Helper()
	for _, ex := range f.incoming.LegacyExceptionsFor(tenant) {
		if ex.ID == id {
			return ex.DeviceGroup
		}
	}
	t.Fatalf("incoming exception %s is gone", id)
	return ""
}

// deviceExport is what the Windows agent on device reads: the rules, and the groups the ledger puts it in.
func (f *namedGroupFixture) deviceExport(t *testing.T, device string) serverInitiatedExport {
	t.Helper()
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), PolicyStore: f.incoming, EnrolledLedger: f.ledger, AdminAuth: newAdminAuthStore()})
	r := asVerifiedDevice(t, h, device, "/steer/server-initiated-export")
	if r.Code != 200 {
		t.Fatalf("%s: %d %s", device, r.Code, r.Body)
	}
	var exp serverInitiatedExport
	if err := json.Unmarshal(r.Body.Bytes(), &exp); err != nil {
		t.Fatal(err)
	}
	return exp
}

// rulesFor is what the agent keeps of the export for itself: rules for every group, and rules naming one of the
// groups the server listed for it, by the agent's own relation (scopeExportToThisDevice, groupMatches).
func rulesFor(exp serverInitiatedExport) []string {
	mine := map[string]bool{}
	if exp.DeviceGroups != nil {
		for _, g := range *exp.DeviceGroups {
			mine[sameCaseGroup(g)] = true
		}
	}
	var out []string
	for _, r := range exp.Rules {
		if g := sameCaseGroup(r.DeviceGroup); g == "" || g == "*" || mine[g] {
			out = append(out, r.ExceptionID+":"+r.Action)
		}
	}
	return out
}

func TestARenamedGroupKeepsItsIncomingExceptions(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	if err := f.incoming.SetServerInitiatedEnabledConfirmed(namedGroupTenant, true); err != nil {
		t.Fatal(err)
	}
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_deny", SourceServer: "10.0.0.0/24", DeviceGroup: "Finance", Mode: "deny"})
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_allow", SourceServer: "10.0.9.9", DeviceGroup: "finance", Mode: "allow", Protocol: "tcp", Port: 3389})
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_sales", SourceServer: "10.0.1.1", DeviceGroup: "Sales", Mode: "deny"})
	f.addIncoming(t, "tenant_other", model.LegacyException{ID: "in_other", SourceServer: "10.0.2.2", DeviceGroup: "Finance", Mode: "deny"})
	if got := rulesFor(f.deviceExport(t, "laptop-fin")); !slices.Equal(got, []string{"in_allow:allow", "in_deny:deny"}) {
		t.Fatalf("before the rename the group's device keeps %v", got)
	}

	code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"})
	if code != 200 {
		t.Fatalf("rename: %d %v", code, body)
	}
	if got := toStrings(body["renamed_incoming_exceptions"]); !slices.Equal(got, []string{"in_deny", "in_allow"}) && !slices.Equal(got, []string{"in_allow", "in_deny"}) {
		t.Fatalf("renamed_incoming_exceptions = %v", body["renamed_incoming_exceptions"])
	}
	for _, id := range []string{"in_deny", "in_allow"} {
		if got := f.incomingGroup(t, namedGroupTenant, id); got != "Accounting" {
			t.Fatalf("%s still names %q", id, got)
		}
	}
	// The group's device still keeps its deny and its allow after the rename.
	if got := rulesFor(f.deviceExport(t, "laptop-fin")); !slices.Equal(got, []string{"in_allow:allow", "in_deny:deny"}) {
		t.Fatalf("after the rename the group's device keeps %v", got)
	}
	// What named another group, and another organization's group of the old name, are their own.
	if got := f.incomingGroup(t, namedGroupTenant, "in_sales"); got != "Sales" {
		t.Fatalf("another group's exception was moved to %q", got)
	}
	if got := f.incomingGroup(t, "tenant_other", "in_other"); got != "Finance" {
		t.Fatalf("another organization's exception was moved to %q", got)
	}

	// A group given the old name later takes over nothing.
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := f.ledger.CreateGroup("Finance", namedGroupTenant, "", "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ledger.EnrollGroup("laptop-newfin", namedGroupTenant, "Finance", "", now); err != nil {
		t.Fatal(err)
	}
	if got := rulesFor(f.deviceExport(t, "laptop-newfin")); len(got) != 0 {
		t.Fatalf("a new group of the old name took over %v", got)
	}
}

func TestARenameTheRegistryRefusesPutsBackTheIncomingExceptions(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_deny", SourceServer: "10.0.0.0/24", DeviceGroup: "Finance", Mode: "deny"})
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_already", SourceServer: "10.0.0.5", DeviceGroup: "Accounting", Mode: "deny"})
	f.ledgerStore.mu.Lock()
	f.ledgerStore.refuse = true
	f.ledgerStore.mu.Unlock()

	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"}); code == 200 {
		t.Fatalf("a rename the store refused answered 200: %v", body)
	}
	if got := f.incomingGroup(t, namedGroupTenant, "in_deny"); got != "Finance" {
		t.Fatalf("the exception was left on %q although the group kept its name", got)
	}
	// One that named the new name before is not one the rename moved, and stays where it was written.
	if got := f.incomingGroup(t, namedGroupTenant, "in_already"); got != "Accounting" {
		t.Fatalf("an exception the rename did not move was moved to %q", got)
	}
}

func TestAGroupAnIncomingExceptionNamesIsNotDeleted(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	now := time.Now().UTC().Format(time.RFC3339)
	ops, err := f.ledger.CreateGroup("Ops", namedGroupTenant, "", "", now)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing but an incoming exception names Ops.
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_ops", SourceServer: "10.0.3.0/24", DeviceGroup: "OPS", Mode: "deny"})

	code, body := call("DELETE", "/admin/device-groups/"+ops.ID+"?force=true", nil)
	if code != 409 || body["code"] != groupInUseCode || !slices.Equal(toStrings(body["incoming_exceptions"]), []string{"in_ops"}) {
		t.Fatalf("delete of a group an incoming exception names: %d %v", code, body)
	}
	if _, ok := f.ledger.GroupByID(ops.ID); !ok {
		t.Fatal("the group was deleted")
	}
	if removed, err := f.incoming.RemoveLegacyExceptionConfirmed(namedGroupTenant, "in_ops"); err != nil || !removed {
		t.Fatalf("remove: %v %v", removed, err)
	}
	if code, body := call("DELETE", "/admin/device-groups/"+ops.ID, nil); code != 200 {
		t.Fatalf("delete once nothing names it: %d %v", code, body)
	}
}

// sameCaseGroup is the Windows agent's group relation (groupMatches: trim, then lower case).
func sameCaseGroup(g string) string { return strings.ToLower(strings.TrimSpace(g)) }

// Review R1-6 (2026-12-14). A rename that changes only the case moves no device and no reference: the devices
// already in the group keep "Finance" and a device assigned afterwards carries "FINANCE". Steering exclusions were
// matched exactly, so they reached the first and not the second — an app the administrator excluded stayed in
// inspection on the group's new machines.
func TestACaseOnlyRenameReachesTheGroupsNewDevices(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "FINANCE"}); code != 200 {
		t.Fatalf("case-only rename: %d %v", code, body)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := f.ledger.EnrollGroup("laptop-new", namedGroupTenant, "FINANCE", "", now); err != nil {
		t.Fatal(err)
	}
	for _, device := range []string{"laptop-fin", "laptop-new"} {
		group, _ := f.ledger.GroupFor(device)
		got := f.exclusions.ResolveForDevice(namedGroupTenant, device, group)
		if !slices.Contains(got, "com.example.remote") || !slices.Contains(got, "com.example.bank") {
			t.Fatalf("%s (group %q) gets %v", device, group, got)
		}
	}
	// Another organization's exclusion for its own Finance reaches none of them.
	if got := f.exclusions.ResolveForDevice(namedGroupTenant, "laptop-new", "FINANCE"); slices.Contains(got, "com.example.other") {
		t.Fatalf("another organization's exclusion reached this one: %v", got)
	}
	// And a new exclusion may be written for the group however its name is cased, as the registry reads it.
	code, body := call("POST", "/admin/steer-exclusions", map[string]any{"id": "sx_fin_lower", "scope_type": "device_group",
		"scope_id": "finance", "excluded_app_signing_ids": []string{"com.example.lower"}})
	if code != 200 && code != 201 {
		t.Fatalf("an exclusion for the group by another case: %d %v", code, body)
	}
	group, _ := f.ledger.GroupFor("laptop-new")
	if got := f.exclusions.ResolveForDevice(namedGroupTenant, "laptop-new", group); !slices.Contains(got, "com.example.lower") {
		t.Fatalf("the new exclusion did not reach the group's device: %v", got)
	}
}
