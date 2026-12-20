package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/configversion"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

func steerGroupScopeRegistry(t *testing.T) (*enrolledinventory.Ledger, enrolledinventory.Group) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339)
	ledger := enrolledinventory.NewLedger()
	finance, err := ledger.CreateGroup("Finance", "tenant_lab_001", "", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.CreateGroup("Engineering", "tenant_other", "", "", now); err != nil {
		t.Fatal(err)
	}
	return ledger, finance
}

// A group scope names a group of the organization's registry, under the registry's own name relation (trimmed,
// case-insensitive: since review R1-6 that is also how an exclusion is matched to a device's group); anything else
// is refused and nothing is saved.
func TestSteerExclusionGroupScopeIsCheckedAgainstTheRegistry(t *testing.T) {
	ledger, finance := steerGroupScopeRegistry(t)
	h, s, _, path, outbox, versions := steerMutationFixtureWith(t, ledger)
	tenant := "tenant_lab_001"

	for name, scopeID := range map[string]string{
		"unknown name":          "Finanse",
		"another organization":  "Engineering",
		"the registry id":       finance.ID,
		"over an existing rule": "Gone",
	} {
		t.Run(name, func(t *testing.T) {
			id := "sx_new"
			if name == "over an existing rule" {
				id = "owned"
			}
			before, _ := os.ReadFile(path)
			held := s.List(tenant)
			audits := len(outbox.insertedAudits)
			r := steerMutationRequest(h, "POST", "/admin/steer-exclusions", map[string]any{"id": id, "scope_type": "device_group", "scope_id": scopeID, "excluded_app_signing_ids": []string{"com.example.app"}})
			if r.Code != 400 {
				t.Fatalf("status=%d body=%s", r.Code, r.Body)
			}
			var body map[string]string
			if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil || body["reason"] != "device_group_not_found" {
				t.Fatalf("refusal body %s (%v)", r.Body, err)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) || !reflect.DeepEqual(held, s.List(tenant)) || len(outbox.insertedAudits) != audits {
				t.Fatal("a refused group scope changed stored state or recorded a change")
			}
			history, err := versions.List(context.Background(), tenant, configversion.ResourceSteerExclusion, id)
			if err != nil || len(history) != 0 {
				t.Fatal("a refused group scope recorded a version", history, err)
			}
		})
	}

	r := steerMutationRequest(h, "POST", "/admin/steer-exclusions", map[string]any{"id": "sx_finance", "scope_type": "device_group", "scope_id": " Finance ", "excluded_app_signing_ids": []string{"com.example.app"}})
	if r.Code != 200 {
		t.Fatalf("known group refused: status=%d body=%s", r.Code, r.Body)
	}
	saved, ok := s.Get("sx_finance", tenant)
	if !ok || saved.ScopeID != "Finance" {
		t.Fatal("known group not saved", saved)
	}
	// And it reaches the devices of that group, which is the point of the scope.
	if got := s.ResolveForDevice(tenant, "laptop-1", "Finance"); !slices.Contains(got, "com.example.app") {
		t.Fatal("saved group scope does not reach the group's device", got)
	}
	// The registry's "Finance" written in another case is the same group, and reaches the same devices.
	if r := steerMutationRequest(h, "POST", "/admin/steer-exclusions", map[string]any{"id": "sx_case", "scope_type": "device_group", "scope_id": "FINANCE", "excluded_app_signing_ids": []string{"com.example.case"}}); r.Code != 200 {
		t.Fatalf("the group in another case refused: status=%d body=%s", r.Code, r.Body)
	}
	if got := s.ResolveForDevice(tenant, "laptop-1", "Finance"); !slices.Contains(got, "com.example.case") {
		t.Fatal("the group in another case does not reach the group's device", got)
	}
	for _, p := range []map[string]any{
		{"id": "sx_device", "scope_type": "device", "scope_id": "laptop-1", "excluded_app_signing_ids": []string{"com.example.app"}},
		{"id": "sx_tenant", "scope_type": "tenant", "excluded_app_signing_ids": []string{"com.example.app"}},
	} {
		if r := steerMutationRequest(h, "POST", "/admin/steer-exclusions", p); r.Code != 200 {
			t.Fatalf("%v scope affected: status=%d body=%s", p["scope_type"], r.Code, r.Body)
		}
	}
}

// When the registry cannot be read, a group scope is not saved; other scopes still are.
func TestSteerExclusionGroupScopeNeedsAReadableRegistry(t *testing.T) {
	h, s, _, path, _, _ := steerMutationFixtureWith(t, nil)
	before, _ := os.ReadFile(path)
	r := steerMutationRequest(h, "POST", "/admin/steer-exclusions", map[string]any{"id": "sx_new", "scope_type": "device_group", "scope_id": "Finance", "excluded_app_signing_ids": []string{"com.example.app"}})
	if r.Code != 503 {
		t.Fatalf("status=%d body=%s", r.Code, r.Body)
	}
	after, _ := os.ReadFile(path)
	if _, ok := s.Get("sx_new", "tenant_lab_001"); ok || !bytes.Equal(before, after) {
		t.Fatal("saved a group scope the registry could not confirm")
	}
	if r := steerMutationRequest(h, "POST", "/admin/steer-exclusions", map[string]any{"id": "sx_tenant", "scope_type": "tenant", "excluded_app_signing_ids": []string{"com.example.app"}}); r.Code != 200 {
		t.Fatalf("tenant scope affected: status=%d body=%s", r.Code, r.Body)
	}
}

// A rollback is a save: a version that names a group no longer in the registry is not brought back.
func TestSteerExclusionRollbackToAGroupThatIsGone(t *testing.T) {
	ledger, _ := steerGroupScopeRegistry(t)
	h, s, _, _, _, versions := steerMutationFixtureWith(t, ledger)
	tenant := "tenant_lab_001"
	held, _ := s.Get("owned", tenant)
	gone := held
	gone.ScopeType, gone.ScopeID = "device_group", "Gone"
	if _, err := versions.Record(context.Background(), tenant, configversion.ResourceSteerExclusion, "owned", configversion.ActionUpsert, "seed", "seed", gone); err != nil {
		t.Fatal(err)
	}
	r := steerMutationRequest(h, "POST", "/admin/steer-exclusions/owned/rollback", map[string]int{"version_no": 1})
	if r.Code != 400 {
		t.Fatalf("status=%d body=%s", r.Code, r.Body)
	}
	if now, _ := s.Get("owned", tenant); !reflect.DeepEqual(now, held) {
		t.Fatal("rollback to a missing group changed the policy", now)
	}
	finance := held
	finance.ScopeType, finance.ScopeID = "device_group", "Finance"
	if _, err := versions.Record(context.Background(), tenant, configversion.ResourceSteerExclusion, "owned", configversion.ActionUpsert, "seed", "seed", finance); err != nil {
		t.Fatal(err)
	}
	if r := steerMutationRequest(h, "POST", "/admin/steer-exclusions/owned/rollback", map[string]int{"version_no": 2}); r.Code != 200 {
		t.Fatalf("rollback to a known group refused: status=%d body=%s", r.Code, r.Body)
	}
	if now, _ := s.Get("owned", tenant); now.ScopeType != "device_group" || now.ScopeID != "Finance" {
		t.Fatal("rollback to a known group not applied", now)
	}
}
