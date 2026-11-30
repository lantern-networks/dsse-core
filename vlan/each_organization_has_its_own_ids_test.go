package vlan

import (
	"encoding/json"
	"testing"

	"github.com/lantern-networks/dsse-core/model"
)

// 0.4.3 acceptance (2026-11-15): each organization has its own ids. An id one organization uses is another's own
// when that one writes it; each reads and deletes its own; a definition with no organization is what an
// organization without its own means by the id; the set as the control plane sends it keeps both.
func TestEachOrganizationHasItsOwnIDs(t *testing.T) {
	s := NewStore()
	for _, o := range []model.VLANObject{
		{ID: "office", TenantID: "one", Class: "server", CIDRs: []string{"10.1.0.0/24"}},
		{ID: "office", TenantID: "two", Class: "server", CIDRs: []string{"10.2.0.0/24"}},
		{ID: "shared", Class: "server", CIDRs: []string{"10.9.0.0/24"}},
	} {
		if _, err := s.UpsertObject(o); err != nil {
			t.Fatal(err)
		}
	}
	for tenant, want := range map[string]string{"one": "10.1.0.0/24", "two": "10.2.0.0/24"} {
		if o, ok := s.GetObject(tenant, "office"); !ok || o.CIDRs[0] != want {
			t.Fatalf("%s's own definition is not the one it reads: %+v", tenant, o)
		}
	}
	if o, ok := s.GetObject("one", "shared"); !ok || o.TenantID != "" {
		t.Fatalf("the deployment's own definition is not what an organization without its own means: %+v", o)
	}
	if _, ok := s.GetObject("three", "office"); ok {
		t.Fatal("an organization read another's definition")
	}
	if owners := s.OwnersOfObject("office"); len(owners) != 2 {
		t.Fatalf("the organizations holding the id: %v", owners)
	}
	if deleted, err := s.DeleteObject("one", "office"); err != nil || !deleted {
		t.Fatalf("delete one's: %v %v", deleted, err)
	}
	if _, ok := s.GetObject("two", "office"); !ok {
		t.Fatal("deleting one organization's definition deleted another's")
	}
	// The set as the control plane sends it.
	edge := NewStore()
	if err := edge.ReplaceAll([]model.VLANObject{
		{ID: "office", TenantID: "one", Class: "server", CIDRs: []string{"10.1.0.0/24"}},
		{ID: "office", TenantID: "two", Class: "server", CIDRs: []string{"10.2.0.0/24"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if len(edge.ListObjects()) != 2 {
		t.Fatalf("an Edge kept %d of the two organizations' definitions", len(edge.ListObjects()))
	}
}

// A snapshot kept by the id alone, as before, is read as kept by organization and id.
func TestASnapshotKeptByIDIsReadByOrganization(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"objects":  map[string]model.VLANObject{"office": {ID: "office", TenantID: "one", Class: "server", CIDRs: []string{"10.1.0.0/24"}}},
		"policies": map[string]model.VLANBoundaryPolicy{"deny": {ID: "deny", TenantID: "one", SourceClass: "server", DestClass: "server", Mode: "deny"}},
	})
	snap, err := decodeSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.Objects[definitionKey("one", "office")]; !ok {
		t.Fatalf("the earlier form was not read by organization: %v", snap.Objects)
	}
	if _, ok := snap.Policies[definitionKey("one", "deny")]; !ok {
		t.Fatalf("the earlier form of a policy was not read by organization: %v", snap.Policies)
	}
	bad, _ := json.Marshal(map[string]any{
		"objects":  map[string]model.VLANObject{"another": {ID: "office", TenantID: "one", Class: "server", CIDRs: []string{"10.1.0.0/24"}}},
		"policies": map[string]model.VLANBoundaryPolicy{},
	})
	if _, err := decodeSnapshot(bad); err == nil {
		t.Fatal("a definition kept under another id was read")
	}
}
