package vlan

import (
	"testing"

	"github.com/lantern-networks/dsse-core/model"
)

func TestBuildVLANBoundaryExport(t *testing.T) {
	objects := []model.VLANObject{
		{ID: "o1", Class: "unmanaged_endpoint", CIDRs: []string{"10.10.0.0/24"}},
		{ID: "o2", Class: "server", CIDRs: []string{"10.20.0.0/24", "10.21.0.0/24"}},
		{ID: "o3", Class: "managed_endpoint", CIDRs: []string{"10.1.0.0/24"}},
	}
	policies := []model.VLANBoundaryPolicy{
		{ID: "p1", SourceClass: "unmanaged_endpoint", DestClass: "server", ServiceFamily: "smb", Ports: []int{445}, Mode: "deny", Status: "active"},
		{ID: "p2", SourceClass: "unmanaged_endpoint", DestClass: "managed_endpoint", ServiceFamily: "rdp", Ports: []int{3389}, Mode: "warn", Status: "active"},
		{ID: "p3", SourceClass: "unmanaged_endpoint", DestClass: "management", ServiceFamily: "ssh", Mode: "deny", Status: "active"},  // no management object -> no rule
		{ID: "p4", SourceClass: "server", DestClass: "managed_endpoint", ServiceFamily: "winrm", Mode: "observe", Status: "disabled"}, // disabled -> skipped
	}
	exp := BuildBoundaryExport(objects, policies, "2026-06-17T00:00:00Z")
	if exp.RuleCount != 2 {
		t.Fatalf("rule count = %d, want 2 (p3 no dest object, p4 disabled)", exp.RuleCount)
	}
	r0 := exp.Rules[0] // p1
	if r0.PolicyID != "p1" || r0.Action != "deny" || len(r0.DestCIDRs) != 2 || r0.SourceCIDRs[0] != "10.10.0.0/24" {
		t.Fatalf("p1 rule wrong: %+v", r0)
	}
	if exp.Rules[1].PolicyID != "p2" || exp.Rules[1].Action != "log_alert" {
		t.Fatalf("p2 rule should map warn->log_alert: %+v", exp.Rules[1])
	}
}

func TestStoreGetAndDeleteObject(t *testing.T) {
	s := NewStore()
	if _, err := s.UpsertObject(model.VLANObject{ID: "net-1", Name: "Tokyo", Class: "server", CIDRs: []string{"10.20.0.0/16"}}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	o, ok := s.GetObject("", "net-1")
	if !ok || o.Name != "Tokyo" || len(o.CIDRs) != 1 {
		t.Fatalf("GetObject wrong: %+v ok=%v", o, ok)
	}
	if _, ok := s.GetObject("", "missing"); ok {
		t.Fatal("GetObject must be false for a missing id")
	}
	g := s.ConfigGeneration()
	if deleted, err := s.DeleteObject("", "net-1"); err != nil || !deleted {
		t.Fatal("DeleteObject must report true for an existing id")
	}
	if _, ok := s.GetObject("", "net-1"); ok {
		t.Fatal("object must be gone after delete")
	}
	if s.ConfigGeneration() <= g {
		t.Fatal("delete must bump the generation")
	}
	if deleted, err := s.DeleteObject("", "net-1"); err != nil || deleted {
		t.Fatal("DeleteObject must report false for an absent id")
	}
}

// 0.5.0 candidate review: the whole deployment's export does not put two organizations' subnets into one
// rule. Each organization's policy resolves over its own networks and the deployment's own; a deployment-wide
// policy is expanded once per organization it touches; each rule names its organization and its policy's.
func TestTheExportKeepsEachOrganizationsSubnetsApart(t *testing.T) {
	objects := []model.VLANObject{
		{ID: "guest", TenantID: "tenant_a", Class: "unmanaged_endpoint", CIDRs: []string{"10.1.0.0/24"}},
		{ID: "files", TenantID: "tenant_a", Class: "server", CIDRs: []string{"10.1.9.0/24"}},
		{ID: "guest", TenantID: "tenant_b", Class: "unmanaged_endpoint", CIDRs: []string{"10.2.0.0/24"}},
		{ID: "files", TenantID: "tenant_b", Class: "server", CIDRs: []string{"10.2.9.0/24"}},
		{ID: "shared", Class: "management", CIDRs: []string{"10.250.0.0/24"}},
	}
	policies := []model.VLANBoundaryPolicy{
		{ID: "p1", TenantID: "tenant_a", SourceClass: "unmanaged_endpoint", DestClass: "server", ServiceFamily: "smb", Ports: []int{445}, Mode: "deny", Status: "active"},
		{ID: "p1", TenantID: "tenant_b", SourceClass: "unmanaged_endpoint", DestClass: "server", ServiceFamily: "smb", Ports: []int{445}, Mode: "deny", Status: "active"},
		{ID: "mgmt", SourceClass: "unmanaged_endpoint", DestClass: "management", ServiceFamily: "ssh", Ports: []int{22}, Mode: "deny", Status: "active"},
		{ID: "mgmt-only", SourceClass: "management", DestClass: "management", ServiceFamily: "ssh", Ports: []int{22}, Mode: "observe", Status: "active"},
	}
	exp := BuildBoundaryExport(objects, policies, "2026-11-22T00:00:00Z")
	if exp.SchemaVersion != BoundaryExportSchemaVersion {
		t.Fatalf("schema %q", exp.SchemaVersion)
	}
	owner := map[string]string{"10.1.0.0/24": "tenant_a", "10.1.9.0/24": "tenant_a", "10.2.0.0/24": "tenant_b", "10.2.9.0/24": "tenant_b"}
	got := map[string]ExportedFirewallRule{}
	for _, r := range exp.Rules {
		for _, c := range append(append([]string(nil), r.SourceCIDRs...), r.DestCIDRs...) {
			if o, ok := owner[c]; ok && o != r.TenantID {
				t.Fatalf("rule %s/%s/%s of %q carries %s of %q", r.TenantID, r.PolicyTenantID, r.PolicyID, r.TenantID, c, o)
			}
		}
		key := r.TenantID + "|" + r.PolicyTenantID + "|" + r.PolicyID
		if _, dup := got[key]; dup {
			t.Fatalf("two rules are identified as %s", key)
		}
		got[key] = r
	}
	for _, key := range []string{"tenant_a|tenant_a|p1", "tenant_b|tenant_b|p1", "tenant_a||mgmt", "tenant_b||mgmt", "||mgmt-only"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("no rule %s in %+v", key, exp.Rules)
		}
	}
	if len(exp.Rules) != 5 {
		t.Fatalf("%d rules, want 5: %+v", len(exp.Rules), exp.Rules)
	}
	if r := got["tenant_a||mgmt"]; len(r.DestCIDRs) != 1 || r.DestCIDRs[0] != "10.250.0.0/24" {
		t.Fatalf("a deployment-wide policy for an organization reaches the deployment's own networks: %+v", r)
	}
}
