package assetcatalog

import (
	"errors"
	"reflect"
	"testing"
)

func strptr(s string) *string { return &s }
func boolptr(b bool) *bool    { return &b }

func TestResolveGroupMembersStaticPlusDynamic(t *testing.T) {
	s := NewStore()
	mac, _ := s.UpsertEndpoint(Endpoint{ID: "ep-mac", TenantID: "acme", Alias: "alice-mac", Kind: KindSteeredDevice, Platform: "macos", Steered: true, Tags: []string{"eng"}})
	win, _ := s.UpsertEndpoint(Endpoint{ID: "ep-win", TenantID: "acme", Alias: "bob-win", Kind: KindSteeredDevice, Platform: "windows", Steered: true, Tags: []string{"finance"}})
	srv, _ := s.UpsertEndpoint(Endpoint{ID: "ep-srv", TenantID: "acme", Alias: "prod-db", Kind: KindNetwork, Steered: false, Address: "10.2.0.7/32"})
	_ = win

	// Dynamic: platform=macos -> only the mac.
	g, _ := s.UpsertGroup(Group{TenantID: "acme", Alias: "macs", Dynamic: &MembershipRule{Platform: strptr("macos")}})
	if got := s.ResolveGroupMembers("acme", g.ID); !reflect.DeepEqual(got, []string{mac.ID}) {
		t.Fatalf("platform=macos members = %v, want [%s]", got, mac.ID)
	}

	// Dynamic: steered=false -> only the (network) server.
	g2, _ := s.UpsertGroup(Group{TenantID: "acme", Alias: "unmanaged", Dynamic: &MembershipRule{Steered: boolptr(false)}})
	if got := s.ResolveGroupMembers("acme", g2.ID); !reflect.DeepEqual(got, []string{srv.ID}) {
		t.Fatalf("steered=false members = %v, want [%s]", got, srv.ID)
	}

	// Dynamic: tag=eng -> only the mac (tag match).
	g3, _ := s.UpsertGroup(Group{TenantID: "acme", Alias: "eng", Dynamic: &MembershipRule{Tag: "eng"}})
	if got := s.ResolveGroupMembers("acme", g3.ID); !reflect.DeepEqual(got, []string{mac.ID}) {
		t.Fatalf("tag=eng members = %v, want [%s]", got, mac.ID)
	}

	// Dynamic: subnet 10.2.0.0/24 -> only the server (IP in range).
	g4, _ := s.UpsertGroup(Group{TenantID: "acme", Alias: "prod-net", Dynamic: &MembershipRule{Subnet: "10.2.0.0/24"}})
	if got := s.ResolveGroupMembers("acme", g4.ID); !reflect.DeepEqual(got, []string{srv.ID}) {
		t.Fatalf("subnet members = %v, want [%s]", got, srv.ID)
	}

	// Static + dynamic union, deduped: static includes the server; dynamic platform=macos adds the mac.
	g5, _ := s.UpsertGroup(Group{TenantID: "acme", Alias: "mixed", StaticMembers: []string{srv.ID}, Dynamic: &MembershipRule{Platform: strptr("macos")}})
	if got := s.ResolveGroupMembers("acme", g5.ID); !reflect.DeepEqual(got, []string{mac.ID, srv.ID}) {
		t.Fatalf("static+dynamic members = %v, want sorted [%s %s]", got, mac.ID, srv.ID)
	}
}

func TestResolveGroupMembersAndedRule(t *testing.T) {
	s := NewStore()
	a, _ := s.UpsertEndpoint(Endpoint{ID: "a", TenantID: "acme", Alias: "a", Kind: KindNetwork, Address: "10.0.0.5", Tags: []string{"eng"}})
	_, _ = s.UpsertEndpoint(Endpoint{ID: "b", TenantID: "acme", Alias: "b", Kind: KindNetwork, Address: "10.0.0.6", Tags: []string{"finance"}})
	_, _ = s.UpsertEndpoint(Endpoint{ID: "c", TenantID: "acme", Alias: "c", Kind: KindNetwork, Address: "10.1.0.7", Tags: []string{"eng"}})
	// range 10.0.0.0/24 AND tag=eng -> only a (both conditions). A tag is a server's, so it is ANDed with a server's
	// condition; with an OS or with steered devices it is refused (a_group_rule_can_match.go).
	g, err := s.UpsertGroup(Group{TenantID: "acme", Alias: "eng-net", Dynamic: &MembershipRule{Subnet: "10.0.0.0/24", Tag: "eng"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ResolveGroupMembers("acme", g.ID); !reflect.DeepEqual(got, []string{a.ID}) {
		t.Fatalf("ANDed rule members = %v, want [%s]", got, a.ID)
	}
}

// A tag with steered devices or with an OS is refused when the group is saved; one stored before is kept as it is.
func TestATagWithADeviceConditionIsRefusedAndAnOlderOneIsKept(t *testing.T) {
	s := NewStore()
	for _, rule := range []MembershipRule{{Tag: "eng", Steered: boolptr(true)}, {Tag: " eng ", Platform: strptr("macos")}} {
		_, err := s.UpsertGroup(Group{TenantID: "acme", Alias: "x", Dynamic: &rule})
		var refusal GroupRuleError
		if !errors.As(err, &refusal) || refusal.Code != GroupRuleTagWithDeviceCondition || refusal.Field != "dynamic.tag" {
			t.Fatalf("%+v: %v, want %s", rule, err, GroupRuleTagWithDeviceCondition)
		}
	}
	if len(s.ListGroups("acme")) != 0 {
		t.Fatalf("a refused group was stored: %+v", s.ListGroups("acme"))
	}
	for _, rule := range []MembershipRule{{Tag: "  ", Steered: boolptr(true)}, {Tag: "eng", Steered: boolptr(false)}, {Platform: strptr("windows"), Steered: boolptr(true)}} {
		if _, err := s.UpsertGroup(Group{TenantID: "acme", Alias: "ok-" + rule.Tag + "-" + strconvBool(rule.Steered), Dynamic: &rule}); err != nil {
			t.Fatalf("%+v refused: %v", rule, err)
		}
	}
	// Stored by an earlier release (the unchecked write a configuration apply also uses): kept, and read as stored.
	older, err := s.upsertGroup(Group{ID: "older", TenantID: "acme", Alias: "older", Dynamic: &MembershipRule{Tag: "eng", Steered: boolptr(true)}})
	if err != nil {
		t.Fatal(err)
	}
	var kept *Group
	for _, g := range s.ListGroups("acme") {
		if g.ID == "older" {
			kept = &g
		}
	}
	if kept == nil || !reflect.DeepEqual(*kept, older) {
		t.Fatalf("the older group is %+v, want it as stored: %+v", kept, older)
	}
}

func strconvBool(b *bool) string {
	if b == nil {
		return "any"
	}
	if *b {
		return "steered"
	}
	return "not-steered"
}
