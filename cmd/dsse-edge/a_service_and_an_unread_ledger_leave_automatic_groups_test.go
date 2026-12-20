package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// members lists the identities of a group's members as the screen does.
func (g *osGroups) members(group string) []string {
	g.t.Helper()
	var ids []string
	if err := json.Unmarshal(g.call("GET", "/admin/assets/groups/"+group+"/members", ""), &ids); err != nil {
		g.t.Fatal(err)
	}
	out := []string{}
	for _, id := range ids {
		if e, ok := g.assets.GetEndpoint(g.tenant, id); ok && e.Identity != "" {
			out = append(out, e.Identity)
		}
	}
	sort.Strings(out)
	return out
}

func (g *osGroups) enrolledRow(identity string) assetcatalog.Endpoint {
	g.t.Helper()
	for _, e := range g.assets.ListEndpoints(g.tenant) {
		if e.Source == assetcatalog.SourceEnrolled && e.Identity == identity {
			return e
		}
	}
	g.t.Fatalf("no enrolled row for %s", identity)
	return assetcatalog.Endpoint{}
}

func (g *osGroups) rule(priority int, source, access, service string) {
	g.t.Helper()
	g.call("POST", "/admin/rules", `{"plane":"east_west","direction":"outbound","priority":`+jsonNumber(priority)+
		`,"source":["`+source+`"],"destination":["`+g.server+`"],"service_id":"`+service+`","action":{"access":"`+access+`"}}`)
}

// R7-4. A device changed into a service leaves every group a condition chose — without moving among the servers —
// while a group that picked it, a rule that names it and the name an administrator gave it keep it. A catalog
// made afresh from the same ledger and configuration agrees. Changed back, it is counted again.
func TestADeviceChangedIntoAServiceLeavesTheGroupsAConditionChose(t *testing.T) {
	g := newOSGroups(t, nil, "pc-7101", "pc-7102")
	smb := g.idOf(g.call("POST", "/admin/assets/services", `{"alias":"smb-2","ports":[{"protocol":"tcp","port":445}]}`))
	g.call("POST", "/admin/assets/groups", `{"id":"steered","alias":"Steered devices","dynamic":{"steered":true}}`)
	g.call("POST", "/admin/assets/groups", `{"id":"servers","alias":"Servers","dynamic":{"steered":false}}`)
	row := g.enrolledRow("pc-7101")
	g.call("POST", "/admin/assets/groups", `{"id":"picked","alias":"Picked","static_members":["`+row.ID+`"]}`)
	renamed, _ := json.Marshal(func() assetcatalog.Endpoint { r := row; r.Alias = "reception-pc"; return r }())
	g.call("POST", "/admin/assets/endpoints", string(renamed))
	g.rule(30, "steered", "deny", smb)
	g.rule(31, "picked", "deny", smb)
	g.rule(32, row.ID, "deny", smb)

	check := func(step string, steered []string) {
		t.Helper()
		if got := g.members("steered"); !reflect.DeepEqual(got, steered) {
			t.Fatalf("%s: the screen lists %v as steered devices, want %v", step, got, steered)
		}
		if got := osSources(t, g.policies, g.tenant, 30); !reflect.DeepEqual(got, steered) {
			t.Fatalf("%s: the deny of steered devices names %v, want %v", step, got, steered)
		}
		if got := g.members("servers"); len(got) != 0 {
			t.Fatalf("%s: the servers group lists %v", step, got)
		}
		for _, p := range []int{31, 32} {
			if got := osSources(t, g.policies, g.tenant, p); !reflect.DeepEqual(got, []string{"pc-7101"}) {
				t.Fatalf("%s: the rule at %d, which picks or names it, names %v", step, p, got)
			}
		}
		if got := g.enrolledRow("pc-7101").Alias; got != "reception-pc" {
			t.Fatalf("%s: the name the administrator gave it is %q", step, got)
		}
	}
	check("enrolled", []string{"pc-7101", "pc-7102"})

	before := g.assets.DistributionGeneration()
	g.call("POST", "/admin/enrolled-devices/pc-7101/kind", `{"kind":"service"}`)
	check("a service", []string{"pc-7102"})
	if g.assets.DistributionGeneration() == before {
		t.Fatal("a service: the distribution version did not move, so no Edge would take it")
	}

	// The same ledger and the configuration an administrator wrote, made into a catalog afresh.
	endpoints, groups, services := g.assets.AuthoredSnapshot()
	authored := []assetcatalog.Endpoint{}
	for _, e := range endpoints {
		if e.Source != assetcatalog.SourceEnrolled {
			authored = append(authored, e)
		}
	}
	assets, rules, policies := assetcatalog.NewStore(), policyrule.NewStore(), policy.NewStore(nil)
	if _, err := assets.ReplaceAuthored(authored, groups, services); err != nil {
		t.Fatal(err)
	}
	if err := rules.ReplaceAll(g.rules.Snapshot()); err != nil {
		t.Fatal(err)
	}
	catalog := newEnrolledCatalog(assets, g.ledger)
	compile := newAuthoredRuleCompiler(g.tenant, policies, rules, assets, nil, catalog)
	catalog.bind(nil, nil, nil, compile)
	compile()
	if got, want := osSources(t, policies, g.tenant, 30), osSources(t, g.policies, g.tenant, 30); !reflect.DeepEqual(got, want) {
		t.Fatalf("made afresh, the deny of steered devices names %v; as changed, %v", got, want)
	}

	g.call("POST", "/admin/enrolled-devices/pc-7101/kind", `{"kind":"endpoint"}`)
	check("a device again", []string{"pc-7101", "pc-7102"})
}

type unreadableStore struct{}

func (unreadableStore) Load() ([]byte, error) { return nil, errors.New("the store cannot be read") }
func (unreadableStore) Save([]byte) error     { return errors.New("the store cannot be written") }

// R7-4. An Edge whose ledger could not be read takes a device the control plane disabled or removed out of every
// group a condition chose — allowing and denying alike — and adds the one it enrolled; a device merely missing
// from what it holds keeps its place in a deny.
func TestAnUnreadLedgerDropsWhatWasDisabledAndKeepsWhatIsMissing(t *testing.T) {
	g := newOSGroups(t, nil, "pc-7201", "pc-7202")
	smb := g.idOf(g.call("POST", "/admin/assets/services", `{"alias":"smb-3","ports":[{"protocol":"tcp","port":445}]}`))
	ssh := g.idOf(g.call("POST", "/admin/assets/services", `{"alias":"ssh-3","ports":[{"protocol":"tcp","port":22}]}`))
	g.call("POST", "/admin/assets/groups", `{"id":"denied","alias":"Denied","dynamic":{"steered":true}}`)
	g.call("POST", "/admin/assets/groups", `{"id":"allowed","alias":"Allowed","dynamic":{"steered":true}}`)
	g.rule(40, "denied", "deny", smb)
	g.rule(41, "allowed", "allow", ssh)

	ledger := enrolledinventory.NewLedger()
	if err := ledger.SetPersisterChecked(unreadableStore{}); err == nil {
		t.Fatal("the Edge's ledger was read")
	}
	assets, rules, policies := assetcatalog.NewStore(), policyrule.NewStore(), policy.NewStore(nil)
	catalog := newEnrolledCatalog(assets, ledger)
	compile := newAuthoredRuleCompiler(g.tenant, policies, rules, assets, nil, catalog)
	catalog.bind(nil, nil, nil, compile)
	apply := func(step string, entries []enrolledinventory.Entry, want []string) {
		t.Helper()
		bundle := configBundlePayload{Enrolled: &enrolledInventoryBundle{Entries: entries, Groups: g.ledger.ListGroups()},
			Rules: &authoredRuleBundle{Rules: g.rules.Snapshot()}}
		bundle.Rules.Endpoints, bundle.Rules.Groups, bundle.Rules.Services = g.assets.AuthoredSnapshot()
		if _, err := (configBundleSource{tenantID: g.tenant}).apply(bundle, configApplyTargets{policyStore: policies,
			enrolled: ledger, rules: rules, assets: assets, onRulesApplied: compile}); err != nil {
			t.Fatalf("%s: apply: %v", step, err)
		}
		for _, p := range []int{40, 41} {
			if got := osSources(t, policies, g.tenant, p); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: on the Edge the rule at %d names %v, want %v", step, p, got, want)
			}
		}
	}
	apply("both enrolled", g.ledger.ForTheBundle(), []string{"pc-7201", "pc-7202"})

	g.call("POST", "/admin/enrolled-devices/pc-7202/disable", "")
	g.call("POST", "/admin/enrolled-devices", `{"identity":"pc-7203"}`)
	apply("one disabled, one enrolled", g.ledger.ForTheBundle(), []string{"pc-7201", "pc-7203"})

	missing := []enrolledinventory.Entry{}
	for _, e := range g.ledger.ForTheBundle() {
		if e.Identity != "pc-7201" {
			missing = append(missing, e)
		}
	}
	apply("one missing", missing, []string{"pc-7201", "pc-7203"})

	g.call("DELETE", "/admin/enrolled-devices/pc-7203", "")
	apply("one removed", g.ledger.ForTheBundle(), []string{"pc-7201"})
}
