package main

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// anEdgeOf is an Edge that follows a control plane, and takes its configuration as it is sent.
type anEdgeOf struct {
	t        *testing.T
	tenant   string
	ledger   *enrolledinventory.Ledger
	assets   *assetcatalog.Store
	rules    *policyrule.Store
	policies *policy.Store
	compile  func()
}

func newEdgeOf(t *testing.T, tenant string) *anEdgeOf {
	t.Helper()
	e := &anEdgeOf{t: t, tenant: tenant, ledger: enrolledinventory.NewLedger(), assets: assetcatalog.NewStore(),
		rules: policyrule.NewStore(), policies: policy.NewStore(nil)}
	catalog := newEnrolledCatalog(e.assets, e.ledger)
	e.compile = newAuthoredRuleCompiler(tenant, e.policies, e.rules, e.assets, nil, catalog)
	w, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: tenant, Writer: w,
		AdminAuth: newAdminAuthStore(), Registry: connector.NewRegistry(), EnrolledLedger: e.ledger,
		AssetStore: e.assets, RuleStore: e.rules, PolicyStore: e.policies, EnrolledCatalog: catalog,
		RecompileAuthoredRules: e.compile, ConfigSourceURL: "https://control-plane.invalid"})
	return e
}

// takes applies what a control plane sends.
func (e *anEdgeOf) takes(cp *osGroups) {
	e.t.Helper()
	bundle := configBundlePayload{Enrolled: &enrolledInventoryBundle{Entries: cp.ledger.ForTheBundle(), Groups: cp.ledger.ListGroups()},
		Rules: &authoredRuleBundle{Rules: cp.rules.Snapshot()}}
	bundle.Rules.Endpoints, bundle.Rules.Groups, bundle.Rules.Services = cp.assets.AuthoredSnapshot()
	if _, err := (configBundleSource{tenantID: e.tenant}).apply(bundle, configApplyTargets{policyStore: e.policies,
		enrolled: e.ledger, rules: e.rules, assets: e.assets, onRulesApplied: e.compile}); err != nil {
		e.t.Fatalf("apply: %v", err)
	}
}

// R8-3. A device changed into a service leaves every group a condition chose, while the group that picked it, the
// rule that names it and the name an administrator gave it keep it — right after the change, after the control
// plane starts again, and on an Edge it sends that to. Once the device is removed, neither names it.
func TestAServiceThatWasADeviceKeepsWhatNamesItAcrossARestart(t *testing.T) {
	stores := newOSStores(t)
	cp := stores.start(denyMacsAndWindows)
	tenant := cp.tenant
	cp.enrol(tenant, "pc-8301")
	cp.enrol(tenant, "pc-8302")
	server := ""
	for _, e := range cp.assets.ListEndpoints(tenant) {
		if e.Alias == "file-server" {
			server = e.ID
		}
	}
	cp.server = server
	smb := cp.idOf(cp.call("POST", "/admin/assets/services", `{"alias":"smb-83","ports":[{"protocol":"tcp","port":445}]}`))
	cp.call("POST", "/admin/assets/groups", `{"id":"steered","alias":"Steered devices","dynamic":{"steered":true}}`)
	row := cp.enrolledRow("pc-8301")
	cp.call("POST", "/admin/assets/groups", `{"id":"picked","alias":"Picked","static_members":["`+row.ID+`"]}`)
	renamed, _ := json.Marshal(func() assetcatalog.Endpoint { r := row; r.Alias = "reception-pc"; return r }())
	cp.call("POST", "/admin/assets/endpoints", string(renamed))
	cp.rule(5, "picked", "deny", smb)
	cp.rule(6, row.ID, "deny", smb)
	cp.rule(7, "steered", "deny", smb)
	cp.call("POST", "/admin/enrolled-devices/pc-8301/kind", `{"kind":"service"}`)

	check := func(step string, policies *policy.Store, assets *assetcatalog.Store, picked []string) {
		t.Helper()
		if got := osSources(t, policies, tenant, 7); !reflect.DeepEqual(got, []string{"pc-8302"}) {
			t.Fatalf("%s: the deny of steered devices names %v, want only the device", step, got)
		}
		for _, p := range []int{5, 6} {
			if got := osSources(t, policies, tenant, p); !reflect.DeepEqual(got, picked) {
				t.Fatalf("%s: the rule at %d, which picks or names it, names %v, want %v", step, p, got, picked)
			}
		}
		if len(picked) == 0 {
			return
		}
		if got := osWinner(t, policies, tenant, "pc-8301"); got != 5 {
			t.Fatalf("%s: the service matched the rule at %d, want the deny at 5", step, got)
		}
		alias := ""
		for _, e := range assets.ListEndpoints(tenant) {
			if e.Identity == "pc-8301" {
				alias = e.Alias
			}
		}
		if alias != "reception-pc" {
			t.Fatalf("%s: the service is listed as %q", step, alias)
		}
	}
	check("changed into a service", cp.policies, cp.assets, []string{"pc-8301"})

	restarted := stores.start(denyMacsAndWindows)
	check("the control plane started again", restarted.policies, restarted.assets, []string{"pc-8301"})

	edge := newEdgeOf(t, tenant)
	edge.takes(restarted.osGroups)
	check("on an Edge", edge.policies, edge.assets, []string{"pc-8301"})

	restarted.call("DELETE", "/admin/enrolled-devices/pc-8301", "")
	check("removed, on the control plane", restarted.policies, restarted.assets, []string{})
	edge.takes(restarted.osGroups)
	check("removed, on the Edge", edge.policies, edge.assets, []string{})
}
