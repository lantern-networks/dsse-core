package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// A group of steered devices is denied at priority 10 and everything else allowed at 20. A device enrolled after
// start is denied at once — nobody lists the group or saves a rule again — and disabling, enabling and removing it
// moves it out of the group, back in, and out, in what is enforced and in what the screen lists alike. A device
// reporting its OS joins a group chosen by OS the same way. An Edge applying the control plane's configuration
// decides the same.
func TestAGroupRuleReachesADeviceEnrolledLater(t *testing.T) {
	tenant := testEvaluator().PolicyBundle.TenantID
	ledger := enrolledinventory.NewLedger()
	if _, err := ledger.EnrollGroup("dev-first", tenant, "", "", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	assets, rules, policies := assetcatalog.NewStore(), policyrule.NewStore(), policy.NewStore(nil)
	w, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), OperatorTenantID: tenant, Writer: w,
		AdminAuth: newAdminAuthStore(), Registry: connector.NewRegistry(), EnrolledLedger: ledger,
		AssetStore: assets, RuleStore: rules, PolicyStore: policies})
	call := func(method, path, body string) []byte {
		t.Helper()
		rec := doAdmin(t, handler, method, path, body)
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return rec.Body.Bytes()
	}
	idOf := func(raw []byte) string {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m["id"].(string)
	}
	server := idOf(call("POST", "/admin/assets/endpoints", `{"alias":"file-server","kind":"network","source":"manual","steered":false,"address":"10.0.0.5"}`))
	smb := idOf(call("POST", "/admin/assets/services", `{"alias":"smb","ports":[{"protocol":"tcp","port":445}]}`))
	call("POST", "/admin/assets/groups", `{"id":"steered","alias":"Steered devices","dynamic":{"steered":true}}`)
	call("POST", "/admin/assets/groups", `{"id":"macs","alias":"Steered Macs","dynamic":{"steered":true,"platform":"macos"}}`)
	for _, r := range []struct {
		priority int
		source   string
		access   string
	}{{10, "steered", "deny"}, {20, "*", "allow"}, {30, "macs", "deny"}} {
		call("POST", "/admin/rules", `{"plane":"east_west","direction":"outbound","priority":`+jsonNumber(r.priority)+
			`,"source":["`+r.source+`"],"destination":["`+server+`"],"service_id":"`+smb+`","action":{"access":"`+r.access+`"}}`)
	}

	// What the store enforces, read without listing anything.
	winner := func(store *policy.Store, device string) int {
		t.Helper()
		r, ok := decision.MatchedEastWestRule(store.EffectiveEastWestRules(tenant), model.DecisionRequest{TenantID: tenant,
			DeviceID: device, TransportDeviceIdentity: device, Destination: "10.0.0.5", Protocol: "tcp", DestinationPort: 445})
		if !ok {
			t.Fatalf("no rule matched %s", device)
		}
		return r.Priority
	}
	sources := func(store *policy.Store, priority int) []string {
		t.Helper()
		for _, r := range store.EffectiveEastWestRules(tenant) {
			if r.Priority == priority {
				// A group with no member compiles to a source no device is; it names nobody.
				var out []string
				for _, d := range r.SourceDevices {
					if !strings.Contains(d, "no-such-source-device") {
						out = append(out, d)
					}
				}
				sort.Strings(out)
				return out
			}
		}
		t.Fatalf("no compiled rule at priority %d", priority)
		return nil
	}
	expect := func(step string, steered []string, secondWins int) {
		t.Helper()
		if got := sources(policies, 10); !reflect.DeepEqual(got, steered) {
			t.Fatalf("%s: the deny names %v, want %v", step, got, steered)
		}
		if got := winner(policies, "dev-first"); got != 10 {
			t.Fatalf("%s: the first device matched the rule at %d, want the deny at 10", step, got)
		}
		if got := winner(policies, "dev-second"); got != secondWins {
			t.Fatalf("%s: the second device matched the rule at %d, want %d", step, got, secondWins)
		}
	}
	listed := func(step string, want int) {
		t.Helper()
		var members []string
		if err := json.Unmarshal(call("GET", "/admin/assets/groups/steered/members", ""), &members); err != nil {
			t.Fatal(err)
		}
		if len(members) != want {
			t.Fatalf("%s: the screen lists %d members, want %d", step, len(members), want)
		}
		tokens := assets.SourceDeviceTokens(tenant, []string{"steered"})
		sort.Strings(tokens)
		if got := sources(policies, 10); !reflect.DeepEqual(got, tokens) {
			t.Fatalf("%s: the screen lists %v, the deny names %v", step, tokens, got)
		}
	}
	both, first := []string{"dev-first", "dev-second"}, []string{"dev-first"}
	expect("at start", first, 20)

	before := assets.DistributionGeneration()
	call("POST", "/admin/enrolled-devices", `{"identity":"dev-second"}`)
	expect("enrolled", both, 10)
	if assets.DistributionGeneration() == before {
		t.Fatal("enrolled: the catalog's distribution version did not move, so no Edge would take the device")
	}
	listed("enrolled", 2)

	// The OS a device reports decides a group chosen by OS.
	if got := sources(policies, 30); len(got) != 0 {
		t.Fatalf("before the device reports its OS the Macs group names %v", got)
	}
	// The device's own registration: what a device says of another is not its OS (review R8-5 of 0.5.2).
	registration := verified(t, httptest.NewRequest(http.MethodPost, "/devices/register",
		strings.NewReader(`{"id":"dev-second","tenant_id":"`+tenant+`","hostname":"second-mac","os":"macOS"}`)), "dev-second")
	registered := httptest.NewRecorder()
	handler.ServeHTTP(registered, registration)
	if registered.Code != http.StatusCreated {
		t.Fatalf("the device's registration: %d %s", registered.Code, registered.Body)
	}
	if got := sources(policies, 30); !reflect.DeepEqual(got, []string{"dev-second"}) {
		t.Fatalf("after the device reported macOS the Macs group names %v", got)
	}

	call("POST", "/admin/enrolled-devices/dev-second/disable", "")
	expect("disabled", first, 20)
	listed("disabled", 1)

	call("POST", "/admin/enrolled-devices/dev-second/enable", "")
	expect("enabled again", both, 10)
	listed("enabled again", 2)
	if got := sources(policies, 30); !reflect.DeepEqual(got, []string{"dev-second"}) {
		t.Fatalf("enabled again: the Macs group names %v; the device's OS was lost", got)
	}

	// An Edge applies the control plane's configuration as it does when it pulls it, and decides the same.
	edgeLedger, edgeAssets, edgeRules, edgePolicies := enrolledinventory.NewLedger(), assetcatalog.NewStore(), policyrule.NewStore(), policy.NewStore(nil)
	edgeDevices := newEnrolledCatalog(edgeAssets, edgeLedger)
	edgeCompile := newAuthoredRuleCompiler(tenant, edgePolicies, edgeRules, edgeAssets, nil, edgeDevices)
	edgeDevices.bind(nil, nil, nil, edgeCompile)
	pull := func(step string, steered []string, secondWins int) {
		t.Helper()
		bundle := configBundlePayload{
			Enrolled: &enrolledInventoryBundle{Entries: ledger.ForTheBundle(), Groups: ledger.ListGroups()},
			Rules:    &authoredRuleBundle{Rules: rules.Snapshot()},
		}
		bundle.Rules.Endpoints, bundle.Rules.Groups, bundle.Rules.Services = assets.AuthoredSnapshot()
		src := configBundleSource{tenantID: tenant}
		if _, err := src.apply(bundle, configApplyTargets{policyStore: edgePolicies, enrolled: edgeLedger,
			rules: edgeRules, assets: edgeAssets, onRulesApplied: edgeCompile}); err != nil {
			t.Fatalf("%s: apply: %v", step, err)
		}
		if got := sources(edgePolicies, 10); !reflect.DeepEqual(got, steered) {
			t.Fatalf("%s: on the Edge the deny names %v, want %v", step, got, steered)
		}
		if got := winner(edgePolicies, "dev-second"); got != secondWins {
			t.Fatalf("%s: on the Edge the second device matched the rule at %d, want %d", step, got, secondWins)
		}
	}
	pull("enabled again", both, 10)

	call("DELETE", "/admin/enrolled-devices/dev-second", "")
	expect("removed", first, 20)
	listed("removed", 1)
	pull("removed", first, 20)
}

func jsonNumber(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}
