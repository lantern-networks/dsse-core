package main

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// The publish check ends with "add a rule in Connector Access whose destination is this app". An administrator
// who did exactly that, through the Console, ran the check again and was told the same thing: the check counted
// only policies that name the application id, and a Connector Access rule is not one. Its advice could never be
// satisfied. The reachability test on the same screen reported the same counts.
func TestAPublishedAppIsAssignedByTheConnectorAccessRuleTheScreenAsksFor(t *testing.T) {
	type review struct {
		PolicyAssigned  bool `json:"policy_assigned"`
		UsersAllowedNow int  `json:"users_allowed_now"`
		AllowsEveryone  bool `json:"allows_everyone"`
	}
	// The application the lab published, and a Connector Access rule written against it the way the rule
	// editor saves one: the application's endpoint ("app-<id>") picked by name, or something that holds it.
	cases := []struct {
		name string
		rule func(t *testing.T, handler http.Handler) string
		want review
	}{
		{name: "nothing written yet", want: review{}},
		{
			name: "Any may reach the app",
			rule: func(*testing.T, http.Handler) string {
				return `{"plane":"east_west","priority":50,"source":["*"],"destination":["app-wiki"],"action":{"access":"allow"}}`
			},
			want: review{PolicyAssigned: true, AllowsEveryone: true},
		},
		{
			name: "a group and a person may reach the app",
			rule: func(*testing.T, http.Handler) string {
				return `{"plane":"east_west","priority":50,"source":["idgroup:Engineering","iduser:alice"],"destination":["app-wiki"],"action":{"access":"allow"}}`
			},
			want: review{PolicyAssigned: true, UsersAllowedNow: 2},
		},
		{
			name: "people sign in first, then reach the app",
			rule: func(*testing.T, http.Handler) string {
				return `{"plane":"east_west","priority":50,"source":["idgroup:Engineering"],"destination":["app-wiki"],"action":{"access":"authenticate"}}`
			},
			want: review{PolicyAssigned: true, UsersAllowedNow: 1},
		},
		{
			// Review R5-2: a sign-in rule only at Warn asks for nothing yet; it is not access the app has been given.
			name: "a sign-in rule only at Warn",
			rule: func(*testing.T, http.Handler) string {
				return `{"plane":"east_west","priority":50,"source":["*"],"destination":["app-wiki"],"stage":"warn","action":{"access":"authenticate"}}`
			},
			want: review{},
		},
		{
			name: "a group of destinations that holds the app",
			rule: func(t *testing.T, handler http.Handler) string {
				rec := doAdmin(t, handler, http.MethodPost, "/admin/assets/groups", `{"alias":"internal apps","static_members":["app-wiki"]}`)
				if rec.Code != http.StatusOK {
					t.Fatalf("create group = %d: %s", rec.Code, rec.Body.String())
				}
				var group assetcatalog.Group
				_ = json.Unmarshal(rec.Body.Bytes(), &group)
				return `{"plane":"east_west","priority":50,"source":["*"],"destination":["` + group.ID + `"],"action":{"access":"allow"}}`
			},
			want: review{PolicyAssigned: true, AllowsEveryone: true},
		},
		{
			name: "a disabled rule",
			rule: func(*testing.T, http.Handler) string {
				return `{"plane":"east_west","priority":50,"status":"disabled","source":["*"],"destination":["app-wiki"],"action":{"access":"allow"}}`
			},
			want: review{},
		},
		{
			name: "a deny rule",
			rule: func(*testing.T, http.Handler) string {
				return `{"plane":"east_west","priority":50,"source":["*"],"destination":["app-wiki"],"action":{"access":"deny"}}`
			},
			want: review{},
		},
		{
			name: "a rule for another destination",
			rule: func(t *testing.T, handler http.Handler) string {
				rec := doAdmin(t, handler, http.MethodPost, "/admin/assets/endpoints", `{"alias":"file server","kind":"network","address":"10.55.1.70"}`)
				if rec.Code != http.StatusOK {
					t.Fatalf("create endpoint = %d: %s", rec.Code, rec.Body.String())
				}
				var endpoint assetcatalog.Endpoint
				_ = json.Unmarshal(rec.Body.Bytes(), &endpoint)
				return `{"plane":"east_west","priority":50,"source":["*"],"destination":["` + endpoint.ID + `"],"action":{"access":"allow"}}`
			},
			want: review{},
		},
		{
			name: "a rule for the app over a service that leaves out its port",
			rule: func(t *testing.T, handler http.Handler) string {
				rec := doAdmin(t, handler, http.MethodPost, "/admin/assets/services", `{"alias":"ssh only","ports":[{"protocol":"tcp","port":22}]}`)
				if rec.Code != http.StatusOK {
					t.Fatalf("create service = %d: %s", rec.Code, rec.Body.String())
				}
				var service assetcatalog.Service
				_ = json.Unmarshal(rec.Body.Bytes(), &service)
				return `{"plane":"east_west","priority":50,"source":["*"],"destination":["app-wiki"],"service_id":"` + service.ID + `","action":{"access":"allow"}}`
			},
			want: review{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writer, err := logs.NewWriter(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			handler := newServerWithConfig(serverConfig{
				Writer:      writer,
				Evaluator:   testEvaluatorWithPolicies(nil),
				Registry:    connector.NewRegistry(),
				AdminAuth:   newAdminAuthStore(),
				PolicyStore: policy.NewStore(nil),
				AssetStore:  assetcatalog.NewStore(),
				RuleStore:   policyrule.NewStore(),
			})
			publish := func() review {
				t.Helper()
				rec := doAdmin(t, handler, http.MethodPost, "/admin/applications/wiki/publish",
					`{"name":"Internal wiki","destination":"10.55.1.60","destination_port":8080,"publish_protocol":"web"}`)
				if rec.Code != http.StatusOK {
					t.Fatalf("publish = %d: %s", rec.Code, rec.Body.String())
				}
				var body struct {
					Review review `json:"review"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode publish: %v", err)
				}
				return body.Review
			}
			if first := publish(); first != (review{}) {
				t.Fatalf("first publish review = %+v, want nobody assigned", first)
			}
			if tc.rule != nil {
				if rec := doAdmin(t, handler, http.MethodPost, "/admin/rules", tc.rule(t, handler)); rec.Code != http.StatusOK {
					t.Fatalf("save rule = %d: %s", rec.Code, rec.Body.String())
				}
			}
			if got := publish(); got != tc.want {
				t.Fatalf("publish review after the rule = %+v, want %+v", got, tc.want)
			}
			// The reachability test on the same screen answers the same question the same way.
			rec := doAdmin(t, handler, http.MethodPost, "/admin/applications/wiki/reachability", "{}")
			if rec.Code != http.StatusOK {
				t.Fatalf("reachability = %d: %s", rec.Code, rec.Body.String())
			}
			var reach struct {
				PolicySimulation review `json:"policy_simulation"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &reach); err != nil {
				t.Fatalf("decode reachability: %v", err)
			}
			if reach.PolicySimulation != tc.want {
				t.Fatalf("reachability policy simulation = %+v, want %+v", reach.PolicySimulation, tc.want)
			}
		})
	}
}

// Every organization's policies are held in one evaluator. A policy another organization wrote for an
// application id that happens to match must not tell this organization its application is assigned: that
// policy can never let this organization's users in.
func TestAnotherOrganizationsPolicyDoesNotAssignThisOrganizationsApp(t *testing.T) {
	evaluator := testEvaluatorWithPolicies(nil)
	evaluator.Policies = append(evaluator.Policies, testEvaluator().Policies[0])
	evaluator.Policies[0].TenantID = "tenant_someone_else"
	evaluator.Policies[0].Conditions = map[string]any{"application_id": "wiki", "user_groups": []any{"Finance"}}
	got := applicationPolicyAssignment("tenant_lab_001", "wiki", applicationFlowRequest("tenant_lab_001", "wiki", reachabilityTestProfile()), evaluator, connectorAccessCatalog{})
	if got.assigned || len(got.principals) != 0 {
		t.Fatalf("assignment = %+v, want nothing from another organization's policy", got)
	}
	got = applicationPolicyAssignment("tenant_someone_else", "wiki", applicationFlowRequest("tenant_someone_else", "wiki", reachabilityTestProfile()), evaluator, connectorAccessCatalog{})
	if !got.assigned || len(got.principals) != 1 {
		t.Fatalf("assignment for its own organization = %+v, want the policy counted", got)
	}
}
