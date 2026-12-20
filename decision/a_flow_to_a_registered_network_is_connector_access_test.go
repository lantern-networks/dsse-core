package decision

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// A flow to a registered network — one a Connector route carries — is Connector Access in every posture. The
// posture says what Connector Access does with the flow; it does not hand the flow to the Internet Access rules.

func connectorFlow() model.DecisionRequest {
	req := eastWestRequest("u1", "app.internal.example", "https")
	req.DestinationPort = 443
	req.ConnectorRouteVerified = true
	req.ConnectorFlowFromDevice = true
	return req
}

func internetRuleThatDeniesEverything() model.Policy {
	return model.Policy{
		ID: "internet-deny-all", TenantID: "tenant_test", Name: "deny all", Status: "active", Priority: 1,
		Action: model.PolicyAction{Decision: "deny"},
	}
}

func TestWhileObservingAConnectorFlowIsDecidedAndRecordedByConnectorAccess(t *testing.T) {
	e := eastWestEvaluator(false)
	e.Policies = append(e.Policies, internetRuleThatDeniesEverything())

	// The control: the Internet Access rule does decide a flow no Connector route carries.
	if dec := e.Evaluate(eastWestRequest("u1", "example.com", "https")); dec.Decision != "deny" || dec.PolicyID != "internet-deny-all" {
		t.Fatalf("the Internet Access rule did not decide an internet flow: %s via %q — this test would prove nothing", dec.Decision, dec.PolicyID)
	}

	dec := e.Evaluate(connectorFlow())
	if dec.Decision != "allow" {
		t.Fatalf("observing: decision = %s (%v), want allow", dec.Decision, dec.ReasonCodes)
	}
	if dec.PolicyID != EastWestPolicyClassID {
		t.Fatalf("observing: the row names %q, want Connector Access (%q)", dec.PolicyID, EastWestPolicyClassID)
	}
	if !hasReasonCode(dec.ReasonCodes, "east_west_observe") {
		t.Fatalf("observing: reason codes = %v, want east_west_observe", dec.ReasonCodes)
	}
	if !IsConnectorAccessDecision(dec) {
		t.Fatalf("observing: the decision does not say Connector Access made it: %v", dec.Metadata)
	}
	if logged, _ := dec.Metadata["log_traffic"].(bool); !logged {
		t.Fatalf("observing: an allowed connection to a private application asks for no access-log row: %v", dec.Metadata)
	}
	if got := dec.Metadata["east_west_posture"]; got != "observe" {
		t.Fatalf("posture recorded as %v, want observe", got)
	}
}

func TestWhileObservingALateralProtocolNoConnectorCarriesStaysWithTheInternetAccessRules(t *testing.T) {
	e := eastWestEvaluator(false)
	e.Policies = append(e.Policies, internetRuleThatDeniesEverything())
	dec := e.Evaluate(eastWestRequest("u1", "10.9.8.7", "ssh"))
	if dec.Decision != "deny" || dec.PolicyID != "internet-deny-all" {
		t.Fatalf("an operator's rule stopped applying because Connector Access is only observing: %s via %q", dec.Decision, dec.PolicyID)
	}
}

// Observing lets through what an enrolled device sends. A request for a published application that no device is
// behind (the Portal's browser door, or the application route with no device certificate) is let in only by what
// names the application: a Connector Access rule, or a policy with an application_id condition. A new
// organization's starting rule allows everything and compiles to a policy with no conditions, and an installed
// deployment's built-in "Allow HTTPS" admits every https request: both let anyone into every published
// application while Connector Access was observing (2026-12-19). Every constraint stays, whoever wrote it
// (R5-1, R5-3), a Warn-only refusal is no way in (R5-2), and under PARTIAL ENFORCE the unmatched default does not
// let the visitor in.
func TestWhileObservingABrowsersRequestForAPublishedApplicationIsNotLetThrough(t *testing.T) {
	policy := func(id string, priority int, decision string, conditions map[string]any) model.Policy {
		return model.Policy{ID: id, TenantID: "tenant_test", Status: "active", Priority: priority, Conditions: conditions, Action: model.PolicyAction{Decision: decision}}
	}
	everything := policy(CompiledInternetAccessPolicyIDPrefix+"start-any", 100, "allow", nil)
	allowHTTPS := policy("pol_starting_allow_https", 100, "allow", map[string]any{"actor_type": "human", "service_family": "https"})
	appAllow := policy("app-allow", 100, "allow", map[string]any{"application_id": "wiki"})
	req := connectorFlow()
	req.ConnectorFlowFromDevice = false
	req.ActorType = "human"
	req.ApplicationID = "wiki"
	decide := func(e Evaluator, r model.DecisionRequest) model.AccessDecision { return e.Evaluate(r) }
	observing := func(policies ...model.Policy) Evaluator {
		e := eastWestEvaluator(false)
		e.Policies = append(e.Policies, policies...)
		return e
	}

	// Rules written for something else let no one in.
	for _, starting := range []model.Policy{everything, allowHTTPS} {
		if dec := decide(observing(starting), req); dec.Decision == "allow" {
			t.Fatalf("observing: %s let a visitor in: %s via %q %v", starting.ID, dec.Decision, dec.PolicyID, dec.ReasonCodes)
		}
	}
	if dec := decide(observing(everything, allowHTTPS, appAllow), req); dec.Decision != "allow" || dec.PolicyID != "app-allow" {
		t.Fatalf("observing: the application's own policy did not decide: %s via %q", dec.Decision, dec.PolicyID)
	}

	// The last review round's table: every constraint above the application's allow still decides first.
	for _, c := range []struct {
		name     string
		policies []model.Policy
		want     string
		id       string
	}{
		{"a general sign-in alone", []model.Policy{policy("general-reauth", 10, "require_reauthentication", map[string]any{"service_family": "https"})}, "require_reauthentication", "general-reauth"},
		{"a general sign-in above the application's allow", []model.Policy{policy("general-reauth", 10, "require_reauthentication", map[string]any{"service_family": "https"}), appAllow}, "require_reauthentication", "general-reauth"},
		{"a general sign-in at the same priority as the application's allow", []model.Policy{policy("general-reauth", 100, "require_reauthentication", map[string]any{"service_family": "https"}), appAllow}, "require_reauthentication", "general-reauth"},
		{"a general workload proof above the application's allow", []model.Policy{policy("general-proof", 10, "require_workload_attestation", nil), appAllow}, "require_workload_attestation", "general-proof"},
		{"the application's sign-in above its allow", []model.Policy{policy("app-reauth", 10, "require_reauthentication", map[string]any{"application_id": "wiki"}), appAllow}, "require_reauthentication", "app-reauth"},
		{"a general deny above the application's allow", []model.Policy{policy("general-deny", 10, "deny", map[string]any{"service_family": "https"}), appAllow}, "deny", "general-deny"},
		{"an Internet Access deny above the application's allow", []model.Policy{policy(CompiledInternetAccessPolicyIDPrefix+"deny-any", 10, "deny", nil), appAllow}, "deny", CompiledInternetAccessPolicyIDPrefix + "deny-any"},
		{"a hand-written deny for the application whose id looks compiled", []model.Policy{policy(CompiledInternetAccessPolicyIDPrefix+"by-hand", 10, "deny", map[string]any{"application_id": "wiki"}), appAllow}, "deny", CompiledInternetAccessPolicyIDPrefix + "by-hand"},
	} {
		if dec := decide(observing(append([]model.Policy{everything, allowHTTPS}, c.policies...)...), req); dec.Decision != c.want || dec.PolicyID != c.id {
			t.Fatalf("%s: %s via %q, want %s via %q", c.name, dec.Decision, dec.PolicyID, c.want, c.id)
		}
	}

	// A general allow that requires something decides as that requirement while it is unmet; met, it is no way in.
	gated := policy("general-allow-proof", 10, "allow", map[string]any{"service_family": "https"})
	gated.RequiredWorkloadAttestation = true
	if dec := decide(observing(gated, appAllow), req); dec.Decision != "require_workload_attestation" || dec.PolicyID != "general-allow-proof" {
		t.Fatalf("an unmet general proof: %s via %q", dec.Decision, dec.PolicyID)
	}
	proven := req
	proven.WorkloadAttestationState = "verified"
	if dec := decide(observing(gated, appAllow), proven); dec.Decision != "allow" || dec.PolicyID != "app-allow" {
		t.Fatalf("a met general proof with the application's allow: %s via %q, want the application's allow", dec.Decision, dec.PolicyID)
	}
	if dec := decide(observing(gated), proven); dec.Decision == "allow" {
		t.Fatalf("a met general proof let a visitor in with nothing for the application: %s via %q", dec.Decision, dec.PolicyID)
	}
	fresh := policy("general-allow-fresh", 10, "allow", map[string]any{"service_family": "https"})
	fresh.Metadata = map[string]any{"authentication_max_age_seconds": 300}
	if dec := decide(observing(fresh, appAllow), req); dec.Decision != "require_reauthentication" || dec.PolicyID != "general-allow-fresh" {
		t.Fatalf("a general sign-in age with no sign-in: %s via %q", dec.Decision, dec.PolicyID)
	}
	signedIn := req
	signedIn.AuthTime = time.Now().UTC().Format(time.RFC3339)
	if dec := decide(observing(fresh), signedIn); dec.Decision == "allow" {
		t.Fatalf("a met general sign-in age let a visitor in with nothing for the application: %s via %q", dec.Decision, dec.PolicyID)
	}
	gatedWarn := policy("general-warn-proof", 10, "warn", map[string]any{"service_family": "https"})
	gatedWarn.RequiredWorkloadAttestation = true
	if dec := decide(observing(gatedWarn, appAllow), req); dec.Decision != "require_workload_attestation" {
		t.Fatalf("an unmet general proof on a warn policy: %s via %q", dec.Decision, dec.PolicyID)
	}
	bound := policy("general-allow-bound", 10, "warn", nil)
	bound.RequiredTokenBinding = true
	if dec := decide(observing(bound, appAllow), req); dec.Decision != "deny" {
		t.Fatalf("a general allow with a requirement checked later let a visitor through: %s via %q", dec.Decision, dec.PolicyID)
	}

	// A Connector Access rule written for the application decides the visitor while observing too.
	for _, mode := range []string{EastWestModeAllow, EastWestModeDeny} {
		rule := EastWestRule{ID: "rule-wiki-" + mode, Priority: 1, Destinations: []string{"app.internal.example"}, Mode: mode}
		e := eastWestEvaluator(false, rule)
		e.Policies = append(e.Policies, everything, allowHTTPS, appAllow)
		if dec := e.Evaluate(req); dec.Decision != mode || dec.PolicyID != rule.ID {
			t.Fatalf("observing: the %s rule for the application did not decide the visitor: %s via %q", mode, dec.Decision, dec.PolicyID)
		}
	}

	// R5-2: a rule only at Warn that would refuse or ask for sign-in is no way in, in any stage. The next rule
	// decides; with none, the visitor is refused. A device's flow keeps the Warn behaviour.
	for _, mode := range []string{EastWestModeDeny, EastWestModeAuthenticate} {
		warnOnly := EastWestRule{ID: "warn-" + mode, Priority: 1, Destinations: []string{"app.internal.example"}, Mode: mode, Warn: true}
		later := EastWestRule{ID: "later-allow", Priority: 50, Destinations: []string{"app.internal.example"}, Mode: EastWestModeAllow}
		laterDeny := EastWestRule{ID: "later-deny", Priority: 50, Destinations: []string{"app.internal.example"}, Mode: EastWestModeDeny}
		for _, enabled := range []bool{false, true} {
			for _, allowUnmatched := range []bool{false, true} {
				e := eastWestEvaluator(enabled, warnOnly)
				e.EastWestAllowUnmatched = allowUnmatched
				e.Policies = append(e.Policies, everything, allowHTTPS)
				if dec := e.Evaluate(req); dec.Decision == "allow" {
					t.Fatalf("enforce=%t partial=%t: a %s rule only at Warn let a visitor in (%v)", enabled, allowUnmatched, mode, dec.ReasonCodes)
				}
				e = eastWestEvaluator(enabled, warnOnly, laterDeny)
				e.EastWestAllowUnmatched = allowUnmatched
				if dec := e.Evaluate(req); dec.Decision != "deny" || dec.PolicyID != "later-deny" {
					t.Fatalf("enforce=%t partial=%t: the deny after a %s Warn rule did not decide: %s via %q", enabled, allowUnmatched, mode, dec.Decision, dec.PolicyID)
				}
				e = eastWestEvaluator(enabled, warnOnly, later)
				e.EastWestAllowUnmatched = allowUnmatched
				if dec := e.Evaluate(req); dec.Decision != "allow" || dec.PolicyID != "later-allow" {
					t.Fatalf("enforce=%t partial=%t: the allow after a %s Warn rule did not decide: %s via %q", enabled, allowUnmatched, mode, dec.Decision, dec.PolicyID)
				}
			}
		}
		device := eastWestEvaluator(true, warnOnly)
		if dec := device.Evaluate(connectorFlow()); dec.Decision != "allow" || dec.ReasonCodes[0] != "east_west_warn" {
			t.Fatalf("a device's flow lost the %s Warn behaviour: %s %v", mode, dec.Decision, dec.ReasonCodes)
		}
	}

	// A device certificate identifies the requester: the ordinary policies still apply to it.
	managed := req
	managed.DeviceID = "dev-1"
	if dec := decide(observing(everything), managed); dec.Decision != "allow" {
		t.Fatalf("observing: a managed device's request was decided %s via %q", dec.Decision, dec.PolicyID)
	}

	// Partial Enforce lets an unmatched device flow through; an unmatched visitor is refused.
	partial := eastWestEvaluator(true)
	partial.EastWestAllowUnmatched = true
	partial.Policies = append(partial.Policies, everything, allowHTTPS)
	if dec := partial.Evaluate(req); dec.Decision != "deny" {
		t.Fatalf("partial enforce: a visitor no rule admits was decided %s via %q %v", dec.Decision, dec.PolicyID, dec.ReasonCodes)
	}
	if dec := partial.Evaluate(connectorFlow()); dec.Decision != "allow" {
		t.Fatalf("partial enforce: an unmatched device flow was decided %s, want the unmatched allow", dec.Decision)
	}

	// An enrolled device's flow is still observed and let through.
	if dec := eastWestEvaluator(false).Evaluate(connectorFlow()); dec.Decision != "allow" {
		t.Fatalf("observing: a device flow was decided %s", dec.Decision)
	}
}

func TestAConnectorAccessRowNamesTheRuleThatDecided(t *testing.T) {
	rule := EastWestRule{ID: "rule-finance-app", Priority: 1, Destinations: []string{"app.internal.example"}, Mode: EastWestModeAllow}
	e := eastWestEvaluator(true, rule)
	if dec := e.Evaluate(connectorFlow()); dec.Decision != "allow" || dec.PolicyID != "rule-finance-app" {
		t.Fatalf("matched rule: %s via %q, want allow via the rule's own id", dec.Decision, dec.PolicyID)
	}
	other := connectorFlow()
	other.Destination = "other.internal.example"
	if dec := e.Evaluate(other); dec.Decision != "deny" || dec.PolicyID != EastWestPolicyClassID {
		t.Fatalf("no rule matched: %s via %q, want deny via %q", dec.Decision, dec.PolicyID, EastWestPolicyClassID)
	}
}

func TestARequestInsideAConnectionThatSignedInIsNotAskedToSignInAgain(t *testing.T) {
	authenticate := EastWestRule{ID: "rule-signin", Priority: 1, Destinations: []string{"app.internal.example"}, Mode: EastWestModeAuthenticate, MaxAgeSecondsSet: true}
	e := eastWestEvaluator(true, authenticate)

	atOpen := e.Evaluate(connectorFlow())
	if atOpen.Decision != "authenticate_required" {
		t.Fatalf("when the connection opens the rule must ask for sign-in; got %s", atOpen.Decision)
	}
	inside := connectorFlow()
	inside.ConnectorSignInDoneForRule = "rule-signin"
	dec := e.Evaluate(inside)
	if dec.Decision != "allow" || !hasReasonCode(dec.ReasonCodes, "east_west_connection_authenticated") || dec.PolicyID != "rule-signin" {
		t.Fatalf("inside the connection: %s %v via %q", dec.Decision, dec.ReasonCodes, dec.PolicyID)
	}
	if len(dec.Actions) != 0 {
		t.Fatalf("an allowed request still carries a sign-in action: %+v", dec.Actions)
	}

	// A rule that denies is not softened by the connection having been opened.
	deny := EastWestRule{ID: "rule-deny", Priority: 1, Destinations: []string{"app.internal.example"}, Mode: EastWestModeDeny}
	if dec := eastWestEvaluator(true, deny).Evaluate(inside); dec.Decision != "deny" {
		t.Fatalf("a deny rule let a request through inside an open connection: %s", dec.Decision)
	}
	// Nor is the default when nothing matches.
	if dec := eastWestEvaluator(true).Evaluate(inside); dec.Decision != "deny" {
		t.Fatalf("full enforcement let an unmatched request through inside an open connection: %s", dec.Decision)
	}
}

func TestARequestBodyCannotClaimAConnectorMark(t *testing.T) {
	var req model.DecisionRequest
	body := `{"tenant_id":"t","ConnectorRouteVerified":true,"connector_route_verified":true,"ConnectorSignInDoneForRule":"r","connector_sign_in_done_for_rule":"r","ConnectorFlowFromDevice":true,"connector_flow_from_device":true}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	if req.ConnectorRouteVerified || req.ConnectorSignInDoneForRule != "" || req.ConnectorFlowFromDevice {
		t.Fatalf("a client moved its request to Connector Access by claiming it: %+v", req)
	}
}

// Review finding (2026-11-14): "the connection was let through" was taken as "the sign-in was done". A device
// connects by address under a plain allow; its first request names a host a different rule guards with a
// sign-in. Nothing has been proved about that rule.
func TestAConnectionLetThroughByOneRuleHasNotSignedInForAnother(t *testing.T) {
	allowByAddress := EastWestRule{ID: "rule-allow-address", Priority: 10, Destinations: []string{"10.20.30.40"}, Mode: EastWestModeAllow}
	signInForHost := EastWestRule{ID: "rule-signin-host", Priority: 1, Destinations: []string{"app.internal.example"}, Mode: EastWestModeAuthenticate, RequiredAMR: []string{"phishing_resistant"}}
	e := eastWestEvaluator(true, allowByAddress, signInForHost)

	atOpen := connectorFlow()
	atOpen.Destination = "10.20.30.40"
	opened := e.Evaluate(atOpen)
	if opened.Decision != "allow" || opened.PolicyID != "rule-allow-address" {
		t.Fatalf("the connection by address: %s via %q", opened.Decision, opened.PolicyID)
	}
	if got := ConnectorSignInDoneForRule(opened); got != "" {
		t.Fatalf("a plain allow is reported as a completed sign-in for %q", got)
	}
	firstRequest := connectorFlow() // names the host
	firstRequest.ConnectorSignInDoneForRule = ConnectorSignInDoneForRule(opened)
	if dec := e.Evaluate(firstRequest); dec.Decision != "authenticate_required" || dec.PolicyID != "rule-signin-host" {
		t.Fatalf("the first request for the guarded host: %s %v via %q, want the sign-in asked for", dec.Decision, dec.ReasonCodes, dec.PolicyID)
	}
	// Evidence for one rule is not evidence for another either.
	firstRequest.ConnectorSignInDoneForRule = "rule-some-other-signin"
	if dec := e.Evaluate(firstRequest); dec.Decision != "authenticate_required" {
		t.Fatalf("a sign-in for another rule satisfied this one: %s", dec.Decision)
	}
	// And observing proves nothing.
	observed := eastWestEvaluator(false).Evaluate(connectorFlow())
	if got := ConnectorSignInDoneForRule(observed); got != "" {
		t.Fatalf("an observed flow is reported as a completed sign-in for %q", got)
	}
	// What does count: the decision that asked for this rule's sign-in, for a flow then let through.
	asked := eastWestEvaluator(true, signInForHost).Evaluate(connectorFlow())
	if got := ConnectorSignInDoneForRule(asked); got != "rule-signin-host" {
		t.Fatalf("the rule whose sign-in was asked for is reported as %q", got)
	}
}
