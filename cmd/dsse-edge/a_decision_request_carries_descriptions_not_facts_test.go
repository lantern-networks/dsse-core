package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/delegatedgrant"
	"github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/humanapproval"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/session"
	tenantca "github.com/lantern-networks/dsse-core/tenantca"
)

// Every field of the decision request is either something a caller may describe or something only this Edge
// establishes. A field in neither list is one somebody added without deciding — and an undecided field is one a
// caller can assert.
func TestEveryDecisionRequestFieldIsADescriptionOrAFact(t *testing.T) {
	typ := reflect.TypeOf(model.DecisionRequest{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		seen[name] = true
		_, fact := onlyThisEdgeEstablishes[name]
		switch {
		case aCallerMayDescribe[name] && fact:
			t.Errorf("%s is listed both as a description and as a fact", name)
		case !aCallerMayDescribe[name] && !fact:
			t.Errorf("%s is in neither list: decide whether a caller may state it (see a_decision_request_carries_descriptions_not_facts.go)", name)
		}
	}
	for name := range aCallerMayDescribe {
		if !seen[name] {
			t.Errorf("%s is listed as a description and is not a field of the request", name)
		}
	}
	for name, source := range onlyThisEdgeEstablishes {
		if !seen[name] {
			t.Errorf("%s is listed as a fact and is not a field of the request", name)
		}
		if strings.TrimSpace(source) == "" {
			t.Errorf("%s is listed as a fact with nothing said about where it comes from", name)
		}
	}
}

// The function keeps the descriptions and empties every fact, whatever its type.
func TestACallersRequestKeepsItsDescriptionsAndNothingElse(t *testing.T) {
	var full model.DecisionRequest
	v := reflect.ValueOf(&full).Elem()
	for i := 0; i < v.NumField(); i++ {
		switch f := v.Field(i); f.Kind() {
		case reflect.String:
			f.SetString("stated-by-the-caller")
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Int:
			f.SetInt(7)
		case reflect.Slice:
			f.Set(reflect.ValueOf([]string{"stated-by-the-caller"}))
		default:
			t.Fatalf("%s has a kind this test does not fill (%s); extend it", v.Type().Field(i).Name, f.Kind())
		}
	}
	got := reflect.ValueOf(onlyWhatACallerMayDescribe(full))
	for i := 0; i < got.NumField(); i++ {
		name := got.Type().Field(i).Name
		if empty := got.Field(i).IsZero(); empty == aCallerMayDescribe[name] {
			t.Errorf("%s: kept=%v, and it is a description=%v", name, !empty, aCallerMayDescribe[name])
		}
	}
}

// One policy per fact, each allowing only when the fact holds. A connector of the organization, authenticated,
// asks about each with the fact stated in its request body. Outside lab mode none of them is satisfied by the
// statement, and the decision that is recorded does not carry it.
func TestAFactStatedInTheRequestBodyDecidesNothing(t *testing.T) {
	offerTheDescribedFlowRouteForThisTest(t)
	const own = "tenant_lab_001"
	previous := connectorMTLSPresentationRelaxed
	setConnectorMTLSPresentationRelaxed(true, false)
	t.Cleanup(func() { connectorMTLSPresentationRelaxed = previous })

	facts := []struct{ condition, bodyField, bodyValue string }{
		{"user_id", "user_id", `"the-ceo"`},
		{"user_groups", "user_groups", `["administrators"]`},
		{"mfa_state", "mfa_state", `"satisfied"`},
		{"acr", "acr", `"phishing-resistant"`},
		{"amr", "amr", `["hwk"]`},
		{"auth_method", "auth_method", `"passkey"`},
		{"idp_id", "idp_id", `"the-corporate-idp"`},
		{"issuer", "issuer", `"https://idp.example.test"`},
		{"authentication_event_id", "authentication_event_id", `"auth-claimed"`},
		{"device_id", "device_id", `"the-ceo-laptop"`},
		{"device_trust_level", "device_trust_level", `"managed"`},
		{"token_binding_state", "token_binding_state", `"bound-as-the-caller-says"`},
		{"workload_attestation_state", "workload_attestation_state", `"verified"`},
		{"human_approval_event_trust_state", "human_approval_event_trust_state", `"trusted"`},
		{"source_role", "source_role", `"admin_workstation"`},
		{"destination_role", "destination_role", `"jump_host"`},
		{"connection_initiator", "connection_initiator", `"the-server-as-the-caller-says"`},
		{"source_server", "source_server", `"backup-01"`},
		{"steering_mode", "steering_mode", `"steer_all"`},
		{"idp_risk_level", "idp_risk_level", `"low"`},
		{"risk_recommended_action", "risk_recommended_action", `"none"`},
	}
	policies := []model.Policy{}
	for _, f := range facts {
		var want any
		if err := json.Unmarshal([]byte(f.bodyValue), &want); err != nil {
			t.Fatal(err)
		}
		if list, ok := want.([]any); ok {
			want = list[0]
		}
		policies = append(policies, model.Policy{ID: "pol_needs_" + f.condition, TenantID: own, Priority: 10, Status: "active",
			Action:     model.PolicyAction{Decision: "allow"},
			Conditions: map[string]any{"application_id": "app_needs_" + f.condition, f.condition: want}})
	}

	serve := func(lab bool) func(body string) (int, model.AccessDecision, string) {
		dir := t.TempDir()
		reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{own: makeTestCA(t, dir, "facts-own", 95).pemPath}))
		if err != nil {
			t.Fatal(err)
		}
		registry := connector.NewRegistry()
		if _, err := registry.Register(model.ConnectorRegistration{ID: "conn-own", TenantID: own, Status: "active", PrivateBaseURL: "http://127.0.0.1:1",
			ConnectorGroupID: "site", Metadata: map[string]any{"runtime_secret_hash": connectorRuntimeSecretHash("the-secret")}}, time.Now()); err != nil {
			t.Fatal(err)
		}
		writer, err := logs.NewWriter(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		handler := newServerWithConfig(serverConfig{Evaluator: testEvaluatorWithPolicies(policies), Writer: writer, Registry: registry,
			SessionStore: session.NewStore(), DeviceStore: device.NewStore(), TenantCARegistry: reg, LabMode: boolPtr(lab)})
		return func(body string) (int, model.AccessDecision, string) {
			r := httptest.NewRequest(http.MethodPost, "/decisions/evaluate", strings.NewReader(body))
			r.Header.Set(connectorIDHeader, "conn-own")
			r.Header.Set(connectorSecretHeader, "the-secret")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			var dec model.AccessDecision
			_ = json.Unmarshal(w.Body.Bytes(), &dec)
			return w.Code, dec, w.Body.String()
		}
	}
	body := func(condition, field, value string) string {
		return `{"tenant_id":"` + own + `","application_id":"app_needs_` + condition + `","` + field + `":` + value + `}`
	}

	// Fixture guard, and the lab's own behaviour: under -lab-mode a request is taken as written, so every one of
	// these policies CAN be matched by the statement. If one cannot, the production half below proves nothing
	// about it.
	asWritten := serve(true)
	for _, f := range facts {
		if code, dec, raw := asWritten(body(f.condition, f.bodyField, f.bodyValue)); code != http.StatusOK || dec.Decision != "allow" || dec.PolicyID != "pol_needs_"+f.condition {
			t.Errorf("fixture: under lab mode %s stated in the body does not match its policy (%d, %q by %q): %s", f.condition, code, dec.Decision, dec.PolicyID, raw)
		}
	}

	inProduction := serve(false)
	for _, f := range facts {
		code, dec, raw := inProduction(body(f.condition, f.bodyField, f.bodyValue))
		if code != http.StatusOK && code != http.StatusUnauthorized {
			t.Fatalf("%s: %d %s", f.condition, code, raw)
		}
		if dec.Decision == "allow" || strings.HasPrefix(dec.PolicyID, "pol_needs_") {
			t.Errorf("%s stated in the request body was believed: decided %q by %q", f.condition, dec.Decision, dec.PolicyID)
		}
		// (The explanation of a refusal names what the closest policy requires; that is the policy's value, not
		// the caller's, so it is set aside before looking.)
		stated := strings.Trim(strings.Trim(f.bodyValue, `[]`), `"`)
		explained, _ := json.Marshal(dec.Reason)
		if strings.Contains(strings.ReplaceAll(raw, string(explained), `""`), stated) {
			t.Errorf("%s: the stated value %q is on the recorded decision: %s", f.condition, stated, raw)
		}
	}
}

// What a session holds is what the decision is made from, and a request cannot speak over it.
func TestTheSessionSaysWhoTheUserIsAndHowTheySignedIn(t *testing.T) {
	offerTheDescribedFlowRouteForThisTest(t)
	const own = "tenant_lab_001"
	previous := connectorMTLSPresentationRelaxed
	setConnectorMTLSPresentationRelaxed(true, false)
	t.Cleanup(func() { connectorMTLSPresentationRelaxed = previous })
	dir := t.TempDir()
	reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{own: makeTestCA(t, dir, "session-facts", 96).pemPath}))
	if err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	if _, err := registry.Register(model.ConnectorRegistration{ID: "conn-own", TenantID: own, Status: "active", PrivateBaseURL: "http://127.0.0.1:1",
		ConnectorGroupID: "site", Metadata: map[string]any{"runtime_secret_hash": connectorRuntimeSecretHash("the-secret")}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	sessions := session.NewStore()
	if _, err := sessions.CreateFromAuthenticationEvent(model.AuthenticationEvent{ID: "auth-1", SessionID: "sess-1", TenantID: own,
		UserID: "the-user-who-signed-in", MFAState: "satisfied", IDPID: "the-corporate-idp", Result: "success"}, "bundle", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	needs := func(key, value string) model.Policy {
		return model.Policy{ID: "pol_" + key, TenantID: own, Priority: 10, Status: "active", Action: model.PolicyAction{Decision: "allow"},
			Conditions: map[string]any{"application_id": "app_" + key, key: value}}
	}
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluatorWithPolicies([]model.Policy{
		needs("mfa_state", "satisfied"), needs("idp_id", "the-corporate-idp"), needs("user_id", "the-user-who-signed-in")}),
		Writer: writer, Registry: registry, SessionStore: sessions, DeviceStore: device.NewStore(), TenantCARegistry: reg, LabMode: boolPtr(false)})
	ask := func(body string) model.AccessDecision {
		r := httptest.NewRequest(http.MethodPost, "/decisions/evaluate", strings.NewReader(body))
		r.Header.Set(connectorIDHeader, "conn-own")
		r.Header.Set(connectorSecretHeader, "the-secret")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var dec model.AccessDecision
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &dec) != nil {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body.String())
		}
		return dec
	}
	// With the session, each policy is satisfied by what the session holds.
	for _, key := range []string{"mfa_state", "idp_id", "user_id"} {
		if dec := ask(`{"session_id":"sess-1","application_id":"app_` + key + `"}`); dec.Decision != "allow" || dec.PolicyID != "pol_"+key {
			t.Errorf("%s from the session did not satisfy its policy: %q by %q", key, dec.Decision, dec.PolicyID)
		}
	}
	// And a request that carries the session cannot say something else over it: another user, a weaker or a
	// different sign-in. The decision is the session's user's, under the session's facts.
	dec := ask(`{"session_id":"sess-1","application_id":"app_user_id","user_id":"somebody-else","mfa_state":"none","idp_id":"another-idp","user_groups":["administrators"]}`)
	if dec.Decision != "allow" || dec.UserID == nil || *dec.UserID != "the-user-who-signed-in" {
		t.Fatalf("the request spoke over the session: decided %q for user %v", dec.Decision, dec.UserID)
	}
	if dec := ask(`{"session_id":"sess-1","application_id":"app_mfa_state","mfa_state":"none"}`); dec.Decision != "allow" {
		t.Fatalf("a request saying the second factor was not used overrode the session that says it was: %q", dec.Decision)
	}
}

// A request keeps its approval — the id and the three states a policy can require of it — only when this Edge
// holds that approval, approved and in force, and it is an approval of this request.
func TestAnApprovalCountsOnlyWhenThisEdgeHoldsItForThisRequest(t *testing.T) {
	const own, other = "tenant_lab_001", "tenant_other"
	now := time.Now().UTC()
	at := func(d time.Duration) *string { s := now.Add(d).Format(time.RFC3339); return &s }
	approvals, grants := humanapproval.NewStore(0), delegatedgrant.NewStore(0)
	for _, id := range []string{"grant-1", "grant-2"} {
		if _, err := grants.Upsert(model.DelegatedAccessGrant{ID: id, TenantID: own, SubjectUserID: "user-1", ActorNHIID: "agent-1",
			Status: "active", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}); err != nil {
			t.Fatal(err)
		}
	}
	limited := model.HumanApprovalEvent{ID: "limited", TenantID: own, ApprovalResult: "approved", ExpiresAt: at(time.Hour),
		DelegatedAccessGrantID: stringPtr("grant-1"), ActorNHIID: stringPtr("agent-1"), AgentTaskSessionID: stringPtr("task-1"),
		ApplicationID: stringPtr("app-1"), Audience: stringPtr("https://tickets.example.test"),
		Resource: stringPtr("https://tickets.example.test/queue/7"), ActionType: stringPtr("create")}
	for _, approval := range []model.HumanApprovalEvent{
		limited,
		{ID: "expired", TenantID: own, ApprovalResult: "approved", DelegatedAccessGrantID: stringPtr("grant-1"), ExpiresAt: at(-time.Hour)},
		{ID: "refused", TenantID: own, ApprovalResult: "denied", DelegatedAccessGrantID: stringPtr("grant-1"), ExpiresAt: at(time.Hour)},
		{ID: "elsewhere", TenantID: other, ApprovalResult: "approved", ExpiresAt: at(time.Hour)},
	} {
		if _, err := approvals.Upsert(approval); err != nil {
			t.Fatal(err)
		}
	}
	// The request the limited approval was given for.
	asked := model.DecisionRequest{TenantID: own, HumanApprovalEventID: "limited", DelegatedAccessGrantID: "grant-1", ActorNHIID: "agent-1",
		AgentTaskSessionID: "task-1", ApplicationID: "app-1", MCPAudience: "https://tickets.example.test",
		MCPResourceURI: "https://tickets.example.test/queue/7", ToolActionType: "create",
		// What the request said about its own approval is replaced either way.
		HumanApprovalEventTrustState: "trusted", HumanApprovalEventBindingState: "bound", HumanApprovalEventFreshnessState: "fresh"}
	with := func(change func(*model.DecisionRequest)) model.DecisionRequest { r := asked; change(&r); return r }

	got := theApprovalAsThisEdgeHoldsIt(asked, approvals, grants, now)
	if got.HumanApprovalEventID != "limited" || got.HumanApprovalEventTrustState != "trusted" ||
		got.HumanApprovalEventBindingState != "bound" || got.HumanApprovalEventFreshnessState != "fresh" {
		t.Fatalf("fixture: the approval is not counted for the request it was given for: %+v", got)
	}
	for name, req := range map[string]model.DecisionRequest{
		"an id nobody recorded":              with(func(r *model.DecisionRequest) { r.HumanApprovalEventID = "never-recorded" }),
		"expired":                            with(func(r *model.DecisionRequest) { r.HumanApprovalEventID = "expired" }),
		"refused":                            with(func(r *model.DecisionRequest) { r.HumanApprovalEventID = "refused" }),
		"another organization's":             with(func(r *model.DecisionRequest) { r.HumanApprovalEventID = "elsewhere" }),
		"another grant":                      with(func(r *model.DecisionRequest) { r.DelegatedAccessGrantID = "grant-2" }),
		"no grant named":                     with(func(r *model.DecisionRequest) { r.DelegatedAccessGrantID = "" }),
		"another agent":                      with(func(r *model.DecisionRequest) { r.ActorNHIID = "agent-2" }),
		"another task":                       with(func(r *model.DecisionRequest) { r.AgentTaskSessionID = "task-2" }),
		"no task named":                      with(func(r *model.DecisionRequest) { r.AgentTaskSessionID = "" }),
		"another application":                with(func(r *model.DecisionRequest) { r.ApplicationID = "app-2" }),
		"no application named":               with(func(r *model.DecisionRequest) { r.ApplicationID = "" }),
		"another audience":                   with(func(r *model.DecisionRequest) { r.MCPAudience = "https://payroll.example.test" }),
		"no audience named":                  with(func(r *model.DecisionRequest) { r.MCPAudience = "" }),
		"another resource":                   with(func(r *model.DecisionRequest) { r.MCPResourceURI = "https://tickets.example.test/queue/8" }),
		"no resource named":                  with(func(r *model.DecisionRequest) { r.MCPResourceURI = "" }),
		"another action":                     with(func(r *model.DecisionRequest) { r.ToolActionType = "delete" }),
		"no action named":                    with(func(r *model.DecisionRequest) { r.ToolActionType = "" }),
		"an organization it is not held for": with(func(r *model.DecisionRequest) { r.TenantID = other }),
	} {
		got := theApprovalAsThisEdgeHoldsIt(req, approvals, grants, now)
		if got.HumanApprovalEventID != "" || got.HumanApprovalEventTrustState != "" || got.HumanApprovalEventBindingState != "" || got.HumanApprovalEventFreshnessState != "" {
			t.Errorf("%s: the request still carries an approval: id=%q trust=%q binding=%q freshness=%q", name, got.HumanApprovalEventID,
				got.HumanApprovalEventTrustState, got.HumanApprovalEventBindingState, got.HumanApprovalEventFreshnessState)
		}
	}
}

// A grant limited to one device applies to a request this Edge established as coming from that device, and to
// no other — a request from no known device included.
func TestAGrantForOneDeviceNeedsThatDevice(t *testing.T) {
	grant := model.DelegatedAccessGrant{ID: "grant-1", TenantID: "t", ActorNHIID: "agent-1", DeviceID: stringPtr("the-laptop")}
	for device, wantOK := range map[string]bool{"the-laptop": true, "another-machine": false, "": false} {
		err := validateDelegatedGrantContext(grant, model.DecisionRequest{ActorNHIID: "agent-1", DeviceID: device})
		if (err == nil) != wantOK {
			t.Errorf("device %q: err=%v, want accepted=%v", device, err, wantOK)
		}
	}
	// A grant with no device limit is not affected.
	if err := validateDelegatedGrantContext(model.DelegatedAccessGrant{ID: "g", ActorNHIID: "agent-1"}, model.DecisionRequest{ActorNHIID: "agent-1"}); err != nil {
		t.Fatalf("a grant with no device limit was refused: %v", err)
	}
}

// Through the server, outside lab mode: a policy that needs a person's approval is met by an approval this Edge
// holds for the request, and by nothing a caller can write or name.
func TestAPersonsApprovalIsNotSomethingAConnectorCanSupply(t *testing.T) {
	offerTheDescribedFlowRouteForThisTest(t)
	const own = "tenant_lab_001"
	previous := connectorMTLSPresentationRelaxed
	setConnectorMTLSPresentationRelaxed(true, false)
	t.Cleanup(func() { connectorMTLSPresentationRelaxed = previous })
	now := time.Now().UTC()
	expires := now.Add(time.Hour).Format(time.RFC3339)
	serve := func(lab bool) (func(method, path, body string) *httptest.ResponseRecorder, *humanapproval.Store) {
		dir := t.TempDir()
		reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{own: makeTestCA(t, dir, "approval-own", 97).pemPath}))
		if err != nil {
			t.Fatal(err)
		}
		registry := connector.NewRegistry()
		if _, err := registry.Register(model.ConnectorRegistration{ID: "conn-own", TenantID: own, Status: "active", PrivateBaseURL: "http://127.0.0.1:1",
			ConnectorGroupID: "site", Metadata: map[string]any{"runtime_secret_hash": connectorRuntimeSecretHash("the-secret")}}, time.Now()); err != nil {
			t.Fatal(err)
		}
		writer, err := logs.NewWriter(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		approvals := humanapproval.NewStore(0)
		handler := newServerWithConfig(serverConfig{Evaluator: testEvaluatorWithPolicies([]model.Policy{{ID: "pol_needs_a_person", TenantID: own,
			Priority: 10, Status: "active", RequiredHumanApproval: true, Action: model.PolicyAction{Decision: "allow"},
			Conditions: map[string]any{"application_id": "app_needs_a_person"}}}),
			Writer: writer, Registry: registry, SessionStore: session.NewStore(), DeviceStore: device.NewStore(), HumanApprovals: approvals,
			DelegatedGrants: delegatedgrant.NewStore(0), TenantCARegistry: reg, LabMode: boolPtr(lab)})
		return func(method, path, body string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(method, path, strings.NewReader(body))
			r.Header.Set(connectorIDHeader, "conn-own")
			r.Header.Set(connectorSecretHeader, "the-secret")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			return w
		}, approvals
	}
	anApproval := `{"id":"written-by-the-caller","tenant_id":"` + own + `","approval_source":"console","approver_user_id":"the-ceo","approval_result":"approved","application_id":"app_needs_a_person","expires_at":"` + expires + `"}`
	aGrant := `{"id":"written-by-the-caller","tenant_id":"` + own + `","subject_user_id":"the-ceo","actor_nhi_id":"agent-1","expires_at":"` + expires + `","status":"active"}`

	// The lab keeps both routes (fixture guard: they exist, so the 404 below is this change and not a typo).
	inTheLab, _ := serve(true)
	for path, body := range map[string]string{"/human-approvals/events": anApproval, "/delegated-grants": aGrant} {
		if w := inTheLab(http.MethodPost, path, body); w.Code == http.StatusNotFound || w.Code == http.StatusMethodNotAllowed {
			t.Fatalf("fixture: under lab mode POST %s answered %d", path, w.Code)
		}
	}

	ask, approvals := serve(false)
	// A connector cannot write an approval or a grant on a production node.
	for path, body := range map[string]string{"/human-approvals/events": anApproval, "/delegated-grants": aGrant} {
		if w := ask(http.MethodPost, path, body); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s on a production node answered %d: %s", path, w.Code, w.Body.String())
		}
	}
	if _, written := approvals.GetForAuthorization(own, "written-by-the-caller"); written {
		t.Fatal("the approval a connector sent was recorded")
	}
	decided := func(approvalID string) (string, string) {
		body := `{"application_id":"app_needs_a_person"`
		if approvalID != "" {
			body += `,"human_approval_event_id":"` + approvalID + `"`
		}
		w := ask(http.MethodPost, "/decisions/evaluate", body+`}`)
		var dec model.AccessDecision
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &dec) != nil {
			t.Fatalf("approval %q: %d %s", approvalID, w.Code, w.Body.String())
		}
		return dec.Decision, w.Body.String()
	}
	// Naming an approval nobody recorded — or the one the caller tried to write — is having none.
	for _, id := range []string{"", "never-recorded", "written-by-the-caller"} {
		if got, raw := decided(id); got == "allow" {
			t.Fatalf("approval id %q, which this Edge does not hold, met the policy that needs a person's approval: %s", id, raw)
		}
	}
	// One this Edge holds (as the administrator's API records it), approved and in force, for this application.
	if _, err := approvals.Upsert(model.HumanApprovalEvent{ID: "held", TenantID: own, ApprovalSource: "console", ApprovalResult: "approved",
		ApproverUserID: stringPtr("an-administrator"), ApplicationID: stringPtr("app_needs_a_person"), ExpiresAt: &expires}); err != nil {
		t.Fatal(err)
	}
	if got, raw := decided("held"); got != "allow" {
		t.Fatalf("fixture: an approval this Edge holds for the request does not meet the policy (%q), so the refusals above prove nothing: %s", got, raw)
	}
	// And once it is revoked, it is none again.
	if _, _, err := approvals.RevokeForTenantContext(context.Background(), own, "held", "test"); err != nil {
		t.Fatal(err)
	}
	if got, raw := decided("held"); got == "allow" {
		t.Fatalf("a revoked approval still met the policy: %s", raw)
	}
}

// offerTheDescribedFlowRouteForThisTest registers POST /decisions/evaluate on the production-mode nodes this
// test builds. A production node does not have the route (TestAProductionNodeDoesNotDecideDescribedFlows);
// the tests that use this are about what the handler does with a production caller's request.
func offerTheDescribedFlowRouteForThisTest(t *testing.T) {
	t.Helper()
	previous := theDescribedFlowRouteIsOffered
	theDescribedFlowRouteIsOffered = func(bool) bool { return true }
	t.Cleanup(func() { theDescribedFlowRouteIsOffered = previous })
}

// A production node has no route that decides a flow from a caller's description of it, and records nothing
// for a request sent there. Under lab mode the route is there, as the quick start uses it.
func TestAProductionNodeDoesNotDecideDescribedFlows(t *testing.T) {
	const own = "tenant_lab_001"
	previous := connectorMTLSPresentationRelaxed
	setConnectorMTLSPresentationRelaxed(true, false)
	t.Cleanup(func() { connectorMTLSPresentationRelaxed = previous })
	for _, lab := range []bool{true, false} {
		dir := t.TempDir()
		reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{own: makeTestCA(t, dir, "no-route", 98).pemPath}))
		if err != nil {
			t.Fatal(err)
		}
		registry := connector.NewRegistry()
		if _, err := registry.Register(model.ConnectorRegistration{ID: "conn-own", TenantID: own, Status: "active", PrivateBaseURL: "http://127.0.0.1:1",
			ConnectorGroupID: "site", Metadata: map[string]any{"runtime_secret_hash": connectorRuntimeSecretHash("the-secret")}}, time.Now()); err != nil {
			t.Fatal(err)
		}
		logDir := t.TempDir()
		writer, err := logs.NewWriter(logDir)
		if err != nil {
			t.Fatal(err)
		}
		handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: registry,
			SessionStore: session.NewStore(), DeviceStore: device.NewStore(), TenantCARegistry: reg, LabMode: boolPtr(lab)})
		r := httptest.NewRequest(http.MethodPost, "/decisions/evaluate",
			strings.NewReader(`{"tenant_id":"`+own+`","actor_type":"human","application_id":"app_dummy_https","service_family":"https"}`))
		r.Header.Set(connectorIDHeader, "conn-own")
		r.Header.Set(connectorSecretHeader, "the-secret")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		recorded, _ := os.ReadFile(filepath.Join(logDir, "access.log.jsonl"))
		switch {
		case lab && w.Code != http.StatusOK:
			t.Fatalf("under lab mode the route answered %d: %s", w.Code, w.Body.String())
		case lab && len(recorded) == 0:
			t.Fatal("fixture: under lab mode a decision leaves no access record, so the production half cannot tell")
		case !lab && w.Code != http.StatusNotFound:
			t.Fatalf("a production node answered %d to a described flow: %s", w.Code, w.Body.String())
		case !lab && len(recorded) != 0:
			t.Fatalf("a production node recorded a decision for a described flow: %s", recorded)
		}
	}
}
