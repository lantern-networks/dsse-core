package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/appcatalog"
	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/idpregistry"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policyrule"
	"github.com/lantern-networks/dsse-core/session"
)

// Review R4-2: a rule naming a person with their source matched a browser sign-in by subject alone. With the
// deployment signing people in through IdP B and the people list importing from both A and B, an allow written
// for A's kim admitted B's kim, on Connector Access and on Internet Access. The session's person is now resolved
// through the IdP connection whose issuer signed the session.

const signedInTestTenant = "tenant_lab_001" // the tenant testEvaluatorWithPolicies decides for

func signedInTestPeople(t *testing.T) (*idpregistry.Store, humanidentity.HumanIdentityDirectoryRuntimeStore) {
	t.Helper()
	reg := idpregistry.NewStore()
	for _, c := range []idpregistry.Connection{
		{TenantID: signedInTestTenant, IdPID: "idp-a", Issuer: "https://a.example", AuthorizationEndpoint: "https://a.example/auth", ClientID: "client"},
		{TenantID: signedInTestTenant, IdPID: "idp-b", Issuer: "https://b.example", AuthorizationEndpoint: "https://b.example/auth", ClientID: "client"},
	} {
		if _, err := reg.Upsert(c); err != nil {
			t.Fatal(err)
		}
	}
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: signedInTestTenant, ID: "a-kim", Source: "idp-a", Subject: "kim", Status: "active"},
		model.HumanIdentity{TenantID: signedInTestTenant, ID: "b-kim", Source: "idp-b", Subject: "kim", Status: "active"},
		model.HumanIdentity{TenantID: signedInTestTenant, ID: "b-lee", Source: "idp-b", Subject: "lee", Status: "active"},
	)
	return reg, directory
}

// signedInRequest is a flow from a browser whose session the OIDC callback minted for this subject and issuer
// (enrichDecisionRequestWithSession puts these on the request).
func signedInRequest(subject, issuer string) model.DecisionRequest {
	return model.DecisionRequest{
		TenantID: signedInTestTenant, SessionID: "sess_" + subject, UserID: subject, SubjectUserID: subject,
		Issuer: issuer, IDPID: "idp_keycloak_lab", Destination: "db.internal", FQDN: "example.org",
		DestinationPort: 443, Protocol: "tcp",
	}
}

func TestAnAllowForOneIdPsPersonDoesNotAdmitAnotherIdPsBrowserSignIn(t *testing.T) {
	reg, directory := signedInTestPeople(t)
	resolver := newSteeredPersonResolver(reg, directory)
	aKim := []model.PersonRef{{Source: "idp-a", Subject: "kim"}}

	connectorAllow := decision.EastWestRule{ID: "allow-a-kim", SourcePeople: aKim, Destinations: []string{"db.internal"}, Mode: "allow"}
	internet := testEvaluatorWithPolicies(policyrule.CompileEgressPolicies(signedInTestTenant, []policyrule.Rule{
		{ID: "allow-a-kim", TenantID: signedInTestTenant, Plane: policyrule.PlaneEgress, Status: policyrule.StatusActive, Priority: 1,
			Source: []string{"iduser:kim"}, People: aKim, Destination: []string{policyrule.SubjectAny},
			Action: policyrule.Action{Access: policyrule.AccessAllow, Inspection: policyrule.InspectionBypass}},
		{ID: "deny-the-rest", TenantID: signedInTestTenant, Plane: policyrule.PlaneEgress, Status: policyrule.StatusActive, Priority: 100,
			Source: []string{policyrule.SubjectAny}, Destination: []string{policyrule.SubjectAny},
			Action: policyrule.Action{Access: policyrule.AccessDeny, Inspection: policyrule.InspectionInspect}},
	}, namedFlowResolver{}))

	for _, c := range []struct {
		name, subject, issuer string
		admitted              bool
	}{
		{"A's kim", "kim", "https://a.example", true},
		{"B's kim", "kim", "https://b.example", false},
		{"B's lee", "lee", "https://b.example", false},
		{"kim, signed in by an issuer no IdP connection has", "kim", "https://other.example", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := resolver.enrichSignedIn(context.Background(), signedInRequest(c.subject, c.issuer), time.Now())
			if _, ok := decision.MatchedEastWestRule([]decision.EastWestRule{connectorAllow}, req); ok != c.admitted {
				t.Errorf("Connector Access: admitted=%t, want %t (person %q from %q)", ok, c.admitted, req.SignedInPersonSubject, req.SignedInPersonSource)
			}
			got := internet.Evaluate(req)
			if (got.Decision == "allow") != c.admitted {
				t.Errorf("Internet Access: %s by %s, want admitted=%t (person %q from %q)", got.Decision, got.PolicyID, c.admitted, req.SignedInPersonSubject, req.SignedInPersonSource)
			}
		})
	}
}

// A deny or a sign-in rule naming a person still reaches the subject of a browser sign-in whose source is not
// known, as a subject named alone does: what the source decides is whom an allow admits.
func TestADenyForAPersonStillReachesABrowserSignInOfTheSubject(t *testing.T) {
	reg, directory := signedInTestPeople(t)
	resolver := newSteeredPersonResolver(reg, directory)
	deny := decision.EastWestRule{ID: "deny-a-kim", SourcePeople: []model.PersonRef{{Source: "idp-a", Subject: "kim"}}, Destinations: []string{"db.internal"}, Mode: "deny", MatchUnknownPerson: true}
	for _, issuer := range []string{"https://a.example", "https://b.example", "https://other.example"} {
		req := resolver.enrichSignedIn(context.Background(), signedInRequest("kim", issuer), time.Now())
		if _, ok := decision.MatchedEastWestRule([]decision.EastWestRule{deny}, req); !ok {
			t.Errorf("the deny for A's kim did not reach kim signed in by %s", issuer)
		}
	}
	internet := testEvaluatorWithPolicies(policyrule.CompileEgressPolicies(signedInTestTenant, []policyrule.Rule{
		{ID: "deny-a-kim", TenantID: signedInTestTenant, Plane: policyrule.PlaneEgress, Status: policyrule.StatusActive, Priority: 1,
			Source: []string{"iduser:kim"}, People: []model.PersonRef{{Source: "idp-a", Subject: "kim"}}, Destination: []string{policyrule.SubjectAny},
			Action: policyrule.Action{Access: policyrule.AccessDeny, Inspection: policyrule.InspectionInspect}},
		{ID: "allow-the-rest", TenantID: signedInTestTenant, Plane: policyrule.PlaneEgress, Status: policyrule.StatusActive, Priority: 100,
			Source: []string{policyrule.SubjectAny}, Destination: []string{policyrule.SubjectAny},
			Action: policyrule.Action{Access: policyrule.AccessAllow, Inspection: policyrule.InspectionInspect}},
	}, namedFlowResolver{}))
	if got := internet.Evaluate(resolver.enrichSignedIn(context.Background(), signedInRequest("kim", "https://other.example"), time.Now())); got.Decision != "deny" {
		t.Errorf("Internet Access: the deny for A's kim did not reach kim of an unknown source: %s by %s", got.Decision, got.PolicyID)
	}
}

func TestTheSignedInPersonIsReadOnlyFromASessionThatIsNotSteered(t *testing.T) {
	reg, directory := signedInTestPeople(t)
	resolver := newSteeredPersonResolver(reg, directory)
	now := time.Now()

	noSession := signedInRequest("kim", "https://a.example")
	noSession.SessionID = ""
	if got := resolver.enrichSignedIn(context.Background(), noSession, now); got.SignedInPersonSubject != "" || got.SignedInPersonSource != "" {
		t.Fatalf("a flow without a session got a signed-in person: %q from %q", got.SignedInPersonSubject, got.SignedInPersonSource)
	}
	steered := signedInRequest("kim", "https://a.example")
	steered.SteeredPersonUnknown = true
	if got := resolver.enrichSignedIn(context.Background(), steered, now); got.SignedInPersonSubject != "" {
		t.Fatal("a steered flow took a signed-in person")
	}
	stale := signedInRequest("kim", "https://b.example")
	stale.SignedInPersonSubject, stale.SignedInPersonSource = "kim", "idp-a"
	if got := resolver.enrichSignedIn(context.Background(), stale, now); got.SignedInPersonSource != "idp-b" {
		t.Fatalf("a person already on the request was kept: source %q", got.SignedInPersonSource)
	}
	var nilResolver *steeredPersonResolver
	if got := nilResolver.enrichSignedIn(context.Background(), stale, now); got.SignedInPersonSubject != "" {
		t.Fatal("no resolver must leave no signed-in person")
	}
}

// Two connections with one issuer are told apart only by the session's IdP id; otherwise the person has no source.
func TestTwoConnectionsWithTheSessionsIssuerAreNotGuessedBetween(t *testing.T) {
	conns := []idpregistry.Connection{
		{TenantID: "t", IdPID: "idp-a", Issuer: "https://same.example"},
		{TenantID: "t", IdPID: "idp-a2", Issuer: "https://same.example"},
		{TenantID: "other", IdPID: "idp-x", Issuer: "https://x.example"},
	}
	if got := signedInIdPConnection(conns, "t", "https://same.example", "idp_keycloak_lab"); got != "" {
		t.Fatalf("two connections with the issuer gave %q", got)
	}
	if got := signedInIdPConnection(conns, "t", "https://same.example", "idp-a2"); got != "idp-a2" {
		t.Fatalf("the session's IdP id did not decide: %q", got)
	}
	if got := signedInIdPConnection(conns, "t", "https://x.example", ""); got != "" {
		t.Fatalf("another organization's connection was used: %q", got)
	}
}

// The private-app route a browser takes with its session cookie, end to end: the signed-in person is read on the
// route itself (handleConnectorApplication), not only by the resolver a unit test calls.
func TestTheBrowserRouteToAPrivateAppAdmitsOnlyThePersonTheRuleNamesWithTheirSource(t *testing.T) {
	const app = "wiki-for-a-kim"
	registry := theIdPRegistry.Load()
	isCP := edgeIsControlPlane
	t.Cleanup(func() { theIdPRegistry.Store(registry); edgeIsControlPlane = isCP })
	edgeIsControlPlane = true

	idpFile := filepath.Join(t.TempDir(), "idp.json")
	snapshot := map[string]any{"connections": map[string]map[string]idpregistry.Connection{signedInTestTenant: {
		"idp-a": {TenantID: signedInTestTenant, IdPID: "idp-a", Type: "oidc", Issuer: "https://a.example", AuthorizationEndpoint: "https://a.example/auth", ClientID: "client"},
		"idp-b": {TenantID: signedInTestTenant, IdPID: "idp-b", Type: "oidc", Issuer: "https://b.example", AuthorizationEndpoint: "https://b.example/auth", ClientID: "client"},
	}}, "defaults": map[string]string{signedInTestTenant: "idp-a"}}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(idpFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, directory := signedInTestPeople(t)

	connectors := connector.NewRegistry()
	if _, err := connectors.Register(model.ConnectorRegistration{ID: "conn-wiki", TenantID: signedInTestTenant, ConnectorGroupID: "site", ApplicationIDs: []string{app}, PrivateBaseURL: "http://connector.local", Status: "registered"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	catalog := appcatalog.NewStore()
	if _, err := catalog.Upsert(context.Background(), appcatalog.Entry{TenantID: signedInTestTenant, ApplicationID: app, ApplicationType: "private_app", Status: "active", Published: true, Destination: "wiki.internal", DestinationPort: 443, PublishProtocol: "web"}, signedInTestTenant, time.Now()); err != nil {
		t.Fatal(err)
	}
	sessions := session.NewStore()
	for _, s := range []struct{ id, subject, issuer string }{{"sess-a-kim", "kim", "https://a.example"}, {"sess-b-kim", "kim", "https://b.example"}, {"sess-b-lee", "lee", "https://b.example"}} {
		subject := s.subject
		if _, err := sessions.CreateFromAuthenticationEvent(model.AuthenticationEvent{ID: "auth-" + s.id, SessionID: s.id, TenantID: signedInTestTenant, UserID: s.subject, SubjectUserID: &subject, IDPID: "idp_keycloak_lab", Result: "success", Metadata: map[string]any{"issuer": s.issuer}}, "bundle", signedInTestTenant, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	proxied := 0
	// The application's own policy admits A's kim. The organization's starting Internet Access rule, authored as a
	// new organization gets it, allows everything: it must not let anyone else in at the browser door, nor an
	// anonymous request on the application route (decision/evaluator.go, 2026-12-19).
	allowAKim := model.Policy{ID: "allow-a-kim", TenantID: signedInTestTenant, Priority: 100, Status: "active",
		Conditions: map[string]any{"application_id": app, "signed_in_person": []any{decision.SteeredPersonKey("idp-a", "kim")}},
		Action:     model.PolicyAction{Decision: "allow"}}
	rules := policyrule.NewStore()
	if _, err := rules.UpsertContext(context.Background(), startingPostureRule(signedInTestTenant)); err != nil {
		t.Fatal(err)
	}
	// And an installed deployment's built-in "Allow HTTPS" (cmd/dsse-install, pol_starting_allow_https).
	allowHTTPS := model.Policy{ID: "pol_starting_allow_https", TenantID: signedInTestTenant, Priority: 100, Status: "active",
		Conditions: map[string]any{"actor_type": "human", "service_family": "https"}, Action: model.PolicyAction{Decision: "allow"}}
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluatorWithPolicies([]model.Policy{allowAKim, allowHTTPS}), RuleStore: rules, Writer: writer, Registry: connectors,
		ApplicationCatalogStore: catalog, SessionStore: sessions, HumanIdentities: directory, IdPConnectionStorePath: idpFile,
		ClientlessAccessEnabled: true, LabMode: boolPtr(true),
		ProxyClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			proxied++
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewBuffer(nil))}, nil
		})}})
	for _, c := range []struct {
		session  string
		admitted bool
	}{{"sess-a-kim", true}, {"sess-b-kim", false}, {"sess-b-lee", false}} {
		before := proxied
		r := httptest.NewRequest(http.MethodGet, "/clientless/apps/"+app, nil)
		r.AddCookie(&http.Cookie{Name: "session_id", Value: c.session})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if got := proxied > before; got != c.admitted || (c.admitted && w.Code != http.StatusOK) {
			t.Errorf("%s: status %d, reached the app=%t, want %t (%s)", c.session, w.Code, got, c.admitted, w.Body.String())
		}
	}
	before := proxied
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/apps/"+app+"?connector_id=conn-wiki", nil))
	if proxied > before || w.Code == http.StatusOK {
		t.Errorf("an anonymous request on the application route reached the app: status %d", w.Code)
	}
}
