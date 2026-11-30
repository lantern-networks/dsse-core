package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/session"
	tenantca "github.com/lantern-networks/dsse-core/tenantca"
)

// A deployment may not require a connector to present a certificate; a registered connector is then
// authenticated by the secret of its own registration. The gate knew whose registration that was and said only
// yes. With no certificate to read, the routes behind it took the organization named in the body, or carried by
// a session — so a connector of one organization was decided under another's policy and wrote into another's
// records. What the gate authenticated now holds every request it lets in.
func TestAConnectorWithoutACertificateSpeaksOnlyForItsOwnOrganization(t *testing.T) {
	offerTheDescribedFlowRouteForThisTest(t)
	const own, other = "tenant_lab_001", "tenant_other"
	previous := connectorMTLSPresentationRelaxed
	setConnectorMTLSPresentationRelaxed(true, false)
	t.Cleanup(func() { connectorMTLSPresentationRelaxed = previous })

	dir := t.TempDir()
	reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{
		own: makeTestCA(t, dir, "no-cert-own", 91).pemPath, other: makeTestCA(t, dir, "no-cert-other", 92).pemPath,
	}))
	if err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	if _, err := registry.Register(model.ConnectorRegistration{ID: "conn-own", TenantID: own, Status: "active", PrivateBaseURL: "http://127.0.0.1:1", ConnectorGroupID: "site",
		Metadata: map[string]any{"runtime_secret_hash": connectorRuntimeSecretHash("the-secret-of-conn-own")}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	sessions := session.NewStore()
	devices := device.NewStore()
	for _, tenant := range []string{own, other} {
		if _, err := sessions.CreateFromAuthenticationEvent(model.AuthenticationEvent{ID: "auth-" + tenant, SessionID: "sess-" + tenant,
			TenantID: tenant, UserID: "user-" + tenant, Result: "success"}, "bundle", "", time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := devices.Register(model.Device{ID: "dev-" + tenant, TenantID: tenant}, model.PolicyBundle{TenantID: tenant}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The policy an organization writes to make people sign in: re-authenticate without a session, allow with one.
	withOrWithoutASession := func(present, decision string, priority int) model.Policy {
		return model.Policy{ID: "pol_session_" + present, TenantID: own, Priority: priority, Status: "active",
			Conditions: map[string]any{"application_id": "app_private_internal_web", "service_family": "https", "session_id_present": present},
			Action:     model.PolicyAction{Decision: decision}}
	}
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluatorWithPolicies([]model.Policy{
		withOrWithoutASession("false", "require_reauthentication", 10), withOrWithoutASession("true", "allow", 20),
		// And policies that allow only what the connection proved: a verified certificate, and one device's.
		{ID: "pol_needs_a_certificate", TenantID: own, Priority: 10, Status: "active", Action: model.PolicyAction{Decision: "allow"},
			Conditions: map[string]any{"application_id": "app_needs_a_certificate", "transport_client_cert_verified": "true"}},
		{ID: "pol_needs_one_device", TenantID: own, Priority: 10, Status: "active", Action: model.PolicyAction{Decision: "allow"},
			Conditions: map[string]any{"application_id": "app_needs_one_device", "transport_device_identity": "the-ceo-laptop"}}}),
		Writer: writer, Registry: registry,
		SessionStore: sessions, DeviceStore: devices, TenantCARegistry: reg, LabMode: boolPtr(false)})
	ask := func(method, path, body, secret string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set(connectorIDHeader, "conn-own")
		r.Header.Set(connectorSecretHeader, secret)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	const secret = "the-secret-of-conn-own"

	// Fixture guards: the secret is what lets it in, and its own organization's request is answered.
	if w := ask(http.MethodPost, "/decisions/evaluate", `{"tenant_id":"tenant_lab_001"}`, "not-the-secret"); w.Code != http.StatusUnauthorized {
		t.Fatalf("fixture: a wrong secret was answered %d, so the gate is not what admits this connector", w.Code)
	}
	for _, body := range []string{`{"tenant_id":"tenant_lab_001"}`, `{}`, `{"session_id":"sess-tenant_lab_001"}`} {
		w := ask(http.MethodPost, "/decisions/evaluate", body, secret)
		if w.Code != http.StatusOK {
			t.Fatalf("the connector's own organization's request %s was answered %d: %s", body, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), own) || strings.Contains(w.Body.String(), other) {
			t.Fatalf("request %s was not decided as the connector's own organization: %s", body, w.Body.String())
		}
	}

	// Another organization named in the body is refused before anything of it is read. The refusal repeats
	// only what the caller sent.
	for _, body := range []string{`{"tenant_id":"tenant_other"}`, `{"tenant_id":"tenant_other","session_id":"sess-tenant_other"}`} {
		w := ask(http.MethodPost, "/decisions/evaluate", body, secret)
		if w.Code != http.StatusForbidden {
			t.Fatalf("a connector of %s asked for a decision with %s and was answered %d: %s", own, body, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "user-"+other) {
			t.Fatalf("the refusal discloses the other organization's session: %s", w.Body.String())
		}
	}

	// ★ A SESSION OF ANOTHER ORGANIZATION IS A SESSION THAT IS NOT THERE. The caller names no organization and
	// holds only a session id. The answer is the one an id that does not exist gets — same status, and
	// nowhere in it the organization the session belongs to, its user, or its authentication.
	foreign := ask(http.MethodPost, "/decisions/evaluate", `{"session_id":"sess-tenant_other"}`, secret)
	missing := ask(http.MethodPost, "/decisions/evaluate", `{"session_id":"sess-that-does-not-exist"}`, secret)
	if foreign.Code != missing.Code {
		t.Fatalf("another organization's session is answered %d and one that does not exist %d: a caller can tell them apart", foreign.Code, missing.Code)
	}
	// (The id the caller sent is echoed and happens to contain the organization's name in this fixture.)
	answered := strings.ReplaceAll(foreign.Body.String(), "sess-"+other, "SESSION")
	for _, disclosed := range []string{other, "user-" + other, "auth-" + other} {
		if strings.Contains(answered, disclosed) {
			t.Fatalf("the answer about another organization's session names %q: %s", disclosed, foreign.Body.String())
		}
	}
	if !strings.Contains(foreign.Body.String(), own) {
		t.Fatalf("the request was not decided as the caller's own organization: %s", foreign.Body.String())
	}

	// ★ AND AN ID THAT IS NOT A LIVE SESSION OF THE CALLER'S ORGANIZATION IS NO SESSION TO THE POLICY. The id
	// used to stay on the request, and the policy asks whether there is a session by whether the id is empty:
	// another organization's session, or a string nobody ever signed in for, was allowed as a signed-in user.
	decided := func(session string) (string, string) {
		body := `{"actor_type":"human","application_id":"app_private_internal_web","service_family":"https"`
		if session != "" {
			body += `,"session_id":"` + session + `"`
		}
		w := ask(http.MethodPost, "/decisions/evaluate", body+`}`, secret)
		var got struct {
			Decision  string  `json:"decision"`
			SessionID *string `json:"session_id"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("session %q: %d %s", session, w.Code, w.Body.String())
		}
		if got.SessionID == nil {
			return got.Decision, ""
		}
		return got.Decision, *got.SessionID
	}
	if got, recorded := decided("sess-" + own); got != "allow" || recorded != "sess-"+own {
		t.Fatalf("fixture: the caller's own live session is decided %q (session %q), so the policy is not the one under test", got, recorded)
	}
	for _, notASession := range []string{"", "sess-" + other, "sess-that-does-not-exist"} {
		got, recorded := decided(notASession)
		if got != "require_reauthentication" {
			t.Fatalf("session id %q is not a live session of %s and the request was decided %q", notASession, own, got)
		}
		if recorded != "" {
			t.Fatalf("session id %q is recorded on the decision as its session", notASession)
		}
	}

	// ★ WHAT THE CONNECTION PROVED IS NOT SOMETHING A CALLER SAYS. This connector presented no certificate. A
	// body saying a certificate was verified, or naming a device, satisfies neither policy, and the decision
	// that is recorded does not carry the claim.
	for app, body := range map[string]string{
		"app_needs_a_certificate": `"transport_client_cert_verified":true`,
		"app_needs_one_device":    `"transport_client_cert_verified":true,"transport_device_identity":"the-ceo-laptop"`,
	} {
		for _, claim := range []string{"", "," + body} {
			w := ask(http.MethodPost, "/decisions/evaluate", `{"actor_type":"human","application_id":"`+app+`"`+claim+`}`, secret)
			var got struct {
				Decision string `json:"decision"`
				PolicyID string `json:"policy_id"`
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
				t.Fatalf("%s: %d %s", app, w.Code, w.Body.String())
			}
			if got.Decision == "allow" || strings.HasPrefix(got.PolicyID, "pol_needs_") {
				t.Fatalf("%s with the body claiming %q was decided %q by %q: the claim was believed", app, claim, got.Decision, got.PolicyID)
			}
			if strings.Contains(w.Body.String(), "the-ceo-laptop") {
				t.Fatalf("%s: the claimed device is on the decision: %s", app, w.Body.String())
			}
		}
	}

	// The routes that read one organization's records answer for its own and have nothing of the other's.
	for path, want := range map[string]int{
		"/sessions/sess-" + own: http.StatusOK, "/sessions/sess-" + other: http.StatusNotFound,
		"/devices/dev-" + own: http.StatusOK, "/devices/dev-" + other: http.StatusNotFound,
	} {
		if w := ask(http.MethodGet, path, "", secret); w.Code != want {
			t.Fatalf("GET %s answered %d, want %d: %s", path, w.Code, want, w.Body.String())
		}
	}

	// A device report filed through the connector gate cannot place a device in another organization.
	if w := ask(http.MethodPost, "/devices/register", `{"id":"dev-planted","tenant_id":"tenant_other"}`, secret); w.Code != http.StatusForbidden {
		t.Fatalf("a connector of %s registered a device into %s: %d %s", own, other, w.Code, w.Body.String())
	}
	if _, planted := devices.Get("dev-planted"); planted {
		t.Fatal("the device was stored")
	}
	if w := ask(http.MethodPost, "/devices/dev-"+other+"/heartbeat", `{"tenant_id":"tenant_other"}`, secret); w.Code != http.StatusForbidden {
		t.Fatalf("a connector of %s reported for a device as %s: %d %s", own, other, w.Code, w.Body.String())
	}

	// ★ AND A DEVICE OF ANOTHER ORGANIZATION IS A DEVICE THAT IS NOT THERE. Reported for without naming an
	// organization, or as the caller's own: the answer is the one an unknown device gets, word for word apart
	// from the id the caller sent, and the device is not touched.
	before, _ := devices.Get("dev-" + other)
	for _, body := range []string{`{}`, `{"tenant_id":"tenant_lab_001"}`} {
		held := ask(http.MethodPost, "/devices/dev-"+other+"/heartbeat", body, secret)
		absent := ask(http.MethodPost, "/devices/dev-nobody-has/heartbeat", body, secret)
		if held.Code != http.StatusNotFound || held.Code != absent.Code {
			t.Fatalf("heartbeat %s: another organization's device answered %d, an unknown one %d", body, held.Code, absent.Code)
		}
		if got, want := strings.ReplaceAll(held.Body.String(), "dev-"+other, "ID"), strings.ReplaceAll(absent.Body.String(), "dev-nobody-has", "ID"); got != want {
			t.Fatalf("heartbeat %s: the two refusals differ, so a caller learns the device exists elsewhere:\n%s\n%s", body, got, want)
		}
	}
	if after, _ := devices.Get("dev-" + other); after.LastSeenAt != before.LastSeenAt || after.TenantID != other {
		t.Fatal("another organization's device was changed by the report")
	}
}
