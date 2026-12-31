package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// A Connector and a device of one organization hold certificates from the same CA, each under a name of its own.
// The entrances a Connector uses asked that the name in the certificate be the name the caller gave, which a device
// giving its own name satisfies: an enrolled device's certificate registered a Connector with a name it declared as
// a route, read the organization's devices, wrote into the two logs and the record of what names resolve to, and
// reported the state of another device. What enrolled is recorded with the enrolment, and the entrances ask it: a
// device's certificate is refused at each of them, and a Connector's still authenticates it on an Edge that has
// never met it.
func TestADevicesCertificateIsNotAConnectors(t *testing.T) {
	const tenant = "tenant_lab_001"
	dir := t.TempDir()
	ca := makeTestCA(t, dir, "acme-device-ca", 91)
	reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{tenant: ca.pemPath}))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	ledger := enrolledinventory.NewLedger()
	enrol := func(id, note, site string) {
		t.Helper()
		if _, _, err := ledger.EnrollForTenantAs(id, tenant, "", note, now, "", "", site); err != nil {
			t.Fatal(err)
		}
	}
	enrol("pc-1", "enrolled with a token issued by an administrator", "")
	enrol("pc-2", "enrolled with a token issued by an administrator", "")
	enrol("conn-new", enrolledinventory.ConnectorEnrolmentNote("honsha"), "honsha")
	// Enrolled by a release that recorded only the note.
	enrol("conn-old", enrolledinventory.ConnectorEnrolmentNote("honsha"), "")
	devices := device.NewStore()
	for _, id := range []string{"pc-1", "pc-2"} {
		if _, err := devices.Register(model.Device{ID: id, TenantID: tenant}, model.PolicyBundle{TenantID: tenant}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: registry,
		DeviceStore: devices, TenantCARegistry: reg, EnrolledLedger: ledger, LabMode: boolPtr(false)})
	chains := map[string][][]*x509.Certificate{}
	as := func(identity, method, path, body string, header ...string) *httptest.ResponseRecorder {
		t.Helper()
		if chains[identity] == nil {
			if chains[identity] = leafSignedBy(t, ca, identity, reg.Pool); len(chains[identity]) == 0 {
				t.Fatalf("the certificate of %s did not verify", identity)
			}
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(connectorIDHeader, identity)
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{chains[identity][0][0]}, VerifiedChains: chains[identity]}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	registration := func(id string) string {
		return `{"id":"` + id + `","tenant_id":"` + tenant + `","private_base_url":"http://127.0.0.1","reachable_routes":{"fqdn_domains":["files.corp.example"]}}`
	}

	// The device's certificate, at every entrance that asks for a Connector.
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/connectors/register", registration("pc-1")},
		{http.MethodGet, "/connectors/pc-1/tunnel", ""},
		{http.MethodPost, "/connectors/pc-1/heartbeat", `{}`},
		{http.MethodGet, "/connectors/pc-1/effective-routes", ""},
		{http.MethodGet, "/devices", ""},
		{http.MethodGet, "/devices/pc-2", ""},
		{http.MethodPost, "/logs/access", `{"tenant_id":"` + tenant + `"}`},
		{http.MethodPost, "/logs/audit", `{"tenant_id":"` + tenant + `"}`},
		{http.MethodPost, "/ingest/dns-resolution-observation", `{"tenant_id":"` + tenant + `"}`},
	} {
		if w := as("pc-1", c.method, c.path, c.body); w.Code != http.StatusUnauthorized {
			t.Errorf("a device's certificate at %s %s: HTTP %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	if _, held := registry.Get("pc-1"); held {
		t.Error("the device is registered as a Connector")
	}
	// A device says its own state, and nobody else's.
	if w := as("pc-1", http.MethodPost, "/devices/pc-2/agent-status", `{"device_id":"pc-2","status":"healthy"}`); w.Code != http.StatusForbidden {
		t.Errorf("a device reported another device's state: HTTP %d %s", w.Code, w.Body)
	}
	if w := as("pc-1", http.MethodPost, "/devices/pc-1/agent-status", `{"device_id":"pc-1","status":"healthy"}`); w.Code != http.StatusAccepted {
		t.Errorf("a device could not report its own state: HTTP %d %s", w.Code, w.Body)
	}

	// A Connector's certificate registers it on an Edge that has never met it, and then reads what a Connector reads.
	for _, id := range []string{"conn-new", "conn-old"} {
		if w := as(id, http.MethodPost, "/connectors/register", registration(id)); w.Code != http.StatusCreated {
			t.Fatalf("%s could not register with its certificate: HTTP %d %s", id, w.Code, w.Body)
		}
		if w := as(id, http.MethodGet, "/connectors/"+id+"/effective-routes", ""); w.Code != http.StatusOK {
			t.Errorf("%s could not read its routes: HTTP %d %s", id, w.Code, w.Body)
		}
	}
	// A Connector is not registered under a device's name, by a Connector either.
	if w := as("conn-new", http.MethodPost, "/connectors/register", registration("pc-2")); w.Code != http.StatusUnauthorized {
		t.Errorf("a Connector was registered under a device's name: HTTP %d %s", w.Code, w.Body)
	}

	// An identity this node has no enrolment for (it has not been sent it yet, or its organization issues its own
	// certificates) does not register by its certificate alone.
	if w := as("conn-unheard-of", http.MethodPost, "/connectors/register", registration("conn-unheard-of")); w.Code != http.StatusUnauthorized {
		t.Errorf("an identity with no enrolment recorded registered by its certificate alone: HTTP %d %s", w.Code, w.Body)
	}
	// Once the name is permitted to enrol again, the certificate of the enrolment before is no Connector's.
	if _, _, err := ledger.AllowReenrolment("conn-old", tenant, now); err != nil {
		t.Fatal(err)
	}
	if entry, _ := ledger.EntryFor("conn-old"); entry.EnrolledAsConnectorOf() != "" {
		t.Errorf("a name permitted to enrol again is still recorded as a Connector of %q", entry.EnrolledAsConnectorOf())
	}
}

// Where the routes are the control plane's, a name a Connector declares for itself is not a route, as a network it
// declares is not one until an administrator adopts it: whoever registered a Connector used to choose which names
// were carried to it. The names an administrator gives its Site are its routes.
func TestANameAConnectorDeclaresIsNotARouteWhereTheControlPlaneConfiguresThem(t *testing.T) {
	declared := []model.ConnectorRegistration{{ID: "c1", ConnectorGroupID: "honsha",
		ReachableRoutes: model.ConnectorReachableRoutes{FQDNDomains: []string{"files.corp.example"}}}}
	configured := newConnectorRouteGovernanceWithOptions("", true)
	if got := configured.Apply("t", declared)[0].ReachableRoutes.FQDNDomains; len(got) != 0 {
		t.Fatalf("a name the Connector declared is a route: %v", got)
	}
	if err := configured.AddAuthored("t", "honsha", authoredRoute{FQDN: "wiki.corp.example"}); err != nil {
		t.Fatal(err)
	}
	if got := configured.Apply("t", declared)[0].ReachableRoutes.FQDNDomains; len(got) != 1 || got[0] != "wiki.corp.example" {
		t.Fatalf("the routes are not the names the administrator gave the Site: %v", got)
	}
	// The earlier model, where a Connector's own declaration is its routes, is as it was.
	legacy := newConnectorRouteGovernanceWithOptions("", false)
	if got := legacy.Apply("t", declared)[0].ReachableRoutes.FQDNDomains; len(got) != 1 || got[0] != "files.corp.example" {
		t.Fatalf("the model in which a Connector declares its routes changed: %v", got)
	}
}
