package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/dns"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/outboundtls"
	"github.com/lantern-networks/dsse-core/policy"
)

// logEveryDecision has plain allows recorded too. It is undone after the connections of the test are closed.
func logEveryDecision(t *testing.T) {
	t.Helper()
	before := accessLogAllDecisions
	accessLogAllDecisions = true
	t.Cleanup(func() { accessLogAllDecisions = before })
}

func privateAppRegistry(t *testing.T, tenant string) *connector.Registry {
	t.Helper()
	registry := connector.NewRegistry()
	if _, err := registry.Register(model.ConnectorRegistration{ID: "conn", TenantID: tenant, Status: "active", PrivateBaseURL: "https://internal.invalid",
		ReachableRoutes: model.ConnectorReachableRoutes{FQDNDomains: []string{"app.inside.example"}, CIDRs: []string{"10.20.30.0/24"}}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return registry
}

// A private application is Connector Access however the connection that asks for it was opened. The Internet Access
// rules allow everything here, and Connector Access has no rule for the application.
func TestAPrivateApplicationIsNotReachedUnderTheInternetAccessRules(t *testing.T) {
	allow := []model.Policy{{ID: "internet-allow", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"destination_port": 443}, Action: model.PolicyAction{Decision: "allow"}}}
	logEveryDecision(t)
	for _, inspected := range []bool{false, true} {
		m := openTestMux(t, dns.NewConntrackStore(), allow, func(c *serverConfig, rules *policy.Store) {
			c.Registry = privateAppRegistry(t, muxTestTenant)
			rules.SetEastWestEnabled(muxTestTenant, true)
			if inspected {
				engine, err := edgeplane.NewNetworkExtensionLabTLSInterception([]string{"*"}, time.Now)
				if err != nil {
					t.Fatal(err)
				}
				c.NetworkExtensionLabTLS = engine
			}
		})
		before := 0
		for _, tc := range []struct{ opened, asks, want string }{
			{"app.inside.example", "app.inside.example", `"decision":"deny"`},
			{"site.example", "app.inside.example", `"decision":"deny"`},
			{"127.0.0.1", "app.inside.example", `"decision":"deny"`},
			{"site.invalid", "site.invalid", `"policy_id":"internet-allow"`}, // the control
		} {
			m.open(t, tc.opened+":443", clientHelloFor(t, tc.asks))
			var added string
			for i := 0; i < 100 && added == ""; i++ {
				time.Sleep(20 * time.Millisecond)
				written, _ := os.ReadFile(filepath.Join(m.logDir, "access.log.jsonl"))
				added, before = string(written[before:]), len(written)
			}
			if !strings.Contains(added, tc.want) {
				t.Errorf("inspected %v, opened %s for %s: want %s in %.1500q", inspected, tc.opened, tc.asks, tc.want, added)
			}
		}
	}
}

// The same for each request read out of a decrypted connection: where it goes decides, not how the connection began.
func TestADecryptedRequestIsDecidedForWhereItGoes(t *testing.T) {
	const tenant = "tenant-plane"
	reached := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ }))
	defer upstream.Close()
	at, _ := url.Parse(upstream.URL)
	allow := []model.Policy{{ID: "internet-allow", TenantID: tenant, Status: "active", Priority: 1, Conditions: map[string]any{"destination_port": 443}, Action: model.PolicyAction{Decision: "allow"}}}
	rules := policy.NewStore(allow)
	rules.SetEastWestEnabled(tenant, true)
	rules.SetCompiledEastWestRules(tenant, []decision.EastWestRule{{ID: "network", Priority: 1, Destinations: []string{"10.20.30.0/24"}, Mode: decision.EastWestModeAllow}})
	for _, tc := range []struct {
		host, opened string
		by           string
		sent         bool
		carried      edgeplane.Carried
	}{
		{"app.inside.example", "192.0.2.1", decision.EastWestPolicyClassID, false, edgeplane.Carried{}},
		{"site.example", "192.0.2.1", "internet-allow", true, edgeplane.Carried{By: edgeplane.CarryDirectly}},
		// Everything in a connection to a registered address goes to that address, by whatever name.
		{"files.inside.example", "10.20.30.40", "network", true, edgeplane.Carried{By: edgeplane.CarryByConnector, To: "10.20.30.40", Site: "conn"}},
		{"site.example", "10.20.30.40", "network", true, edgeplane.Carried{By: edgeplane.CarryByConnector, To: "10.20.30.40", Site: "conn"}},
		{"10.20.30.40", "10.20.30.40", "network", true, edgeplane.Carried{By: edgeplane.CarryByConnector, To: "10.20.30.40", Site: "conn"}},
		// No Connector carries the address the connection was opened to any more: the rules are asked, and nothing is sent.
		{"site.example", "10.99.0.1", decision.EastWestPolicyClassID, false, edgeplane.Carried{}},
	} {
		writer, err := logs.NewWriter(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		var carried edgeplane.Carried
		decisions := newAccessDecisionStore()
		handler := newEdgeSWGHTTPEgressHandler(edgeSWGHTTPEgressHandlerConfig{Evaluator: decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: tenant}, Policies: allow}, PolicyStore: rules,
			Writer: writer, DecisionStore: decisions, InspectionEvents: newInspectionEventStore(), Registry: privateAppRegistry(t, tenant),
			ProxyClient: &http.Client{Transport: carriageRecorder{&carried, redirectAllToServer{host: at.Host, rt: http.DefaultTransport}}}, DeviceAuthenticatedInProcess: true})
		route := edgeplane.NetworkExtensionRuntimeCopyTCPRoute{Host: tc.opened, Port: 443, TenantID: tenant, Carriage: edgeplane.Carried{By: edgeplane.CarryDirectly}}
		if strings.HasPrefix(tc.opened, "10.") {
			route.Carriage, route.ConnectorAccess = edgeplane.Carried{By: edgeplane.CarryByConnector, Site: "conn"}, true
		}
		req, err := edgeplane.BuildNetworkExtensionLabTLSForwardRequest(httptest.NewRequest(http.MethodGet, "https://"+tc.host+"/", nil), route)
		if err != nil {
			t.Fatal(err)
		}
		before, rec := reached, httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		_ = writer.Close()
		made := decisions.SnapshotByTenant(tenant)
		if len(made) != 1 || made[0].PolicyID != tc.by || (reached > before) != tc.sent || carried != tc.carried {
			t.Errorf("%s in a connection to %s: served %v, carried %+v, decided by %q, want %+v", tc.host, tc.opened, reached > before, carried, made[0].PolicyID, tc)
		}
	}
}

type carriageRecorder struct {
	carried *edgeplane.Carried
	rt      http.RoundTripper
}

func (c carriageRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	*c.carried = edgeplane.CarriageFromContext(req.Context())
	return c.rt.RoundTrip(req)
}

// Connections to one host that go different ways never share a pool: a pooled one is found by the name alone.
func TestEachWayToAHostHasItsOwnPool(t *testing.T) {
	base, seen := &http.Transport{}, map[http.RoundTripper]string{}
	for name, carried := range map[string]edgeplane.Carried{
		"undecided":    {},
		"direct":       {By: edgeplane.CarryDirectly},
		"connector":    {By: edgeplane.CarryByConnector, Site: "hq"},
		"another Site": {By: edgeplane.CarryByConnector, Site: "branch"},
		"address":      {By: edgeplane.CarryByConnector, To: "10.0.0.1", Site: "hq"},
		"its new Site": {By: edgeplane.CarryByConnector, To: "10.0.0.1", Site: "branch"},
		"another":      {By: edgeplane.CarryByConnector, To: "10.0.0.2", Site: "hq"},
		"not carried":  {By: edgeplane.CarryByConnector, To: "10.0.0.1"},
	} {
		ctx := edgeplane.WithCarriage(context.Background(), carried)
		pool := upstreamTransportTrustingTheOrganizationsPrivateAssets(ctx, base, nil, "t", time.Now(), nil)
		if other, shared := seen[pool]; shared {
			t.Errorf("%s shares the pool of %s", name, other)
		}
		if again := upstreamTransportTrustingTheOrganizationsPrivateAssets(ctx, base, nil, "t", time.Now(), nil); again != pool {
			t.Errorf("%s: a pool of its own each time", name)
		}
		seen[pool] = name
	}
}

// What was allowed is the head office's address range. The branch's application is not in it, whatever address the
// connection was opened to.
func TestARuleForOneSitesAddressesDoesNotReachAnothersApplication(t *testing.T) {
	logEveryDecision(t)
	m := openTestMux(t, dns.NewConntrackStore(), nil, func(c *serverConfig, rules *policy.Store) {
		registry := connector.NewRegistry()
		for _, r := range []model.ConnectorRegistration{
			{ID: "hq", ConnectorGroupID: "site-hq", ReachableRoutes: model.ConnectorReachableRoutes{CIDRs: []string{"10.20.30.0/24"}, FQDNDomains: []string{"app.hq.example"}}},
			{ID: "branch", ConnectorGroupID: "site-branch", ReachableRoutes: model.ConnectorReachableRoutes{FQDNDomains: []string{"app.branch.example"}}},
		} {
			r.TenantID, r.Status, r.PrivateBaseURL = muxTestTenant, "active", "https://internal.invalid"
			if _, err := registry.Register(r, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		c.Registry = registry
		rules.SetEastWestEnabled(muxTestTenant, true)
	})
	// The server compiles the authored rules when it starts; these stand in for them afterwards.
	m.rules.SetCompiledEastWestRules(muxTestTenant, []decision.EastWestRule{{ID: "hq-range", Priority: 1, Destinations: []string{"10.20.30.0/24"}, Mode: decision.EastWestModeAllow}})
	before := 0
	for _, tc := range []struct{ asks, want string }{{"app.branch.example", `"decision":"deny"`}, {"app.hq.example", `"policy_id":"hq-range"`}} {
		m.open(t, "10.20.30.40:443", clientHelloFor(t, tc.asks))
		var added string
		for i := 0; i < 100 && added == ""; i++ {
			time.Sleep(20 * time.Millisecond)
			written, _ := os.ReadFile(filepath.Join(m.logDir, "access.log.jsonl"))
			added, before = string(written[before:]), len(written)
		}
		if !strings.Contains(added, tc.want) {
			t.Errorf("asks for %s: want %s in %.1500q", tc.asks, tc.want, added)
		}
	}
}

// Devices choose the addresses, so the pool of an address is not kept for ever, nor is anything derived from it.
func TestThePoolOfAnAddressIsGivenUpWhenUnused(t *testing.T) {
	base, now := &http.Transport{}, time.Now().Add(time.Hour)
	pool := func(address string, at time.Time) (http.RoundTripper, *http.Transport) {
		ctx := edgeplane.WithCarriage(context.Background(), edgeplane.Carried{By: edgeplane.CarryByConnector, To: address, Site: "hq"})
		rt := upstreamTransportTrustingTheOrganizationsPrivateAssets(ctx, base, nil, "t", at, nil)
		return rt, upstreamTransportForTenantTLSMode(rt, "t", upstreamTLSStrict).(*http.Transport)
	}
	unused, derived := pool("10.0.0.1", now)
	inUse, _ := pool("10.0.0.2", now)
	wrapper := outboundtls.WrapRoundTripper(derived)
	pool("10.0.0.2", now.Add(4*time.Minute))
	pool("10.0.0.3", now.Add(addressPoolIdle+time.Second))
	tenantUpstreamTLSPools.Lock()
	_, kept := tenantUpstreamTLSPools.current[tenantUpstreamTLSKey{base: unused.(*http.Transport), tenant: "t"}]
	tenantUpstreamTLSPools.Unlock()
	if kept || outboundtls.WrapRoundTripper(derived) == wrapper {
		t.Error("what was derived from an unused pool is kept")
	}
	if again, _ := pool("10.0.0.1", now.Add(addressPoolIdle+2*time.Second)); again == unused {
		t.Error("an unused pool is kept")
	}
	if again, _ := pool("10.0.0.2", now.Add(addressPoolIdle+2*time.Second)); again != inUse {
		t.Error("a pool in use was given up")
	}
}
