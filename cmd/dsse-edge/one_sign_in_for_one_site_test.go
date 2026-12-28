package main

import (
	"context"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/dns"
	"github.com/lantern-networks/dsse-core/grantstore"
	"github.com/lantern-networks/dsse-core/model"
)

func signInFor(t *testing.T, scope string) (*federatedAuthGate, *grantstore.Store) {
	t.Helper()
	store := grantstore.NewStore()
	g := &federatedAuthGate{grants: store, tenantID: "t1"}
	now := time.Now().UTC()
	grant := grantstore.Grant{GrantID: "g", TenantID: "t1", UserID: "u", DeviceID: "dev-A", IdPID: "idp", ACR: "1", AuthTime: now.Add(-time.Minute).Format(time.RFC3339), Scope: scope}
	if _, err := store.Mint(authTestBindGrant(t, g, grant), time.Hour, now); err != nil {
		t.Fatal(err)
	}
	return g, store
}

func webRequest(target string) federatedRequirements {
	req := authFlowRequirements(model.AccessDecision{}, target)
	req.OSPrincipal, req.OSSession = testAuthPrincipal, testAuthSession
	return req
}

// The sign-in that let a connection open is the sign-in its requests need, and the other way round: both are recorded
// for the site, its port and how it is spoken to, and used for exactly that.
func TestOneSignInIsForOneSite(t *testing.T) {
	opening := flowSite{host: "203.0.113.7", port: "443", scheme: "https", confirmed: "app.example"}
	g, _ := signInFor(t, federatedDestinationScope(opening.signInFor("app.example")))
	if !g.hasLiveGrantWithRequirements("t1", "dev-A", webRequest("https://App.example/path?q=1")) {
		t.Fatal("a request to the site the user signed in for asks for a second sign-in")
	}
	for _, target := range []string{"https://other.example/", "https://sub.app.example/", "https://app.example:8443/", "http://app.example/", "http://app.example:443/", "app.example:443", "203.0.113.7:443"} {
		if g.hasLiveGrantWithRequirements("t1", "dev-A", webRequest(target)) {
			t.Fatalf("a sign-in for https://app.example let %s through", target)
		}
	}
	if g.hasLiveGrantWithRequirements("t1", "dev-B", webRequest("https://app.example/")) {
		t.Fatal("another device's sign-in was accepted")
	}
	stronger := webRequest("https://app.example/")
	stronger.ACR = "2"
	otherIdP := webRequest("https://app.example/")
	otherIdP.IdP = "another"
	recent, age := webRequest("https://app.example/"), int64(10)
	recent.MaxAgeSeconds = &age
	for name, req := range map[string]federatedRequirements{"assurance": stronger, "provider": otherIdP, "age": recent} {
		if g.hasLiveGrantWithRequirements("t1", "dev-A", req) {
			t.Fatalf("the request's own %s requirement was not applied", name)
		}
	}
	// One made for a host and port says nothing about how it was spoken to, and opens neither.
	g, _ = signInFor(t, "app.example:443")
	for _, target := range []string{"https://app.example/", "http://app.example:443/"} {
		if g.hasLiveGrantWithRequirements("t1", "dev-A", webRequest(target)) {
			t.Fatalf("a sign-in for app.example:443 let %s through", target)
		}
	}
}

// A connection that lands on another Edge is given the sign-in made for the site's web request, and nothing else.
func TestAnotherEdgeIsGivenTheSitesSignIn(t *testing.T) {
	store, now := grantstore.NewStore(), time.Now().UTC()
	for id, scope := range map[string]string{"web": "https://app.example:443", "plain": "http://app.example:443", "connection": "app.example:443", "other": "https://other.example:443", "ssh": "app.example:22"} {
		if _, err := store.Mint(grantstore.Grant{GrantID: id, TenantID: "t1", UserID: "u", DeviceID: "dev-A", IdPID: "idp", Scope: scope}, time.Hour, now); err != nil {
			t.Fatal(err)
		}
	}
	for asked, want := range map[string]string{"app.example:443": "connection", "https://app.example:443": "web"} {
		part := scopedGrantBundle(store, "t1", "dev-A", asked)
		var got []string
		for _, gr := range append(append([]grantstore.Grant(nil), part.Grants...), part.ProtectedGrants...) {
			got = append(got, gr.GrantID)
		}
		sort.Strings(got)
		if strings.Join(got, " ") != want {
			t.Errorf("asked for %s: %v, want %s", asked, got, want)
		}
	}
}

// Requiring a new sign-in applies to the host and port, whichever way the earlier sign-in, the requirement and the use
// name them: where it is used, when a sign-in starts and is minted, and in what another Edge is given for one destination.
func TestRequiringANewSignInAppliesToTheWholeSite(t *testing.T) {
	forms := []string{"app.example:443", "https://app.example:443", "http://app.example:443"}
	addresses := []string{"203.0.113.7:443", "https://203.0.113.7:443", "http://[2001:db8::7]:443"}
	for _, revoked := range append(append([]string(nil), forms...), addresses...) {
		for _, asked := range append(append([]string(nil), forms...), "https://203.0.113.7:443") {
			// Two addresses are two sites, and a scope that is not a website's is for its own spelling only.
			if strings.Contains(revoked, "[2001:") && strings.Contains(asked, "203.0.113.7") || slices.Contains(addresses, revoked) && asked == forms[0] {
				continue
			}
			g, store := signInFor(t, asked)
			req := federatedRequirements{Scope: asked, OSPrincipal: testAuthPrincipal, OSSession: testAuthSession}
			if !g.hasLiveGrantWithRequirements("t1", "dev-A", req) {
				t.Fatal("the sign-in is not accepted before the revocation")
			}
			now := time.Now().UTC()
			grant := func(id, scope string, at time.Time) grantstore.Grant {
				return authTestBindGrant(t, g, grantstore.Grant{GrantID: id, TenantID: "t1", UserID: "u", DeviceID: "dev-A", IdPID: "idp", ACR: "1", AuthTime: at.Format(time.RFC3339), Scope: scope})
			}
			if _, err := store.Mint(grant("earlier", revoked, now.Add(-2*time.Minute)), time.Hour, now); err != nil {
				t.Fatal(err)
			}
			// The revocation was made between the first sign-in and now, so a sign-in made since then counts.
			boundary := now.Add(-10 * time.Second)
			if _, ok, err := store.RequireReauthenticationForTenantContext(context.Background(), "t1", "earlier", boundary); err != nil || !ok {
				t.Fatalf("revoke: %v %v", ok, err)
			}
			if g.hasLiveGrantWithRequirements("t1", "dev-A", req) {
				t.Fatalf("revoked for %s: %s still let through", revoked, asked)
			}
			old := grant("old-session", asked, now.Add(-time.Minute))
			if after, err := store.ReauthenticationAfterChecked(old, asked); err != nil || !after.Equal(boundary) {
				t.Fatalf("revoked for %s: a sign-in for %s starts with the boundary %v, %v", revoked, asked, after, err)
			}
			if _, err := store.Mint(old, time.Hour, now); err == nil {
				t.Fatalf("revoked for %s: an earlier browser session made a new sign-in for %s", revoked, asked)
			}
			// Another Edge, which has only what it is given for this destination.
			part := scopedGrantBundle(store, "t1", "dev-A", asked)
			elsewhere := grantstore.NewStore()
			if _, _, err := elsewhere.MergeAuthorityEvidence(append(append([]grantstore.Grant(nil), part.Grants...), part.ProtectedGrants...), now); err != nil {
				t.Fatal(err)
			}
			if _, held := elsewhere.Get("g"); !held && len(part.Grants) == 0 {
				t.Fatal("the other Edge was given nothing")
			}
			if elsewhere.AuthorizationFresh(old, asked) {
				t.Fatalf("revoked for %s: the Edge given what concerns %s does not know", revoked, asked)
			}
			if _, err := store.Mint(grant("since", asked, now), time.Hour, now); err != nil {
				t.Fatal(err)
			}
			if !g.hasLiveGrantWithRequirements("t1", "dev-A", req) {
				t.Fatalf("signed in again for %s after %s was revoked: asks once more", asked, revoked)
			}
		}
	}
}

// What a sign-in is for. The site, when this Edge's own resolver gave its address for it or the rule for the site the
// client names is the only one that asks; the address, when that is all there is to go by.
func TestWhatASignInIsFor(t *testing.T) {
	names := dns.NewConntrackStore()
	names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: "t1", FQDN: "App.example.", ResolvedIPs: []string{"203.0.113.7", "::ffff:203.0.113.8", "2001:db8::7"}}, time.Now())
	names.Record(dns.ObservationRequest{TenantID: "t1", FQDN: "told.example", ResolvedIPs: []string{"203.0.113.9"}}, time.Now())
	for _, n := range []string{"mail.a.example", "mail.b.example"} {
		names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: "t1", FQDN: n, ResolvedIPs: []string{"203.0.113.10"}}, time.Now())
	}
	signIn := func(sites ...string) func(model.DecisionRequest) (model.DecisionRequest, model.AccessDecision) {
		return func(r model.DecisionRequest) (model.DecisionRequest, model.AccessDecision) {
			for _, s := range sites {
				if s == "*" || s == r.FQDN {
					return r, model.AccessDecision{Decision: "authenticate_required"}
				}
			}
			return r, model.AccessDecision{Decision: "allow"}
		}
	}
	for name, tc := range map[string]struct {
		tenant, host, port, named, family string
		claim                             siteClaim
		connector                         bool
		rule                              string
		want                              string
	}{
		"the site's address":              {"t1", "203.0.113.7", "443", "", "https", siteClaim{"https", "app.example", false}, false, "*", "https://app.example:443"},
		"another address of the site":     {"t1", "203.0.113.8", "443", "", "https", siteClaim{"https", "app.example", false}, false, "*", "https://app.example:443"},
		"IPv6":                            {"t1", "2001:db8::7", "443", "", "https", siteClaim{"https", "app.example", false}, false, "*", "https://app.example:443"},
		"its short name":                  {"t1", "203.0.113.7", "80", "", "http", siteClaim{"http", "app", false}, false, "*", "http://app.example:80"},
		"a named connection":              {"t1", "App.example.", "443", "App.example.", "https", siteClaim{}, false, "*", "https://app.example:443"},
		"an address this Edge never gave": {"t1", "203.0.113.99", "443", "", "https", siteClaim{"https", "app.example", false}, false, "*", "https://203.0.113.99:443"},
		"a name only a device reported":   {"t1", "203.0.113.9", "443", "", "https", siteClaim{"https", "told.example", false}, false, "*", "https://203.0.113.9:443"},
		"a short name two sites have":     {"t1", "203.0.113.10", "80", "", "http", siteClaim{"http", "mail", false}, false, "*", "http://203.0.113.10:80"},
		"only the named site asks":        {"t1", "203.0.113.99", "443", "", "https", siteClaim{"https", "app.example", false}, false, "app.example", "https://app.example:443"},
		"no name":                         {"t1", "203.0.113.7", "443", "", "https", siteClaim{}, false, "*", "https://203.0.113.7:443"},
		"another organization's answer":   {"t2", "203.0.113.7", "443", "", "https", siteClaim{"https", "app.example", false}, false, "*", "https://203.0.113.7:443"},
		"a private application":           {"t1", "203.0.113.7", "443", "", "https", siteClaim{"https", "app.example", false}, true, "*", "https://203.0.113.7:443"},
		"http on a port of https":         {"t1", "203.0.113.7", "8443", "", "https", siteClaim{"http", "app.example", false}, false, "*", "http://app.example:8443"},
		"not a web connection":            {"t1", "203.0.113.7", "22", "", "ssh", siteClaim{}, false, "*", "203.0.113.7:22"},
	} {
		site := siteOfFlow(tc.tenant, tc.host, tc.port, tc.named, tc.family, tc.claim, names.NamesForAddress)
		got := site.judge(model.DecisionRequest{TenantID: tc.tenant, FQDN: tc.named, ConnectorRouteVerified: tc.connector}, signIn(tc.rule))
		if got.destination != tc.want {
			t.Errorf("%s: sign-in for %s, want %s", name, got.destination, tc.want)
		}
	}
}

// The same through the production mux: the sign-in page is asked for the site, not for the address the agent opened.
func TestTheMuxAsksForASignInForTheSiteBehindAnAddress(t *testing.T) {
	names := dns.NewConntrackStore()
	names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: "app.example", ResolvedIPs: []string{"203.0.113.7"}, TTLSeconds: 60}, time.Now())
	m := openTestMux(t, names, []model.Policy{{ID: "need-auth", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"destination_port": 443}, Action: model.PolicyAction{Decision: "require_reauthentication"}}})
	for _, tc := range []struct{ opened, asks, want string }{
		{"203.0.113.7:443", "app.example", "https://app.example:443"},
		{"203.0.113.9:443", "app.example", "https://203.0.113.9:443"}, // this Edge never gave that address for the name
	} {
		id := m.open(t, tc.opened, clientHelloFor(t, tc.asks))
		kind, body := m.frame(t, id)
		start, err := url.Parse(string(body))
		if kind != 3 || err != nil || start.Query().Get("return_to") != tc.want {
			t.Fatalf("opened %s: frame %d asks for %q, want %q", tc.opened, kind, start.Query().Get("return_to"), tc.want)
		}
	}
	// Looked up through another Edge: this one has only the client's word for the name. A rule for that site asks for one
	// sign-in, for the site, which its web requests accept as well.
	m = openTestMux(t, dns.NewConntrackStore(), []model.Policy{
		{ID: "need-auth", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": "app.example"}, Action: model.PolicyAction{Decision: "require_reauthentication"}},
		{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": 443}, Action: model.PolicyAction{Decision: "allow"}},
	})
	kind, body := m.frame(t, m.open(t, "203.0.113.7:443", clientHelloFor(t, "app.example")))
	if start, err := url.Parse(string(body)); kind != 3 || err != nil || start.Query().Get("return_to") != "https://app.example:443" {
		t.Fatalf("frame %d asks for %q, want the site", kind, start.Query().Get("return_to"))
	}
}
