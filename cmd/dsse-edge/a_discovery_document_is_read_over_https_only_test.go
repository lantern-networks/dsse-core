package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	idpregistry "github.com/lantern-networks/dsse-core/idpregistry"
)

// The discovery document names where the client secret is sent and where the keys that verify a sign-in come
// from. Read from an issuer over plain HTTP, anybody on the path writes it — and it can name the same issuer, so
// the issuer check passes. A connection saved before registration asked is refused where it is used, by name,
// without the document being asked for.
func TestADiscoveryDocumentIsNotReadFromAnIssuerOverPlainHTTP(t *testing.T) {
	var asked atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "http://" + r.Host,
			"token_endpoint": "https://attacker.example/token", "jwks_uri": "https://attacker.example/keys"})
	}))
	defer plain.Close()
	saved := idpregistry.Connection{IdPID: "old", TenantID: "t1", Issuer: plain.URL, ClientID: "client-1",
		AuthorizationEndpoint: plain.URL + "/authorize"}
	got, err := discoveredIdPEndpoints(plain.Client(), saved, idpTokenEndpoint|idpJWKSURI)
	if err == nil {
		t.Fatalf("endpoints were taken from a document read over plain HTTP: token=%q jwks=%q", got.TokenEndpoint, got.JWKSURI)
	}
	if got.TokenEndpoint != "" || got.JWKSURI != "" {
		t.Fatalf("refused, and the endpoints were filled in all the same: %+v", got)
	}
	for _, want := range []string{`"old"`, `"t1"`, "https"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not say which connection or why (%s missing): %v", want, err)
		}
	}
	if asked.Load() != 0 {
		t.Fatal("the document was asked for over plain HTTP before the refusal")
	}
}

// An https issuer that redirects its discovery document to plain HTTP is the same path by one more step.
func TestADiscoveryDocumentIsNotFollowedOffHTTPS(t *testing.T) {
	var plainAsked atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainAsked.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "x"})
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/.well-known/openid-configuration", http.StatusFound)
	}))
	defer secure.Close()
	conn := idpregistry.Connection{IdPID: "kc", TenantID: "t1", Issuer: secure.URL, ClientID: "client-1",
		AuthorizationEndpoint: secure.URL + "/authorize"}
	if _, err := discoveredIdPEndpoints(secure.Client(), conn, idpJWKSURI); err == nil {
		t.Fatal("a discovery document was followed to plain HTTP")
	}
	if plainAsked.Load() != 0 {
		t.Fatal("the redirect to plain HTTP was followed before the refusal")
	}
}

// Registration asks first: the issuer, and the two endpoints the document would otherwise have named.
func TestAnIdentityProviderIsRegisteredWithHTTPSOnly(t *testing.T) {
	ok := idpregistry.Connection{IdPID: "kc", TenantID: "t1", Issuer: "https://idp.example", ClientID: "c",
		AuthorizationEndpoint: "https://idp.example/authorize"}
	if _, err := idpregistry.NewStore().Upsert(ok); err != nil {
		t.Fatalf("an https identity provider was refused: %v", err)
	}
	for name, change := range map[string]func(*idpregistry.Connection){
		"authorization_endpoint": func(c *idpregistry.Connection) { c.AuthorizationEndpoint = "http://idp.example/authorize" },
		"issuer":                 func(c *idpregistry.Connection) { c.Issuer = "http://idp.example" },
		"issuer no host":         func(c *idpregistry.Connection) { c.Issuer = "https://" },
		"token_endpoint":         func(c *idpregistry.Connection) { c.TokenEndpoint = "http://idp.example/token" },
		"jwks_uri":               func(c *idpregistry.Connection) { c.JWKSURI = "http://idp.example/keys" },
	} {
		c := ok
		change(&c)
		if _, err := idpregistry.NewStore().Upsert(c); err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("%s: registered over plain HTTP (err=%v)", name, err)
		}
	}
}

// A connection saved before registration asked names its endpoints itself. With nothing left blank there was
// nothing to discover, the check was never reached, and the client secret went to an http token endpoint or the
// keys came from an http JWKS URI. Every use asks, whatever is or is not left blank — and the connection test
// answers as the sign-in does.
func TestAConnectionSavedWithPlainHTTPEndpointsIsRefusedWhereItIsUsed(t *testing.T) {
	var asked atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1) }))
	defer plain.Close()
	https := "https://idp.example"
	for name, saved := range map[string]idpregistry.Connection{
		"token endpoint": {IdPID: "old", TenantID: "t1", Issuer: https, ClientID: "c", AuthorizationEndpoint: https + "/authorize",
			TokenEndpoint: plain.URL + "/token", JWKSURI: https + "/keys"},
		"jwks uri": {IdPID: "old", TenantID: "t1", Issuer: https, ClientID: "c", AuthorizationEndpoint: https + "/authorize",
			TokenEndpoint: https + "/token", JWKSURI: plain.URL + "/keys"},
		"authorization endpoint": {IdPID: "old", TenantID: "t1", Issuer: https, ClientID: "c", AuthorizationEndpoint: plain.URL + "/authorize",
			TokenEndpoint: https + "/token", JWKSURI: https + "/keys"},
	} {
		for _, want := range []idpEndpoints{idpTokenEndpoint, idpJWKSURI} {
			_, err := discoveredIdPEndpoints(plain.Client(), saved, want)
			if err == nil || !strings.Contains(err.Error(), `"old"`) || !strings.Contains(err.Error(), "https") {
				t.Fatalf("%s: a connection with a plain HTTP endpoint was handed on for use (err=%v)", name, err)
			}
		}
		result := testIdPConnection(saved)
		if result.OK {
			t.Fatalf("%s: the connection test passes a connection the sign-in refuses", name)
		}
		found := false
		for _, c := range result.Checks {
			found = found || c.Code == "not_https"
		}
		if !found {
			t.Fatalf("%s: the connection test does not say why: %+v", name, result.Checks)
		}
	}
	if asked.Load() != 0 {
		t.Fatalf("a plain HTTP endpoint was asked %d time(s)", asked.Load())
	}
	// One that is https throughout is still handed on, with nothing fetched.
	fine := idpregistry.Connection{IdPID: "kc", TenantID: "t1", Issuer: https, ClientID: "c", AuthorizationEndpoint: https + "/authorize",
		TokenEndpoint: https + "/token", JWKSURI: https + "/keys"}
	if got, err := discoveredIdPEndpoints(plain.Client(), fine, idpTokenEndpoint|idpJWKSURI); err != nil || got.TokenEndpoint != https+"/token" {
		t.Fatalf("an https connection: %v %+v", err, got)
	}
}

// The sign-in and the enrolment ask an identity provider with a client that follows no redirect. The connection
// test built its own, which did: a JWKS URI that redirected to another host, or to plain HTTP, tested as usable
// and was then refused by every sign-in. The rule is on the client every caller is given.
func TestNoClientThatAsksAnIdentityProviderFollowsARedirect(t *testing.T) {
	var elsewhere atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte(`{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"abc","e":"AQAB"}]}`))
	}))
	defer target.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/keys", http.StatusFound)
	}))
	defer redirecting.Close()

	// A provider on a public authority: no CA of its own, so the caller's client is what is used.
	conn := idpregistry.Connection{IdPID: "public", TenantID: "t1", Issuer: "https://idp.example", ClientID: "c",
		AuthorizationEndpoint: "https://idp.example/authorize"}
	for name, shared := range map[string]*http.Client{"a client that says nothing about redirects": {}, "no client": nil} {
		client, err := idpHTTPClient(shared, conn)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := fetchJWKSRSAKeyCount(client, redirecting.URL+"/keys"); err == nil {
			t.Fatalf("%s: keys were taken from where a redirect led (%d key(s))", name, n)
		}
	}
	if elsewhere.Load() != 0 {
		t.Fatalf("a redirect was followed %d time(s)", elsewhere.Load())
	}
	// A caller's own rule is kept.
	own := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if got, _ := idpHTTPClient(own, conn); got != own {
		t.Fatal("a client that already refuses redirects was replaced")
	}
}
