package main

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	idpregistry "github.com/lantern-networks/dsse-core/idpregistry"
)

// discoveringIdP is an identity provider on its own authority whose discovery document names its endpoints. issuer
// and jwks override what the document says, to test the refusals.
type discoveringIdP struct {
	srv       *httptest.Server
	ca        string
	keysHits  atomic.Int32
	otherHits atomic.Int32
	tokenHits atomic.Int32
}

func newDiscoveringIdP(t *testing.T, docIssuer, docJWKS string) *discoveringIdP {
	t.Helper()
	key, jwks := brokerTestKeyJWKS(t)
	p := &discoveringIdP{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		iss, keys := docIssuer, docJWKS
		if iss == "" {
			iss = p.srv.URL
		}
		if keys == "" {
			keys = p.srv.URL + "/keys"
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "authorization_endpoint": p.srv.URL + "/authorize",
			"token_endpoint": p.srv.URL + "/token", "jwks_uri": keys})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) { p.keysHits.Add(1); _ = json.NewEncoder(w).Encode(jwks) })
	mux.HandleFunc("/other-keys", func(w http.ResponseWriter, r *http.Request) { p.otherHits.Add(1); _ = json.NewEncoder(w).Encode(jwks) })
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		p.tokenHits.Add(1)
		claims := map[string]any{"iss": p.srv.URL, "aud": "client-1", "sub": "user-xyz", "exp": time.Now().Add(time.Hour).Unix()}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": brokerSignJWT(t, key, claims), "token_type": "Bearer"})
	})
	p.srv = httptest.NewTLSServer(mux)
	t.Cleanup(p.srv.Close)
	p.ca = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.srv.Certificate().Raw}))
	return p
}

func (p *discoveringIdP) connection() idpregistry.Connection {
	return idpregistry.Connection{IdPID: "kc", Issuer: p.srv.URL, ClientID: "client-1", CAPEM: p.ca,
		AuthorizationEndpoint: p.srv.URL + "/authorize"}
}

// 0.5.0 integration walk: the IdP screen calls the token endpoint and the JWKS URI optional ("Left blank, it is
// discovered automatically"), and a connection saved that way failed the connection test and would have failed every
// sign-in. Left blank, both are taken from the provider's discovery document — by the sign-in, by the enrolment
// eligibility check and by the test alike.
func TestAnEndpointLeftBlankIsDiscovered(t *testing.T) {
	p := newDiscoveringIdP(t, "", "")
	conn := p.connection()

	if res := testIdPConnection(conn); !res.OK || !res.Checks[0].OK {
		t.Fatalf("a connection with the JWKS URI left blank tests as the sign-in would reach it: %+v", res)
	}
	if set, err := fetchEnrollmentJWKS(conn); err != nil || len(set.Keys) == 0 {
		t.Fatalf("enrolment eligibility finds the keys through discovery: %v (%d keys)", err, len(set.Keys))
	}
	b := &clientlessBroker{httpClient: &http.Client{Timeout: 5 * time.Second}}
	if set, err := b.fetchJWKS(conn); err != nil || len(set.Keys) == 0 {
		t.Fatalf("the sign-in finds the keys through discovery: %v", err)
	}
	if tok, err := b.exchangeCode(conn, "code-1", "https://agents.example.test/clientless/auth/callback", "verifier"); err != nil || tok == "" {
		t.Fatalf("the sign-in finds the token endpoint through discovery: %v", err)
	}
	if p.tokenHits.Load() != 1 || p.keysHits.Load() < 3 {
		t.Fatalf("the discovered endpoints were the ones used: token %d, keys %d", p.tokenHits.Load(), p.keysHits.Load())
	}
}

func TestAnEndpointTheOperatorSetIsNeverReplacedByDiscovery(t *testing.T) {
	p := newDiscoveringIdP(t, "", "")
	conn := p.connection()
	conn.JWKSURI = p.srv.URL + "/other-keys"
	b := &clientlessBroker{httpClient: &http.Client{Timeout: 5 * time.Second}}
	if _, err := b.fetchJWKS(conn); err != nil {
		t.Fatal(err)
	}
	if p.otherHits.Load() != 1 || p.keysHits.Load() != 0 {
		t.Fatalf("the configured JWKS URI is used, not the discovered one: configured %d, discovered %d", p.otherHits.Load(), p.keysHits.Load())
	}
}

func TestADiscoveryDocumentIsBelievedOnlyForItsIssuerAndOnlyOverHTTPS(t *testing.T) {
	b := &clientlessBroker{httpClient: &http.Client{Timeout: 5 * time.Second}}

	other := newDiscoveringIdP(t, "https://somebody-else.example.test", "")
	if _, err := b.fetchJWKS(other.connection()); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("a document naming another issuer is not believed: %v", err)
	}
	if res := testIdPConnection(other.connection()); res.OK {
		t.Fatalf("the test does not pass on another issuer's document: %+v", res)
	}
	if other.keysHits.Load() != 0 {
		t.Fatal("no keys were fetched from a document naming another issuer")
	}

	plain := newDiscoveringIdP(t, "", "http://keys.example.test/keys")
	if _, err := b.fetchJWKS(plain.connection()); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("a JWKS URI the document gives over plain http is not taken: %v", err)
	}
	if _, err := fetchEnrollmentJWKS(plain.connection()); err == nil {
		t.Fatal("enrolment eligibility does not take a plain-http JWKS URI from discovery either")
	}
}
