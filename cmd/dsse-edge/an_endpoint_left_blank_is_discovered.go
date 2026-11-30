package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	idpregistry "github.com/lantern-networks/dsse-core/idpregistry"
)

// discoveredIdPEndpoints returns conn with an empty token endpoint and JWKS URI taken from the provider's OpenID
// discovery document.
//
// 0.5.0 integration walk: the Console calls both fields optional — the token endpoint's hint says "Left blank, it is
// discovered automatically" — but the sign-in, the enrolment eligibility check and the connection test each read the
// field as stored. A connection saved the way the screen invites failed every sign-in ("connection has no jwks_uri",
// or a token request to an empty URL), and the test said "Not reachable" about a provider that publishes both in its
// discovery document. The test was right about the flow and the screen was wrong about the product; this makes the
// product what the screen says.
//
// The document is read through the client the flow uses (the authority the connection names), only a document whose
// issuer is the connection's issuer is believed — the broker already insists on that iss in every token — and only
// https endpoints are taken from it. A value the operator set is never replaced, and only the endpoints the caller
// is about to use are looked for: a key fetch does not depend on the provider's discovery for a token endpoint it
// never calls.
func discoveredIdPEndpoints(client *http.Client, conn idpregistry.Connection, want idpEndpoints) (idpregistry.Connection, error) {
	// ★ ASKED BEFORE ANYTHING, NOT ONLY WHEN SOMETHING IS LEFT BLANK. Every use of a connection comes through
	// here — the token exchange, the keys a sign-in or an enrolment is verified with, the connection test — and
	// a connection saved before registration asked for https names its endpoints itself: with nothing to
	// discover it returned at once, and its client secret went to an http token endpoint, or its keys came from
	// an http JWKS URI. That connection is refused by name; the others of its organization are not touched.
	if err := idpregistry.RequireHTTPS(conn); err != nil {
		return conn, err
	}
	needToken := want&idpTokenEndpoint != 0 && strings.TrimSpace(conn.TokenEndpoint) == ""
	needJWKS := want&idpJWKSURI != 0 && strings.TrimSpace(conn.JWKSURI) == ""
	if !needToken && !needJWKS {
		return conn, nil
	}
	meta, err := fetchOIDCDiscoveryOverHTTPS(client, conn.Issuer)
	if err != nil {
		return conn, fmt.Errorf("the endpoints left blank could not be discovered: the provider's discovery document could not be read (%v)", err)
	}
	if !sameIssuer(meta.Issuer, conn.Issuer) {
		return conn, fmt.Errorf("the endpoints left blank are not taken from a discovery document that names issuer %q instead of %q", meta.Issuer, conn.Issuer)
	}
	if needToken {
		u, err := discoveredHTTPSEndpoint(meta.TokenEndpoint, "token_endpoint")
		if err != nil {
			return conn, err
		}
		conn.TokenEndpoint = u
	}
	if needJWKS {
		u, err := discoveredHTTPSEndpoint(meta.JWKSURI, "jwks_uri")
		if err != nil {
			return conn, err
		}
		conn.JWKSURI = u
	}
	return conn, nil
}

// idpEndpoints names which of a connection's endpoints a caller is about to use.
type idpEndpoints uint8

const (
	idpTokenEndpoint idpEndpoints = 1 << iota
	idpJWKSURI
)

func discoveredHTTPSEndpoint(raw, name string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return "", fmt.Errorf("the provider's discovery document gives no https %s, so the one left blank stays blank", name)
	}
	return u.String(), nil
}

// fetchOIDCDiscoveryOverHTTPS reads the discovery document from where the issuer says it is and follows no
// redirect: the document a redirect leads to — on another host, or over plain HTTP — is one somebody else chose.
// This is the rule every other request to an identity provider is made under (idpHTTPClient).
func fetchOIDCDiscoveryOverHTTPS(client *http.Client, issuer string) (oidcDiscovery, error) {
	if client == nil {
		client = http.DefaultClient
	}
	strict := *client
	strict.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return fetchOIDCDiscovery(&strict, issuer)
}
