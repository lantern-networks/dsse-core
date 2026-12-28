package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/internalca"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/outboundtls"
)

// A private asset, signed by an authority no public root knows — an intranet server.
func privateAsset(t *testing.T) (server *httptest.Server, authorityPEM string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Kaede Internal CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "hq.kaede.internal"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"hq.kaede.internal"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "the intranet page")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

// aTransportWhoseDialsAConnectorCarries stands in for the connector-aware client: it reaches the asset and says a
// connector carried the connection, which is what the pool that believes private authorities asks of its dialer.
func aTransportWhoseDialsAConnectorCarries() *http.Transport {
	base := http.DefaultTransport.(*http.Transport).Clone()
	direct := (&net.Dialer{}).DialContext
	base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		upstream, err := direct(ctx, network, addr)
		if err == nil {
			edgeplane.AConnectorCarriedThisDial(ctx)
		}
		return upstream, err
	}
	return base
}

// A name registered behind a connector chooses the pool that believes the organization's private authorities.
// The pool is then only as separate as its dialer: cloned from a client that dials directly, it believed those
// authorities on a connection no connector carried.
func TestTheOrganizationsPrivateAuthoritiesAreNotBelievedOnAConnectionNoConnectorCarried(t *testing.T) {
	now := time.Now().UTC()
	asset, authority := privateAsset(t)
	handshakes := 0
	asset.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateActive {
			handshakes++
		}
	}
	store, _ := internalca.NewStore(nil)
	if _, err := store.Upsert(internalca.Authority{ID: "a", TenantID: "kaede", CertificatePEM: authority}, now); err != nil {
		t.Fatal(err)
	}
	// The ordinary client: it dials the destination itself.
	direct := http.DefaultTransport.(*http.Transport).Clone()
	direct.DisableKeepAlives = true
	mine := upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), direct, store, "kaede", now, everyDestinationBehindAConnector)
	resp, err := (&http.Client{Transport: mine}).Get(asset.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("the organization's private authority was believed on a connection that went straight to the destination")
	}
	if !strings.Contains(err.Error(), "only through its connectors") {
		t.Fatalf("refused, but not for the reason an operator has to read: %v", err)
	}
	if handshakes != 0 {
		t.Fatalf("the destination was spoken to %d time(s) before the refusal", handshakes)
	}
	// And through a connector, the same pool reaches it.
	carried := aTransportWhoseDialsAConnectorCarries()
	carried.DisableKeepAlives = true
	resp, err = (&http.Client{Transport: upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), carried, store, "kaede", now, everyDestinationBehindAConnector)}).Get(asset.URL)
	if err != nil {
		t.Fatalf("through a connector the organization reaches its own asset: %v", err)
	}
	resp.Body.Close()
}

// The external route was left with the client that dials the destination itself, so an internal site behind a
// connector was refused there once private authorities were believed only through connectors.
func TestTheExternalRouteDialsThroughConnectorsAsTheInProcessOneDoes(t *testing.T) {
	plain := &http.Client{}
	device, external := edgeSWGHTTPEgressHandlerConfig{ProxyClient: plain}, edgeSWGHTTPEgressHandlerConfig{ProxyClient: plain}
	aware := edgeplane.ConnectorAwareProxyClient(plain, everyDestinationBehindAConnector, nil, "kaede", "region-a", nil, nil, nil)
	bothSWGEgressRoutesDialThroughConnectors(&device, &external, aware)
	if device.ProxyClient != aware || external.ProxyClient != aware {
		t.Fatalf("the two routes do not share the connector-aware client: device=%p external=%p want=%p", device.ProxyClient, external.ProxyClient, aware)
	}
	if external.ProxyClient == plain {
		t.Fatal("the external route still dials destinations itself")
	}
	// A round tripper that is not a transport of ours has no dialer to route, and is kept.
	opaque := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, nil })}
	device, external = edgeSWGHTTPEgressHandlerConfig{ProxyClient: opaque}, edgeSWGHTTPEgressHandlerConfig{ProxyClient: opaque}
	bothSWGEgressRoutesDialThroughConnectors(&device, &external, aware)
	if external.ProxyClient != opaque {
		t.Fatal("a round tripper the deployment handed in was discarded")
	}
}

// What is laid on the upstream after the organization's pool is chosen — its TLS mode, the completion of missing
// public intermediates — reads an *http.Transport. Handed the pair instead, each of them left it as it was.
func TestThePoolARequestUsesIsOneTheTLSSettingsCanBeLaidOn(t *testing.T) {
	now := time.Now().UTC()
	_, authority := privateAsset(t)
	store, _ := internalca.NewStore(nil)
	store.Upsert(internalca.Authority{ID: "a", TenantID: "kaede", CertificatePEM: authority}, now)
	base := http.DefaultTransport.(*http.Transport).Clone()
	behind := func(_ context.Context, _, host, _ string) (model.ConnectorRegistration, bool, error) {
		return model.ConnectorRegistration{}, host == "intranet.kaede.internal", nil
	}
	pair := upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", now, behind)
	for _, c := range []struct {
		url     string
		private bool
	}{{"https://www.example.com/", false}, {"https://intranet.kaede.internal/", true}} {
		req, _ := http.NewRequest(http.MethodGet, c.url, nil)
		chosen, ok := thePoolThisRequestUses(pair, req).(*http.Transport)
		if !ok {
			t.Fatalf("%s: the pool chosen is not one the TLS settings can read", c.url)
		}
		if got := chosen == pair.(*privateAnchorsOnlyBehindConnectors).connector; got != c.private {
			t.Fatalf("%s: private pool chosen=%v, want %v", c.url, got, c.private)
		}
		if adapted := upstreamTransportForTenantTLSMode(chosen, "kaede", upstreamTLSBrowserCompatible); adapted == http.RoundTripper(chosen) {
			t.Fatalf("%s: the organization's TLS mode was not laid on the chosen pool", c.url)
		}
		if completed := outboundtls.WrapRoundTripper(chosen); completed == http.RoundTripper(chosen) {
			t.Fatalf("%s: missing intermediates are not completed on the chosen pool", c.url)
		}
	}
}

func TestTheDecryptedFlowReachesAPrivateAssetOnlyForTheOrganizationThatVouchedForIt(t *testing.T) {
	now := time.Now().UTC()
	asset, authority := privateAsset(t)
	store, err := internalca.NewStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert(internalca.Authority{
		ID: "a", TenantID: "kaede", Name: "Kaede internal", CertificatePEM: authority}, now); err != nil {
		t.Fatal(err)
	}

	base := aTransportWhoseDialsAConnectorCarries()

	// ★ THE CONTROL. Before this object existed, this was the ONLY behaviour: the Edge verified an intranet
	// server against the platform's public roots and refused it, after having decrypted it correctly.
	if _, err := (&http.Client{Transport: base}).Get(asset.URL); err == nil {
		t.Fatal("without an authored authority the asset must still be refused, or this test proves nothing")
	}

	// The organization that authored it reaches its own asset.
	mine := upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", now, everyDestinationBehindAConnector)
	resp, err := (&http.Client{Transport: mine}).Get(asset.URL)
	if err != nil {
		t.Fatalf("the organization that vouched for this authority must reach its own asset: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "the intranet page" {
		t.Fatalf("decrypted AND delivered is one measurement, got %q", body)
	}

	// ★★ ANOTHER ORGANIZATION MUST NOT. Widening is per organization; a shared Edge that widened once for
	// everybody would let one customer's authority vouch for any destination any other customer reaches.
	theirs := upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "northwind", now, everyDestinationBehindAConnector)
	if _, err := (&http.Client{Transport: theirs}).Get(asset.URL); err == nil {
		t.Fatal("another organization must not inherit this trust")
	}
}

func TestTheOrganizationsAnchorsAreADDEDToThePlatformsRootsNotSubstitutedForThem(t *testing.T) {
	now := time.Now().UTC()
	_, authority := privateAsset(t)
	store, _ := internalca.NewStore(nil)
	store.Upsert(internalca.Authority{ID: "a", TenantID: "kaede", CertificatePEM: authority}, now)

	base := http.DefaultTransport.(*http.Transport).Clone()
	widened := upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", now, everyDestinationBehindAConnector).(*privateAnchorsOnlyBehindConnectors).connector

	system, err := x509.SystemCertPool()
	if err != nil || system == nil {
		t.Skip("no system pool on this machine to compare against")
	}
	// ★ A POOL BUILT FROM THE ORGANIZATION'S ANCHORS ALONE would fail every public origin for every device in
	// that organization — an outage shaped like a certificate problem on the internet rather than a change we
	// made. The pool must be strictly larger than the platform's.
	if len(widened.TLSClientConfig.RootCAs.Subjects()) <= len(system.Subjects()) { //nolint:staticcheck // comparing sizes is the point
		t.Fatal("the organization's anchors must be added to the platform's roots, not substituted for them")
	}
}

func TestAnOrganizationWithoutAnchorsKeepsTrustButIsolatesConnections(t *testing.T) {
	store, _ := internalca.NewStore(nil)
	base := http.DefaultTransport.(*http.Transport).Clone()
	mine := upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", time.Now().UTC(), nil).(*http.Transport)
	theirs := upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "northwind", time.Now().UTC(), nil)
	if mine == base || mine == theirs {
		t.Fatal("tenant connection pools must be separate")
	}
	if mine != upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", time.Now().UTC(), nil) {
		t.Fatal("same tenant must reuse its pool")
	}
	if mine.TLSClientConfig != nil && mine.TLSClientConfig.RootCAs != nil {
		t.Fatal("no private authority should be added")
	}
}
