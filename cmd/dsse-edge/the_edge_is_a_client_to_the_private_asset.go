package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/internalca"
	"github.com/lantern-networks/dsse-core/outboundtls"
	"github.com/lantern-networks/dsse-core/upstreamtrust"
)

// ★★★ INTERCEPTION MAKES THE EDGE A TLS CLIENT, AND NOBODY GAVE IT A TRUST STORE FOR THAT DIRECTION
// (2026-09-01, found by walking one intercepted internal flow from a real steered Mac to a real intranet
// server behind a connector).
//
// Everything about the flow was right. The device was handed a certificate for hq.kaede.internal minted by
// this organization's own interception issuing CA, chaining to the root the deployment announces. The route
// layer resolved the destination to the organization's connector. The connector was up. And then the page
// never came, because the Edge — now the client to the asset — verified the asset's certificate against the
// PLATFORM'S PUBLIC ROOTS and refused it. An intranet server's certificate is issued by the organization's
// own authority. The public roots are exactly the set that will never contain it.
//
// So the deployment could inspect an internal flow and could not deliver one, and the two failures look
// identical from the browser. The trust for this direction is per organization, and it is authored by the
// organization that owns the assets — see the internalca package for why it is not the interception root.
//
// ★★ SCOPE. The widened pool applies to a flow of THAT organization only, and it is the platform's roots PLUS
// the organization's anchors — never the anchors alone, or every public site would stop verifying for anyone
// whose organization pasted one authority.
//
// ★★ AND ONLY TO A DESTINATION BEHIND ONE OF ITS CONNECTORS (0.5.0 integration walk, 2026-11-24). The screen
// that authors these anchors calls them the authorities of the organization's internal sites, and the
// browser-mimic path already widened only its connector leg. The other path widened the whole upstream
// transport, so an authority pasted for an intranet server was also believed for every public name the
// organization's users reach — a private CA could vouch for any public site to them, and they would never see
// it, because what they see is the interception certificate. A walk used exactly that to make a lab identity
// provider with a private CA on a public address verify. Now the route decides, per request, with the same
// resolver the connector dialer uses: fronted by one of the organization's connectors, the widened pool;
// anything else, or a route that cannot be resolved, the platform's roots only.

type organizationInternalCAPool interface {
	AnchorsPEM(tenantID string, now time.Time) []string
	Revision(tenantID string) uint64
}

// perOrganizationUpstreamTransports caches the exact material snapshot used to build the pool.
// Reading a revision separately can associate old material with a newer revision after a concurrent
// deletion. Material identity also separates stores whose local revision counters happen to match.
var perOrganizationUpstreamTransports sync.Map

// addressPools are the pools of single registered addresses and of Sites. Devices choose the addresses, so there can be
// as many as a registered network has, and a Site that loses a route leaves its pool behind; one nobody has used for a
// while is given up with everything derived from it.
var addressPools = addressPoolUse{last: map[string]addressPool{}}

const addressPoolIdle = 5 * time.Minute

type addressPool struct {
	tenant string
	at     time.Time
}

// addressPoolUse is when each pool was last used.
//
// restart-durability: ephemeral — the connections end with the process, and nothing an operator reads rests on them.
// populated-by: side_effect — a decrypted request carried to a registered address; no other path uses these pools.
type addressPoolUse struct {
	sync.Mutex
	last  map[string]addressPool
	swept time.Time
}

func (u *addressPoolUse) used(key, tenant string, now time.Time) {
	u.Lock()
	defer u.Unlock()
	u.last[key] = addressPool{tenant, now}
	if now.Sub(u.swept) < time.Minute {
		return
	}
	u.swept = now
	for key, pool := range u.last {
		if now.Sub(pool.at) < addressPoolIdle {
			continue
		}
		delete(u.last, key)
		if rt, ok := perOrganizationUpstreamTransports.LoadAndDelete(key); ok {
			forgetUpstreamPool(rt.(http.RoundTripper), pool.tenant)
		}
	}
}

// forgetUpstreamPool drops what is derived from a pool. A request still using it finishes; its connection is not kept.
func forgetUpstreamPool(rt http.RoundTripper, tenant string) {
	var transports []*http.Transport
	switch held := rt.(type) {
	case *http.Transport:
		transports = append(transports, held)
	case *privateAnchorsOnlyBehindConnectors:
		transports = append(transports, held.connector, held.public)
	case edgeplane.TenantConnectorTransport:
		if t, ok := held.ConnectorTransport().(*http.Transport); ok {
			transports = append(transports, t)
		}
	}
	for _, t := range transports {
		for _, derived := range append(forgetTenantUpstreamTLSPools(t, tenant), t) {
			outboundtls.Forget(derived)
			upstreamtrust.Forget(derived)
		}
	}
}

type unavailableTenantConnectorTransport struct{}

func (unavailableTenantConnectorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("tenant-specific connector transport is unavailable")
}

// upstreamTransportTrustingTheOrganizationsPrivateAssets isolates connections by
// tenant even when no private CA is configured. The same host can name different
// applications behind different tenant Connectors; a pooled connection bypasses
// DialContext, so a request context alone cannot isolate those routes.
// Without authored anchors, the base TLS verification policy is unchanged. With them, the anchors are
// believed only for a destination resolve says one of this organization's connectors fronts; a nil resolve
// believes them nowhere.
func upstreamTransportTrustingTheOrganizationsPrivateAssets(ctx context.Context, base http.RoundTripper, anchors organizationInternalCAPool, tenantID string, now time.Time, resolve edgeplane.ConnectorResolveFunc) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if tenantID == "" {
		return base
	}
	var pem []string
	if anchors != nil {
		pem = anchors.AnchorsPEM(tenantID, now)
	}
	// A pooled connection is found by the host's name alone, and one name can be carried directly and by a Connector, by
	// one Site and by another, to one registered address and to another. Each way has its own pool, so a connection made
	// one way is never the answer to a request carried another.
	carried := edgeplane.CarriageFromContext(ctx)
	cacheKey := fmt.Sprintf("%p|%s|%d|%q|%q|%x", base, tenantID, carried.By, carried.To, carried.Site, sha256.Sum256([]byte(strings.Join(pem, "\x00"))))
	if carried.To != "" || carried.Site != "" {
		addressPools.used(cacheKey, tenantID, now)
	}
	if cached, ok := perOrganizationUpstreamTransports.Load(cacheKey); ok {
		return withThisRoute(cached.(http.RoundTripper), resolve)
	}
	transport, ok := base.(*http.Transport)
	scope, scoped := base.(edgeplane.TenantConnectorTransport)
	if scoped {
		transport, ok = scope.ConnectorTransport().(*http.Transport)
	}
	if !ok {
		if scoped {
			// Keep the public broker path usable, but do not share an opaque connector pool across tenants.
			return scope.WithTenantConnectorTransport(tenantID, unavailableTenantConnectorTransport{})
		}
		// Nothing to widen: a transport we did not build owns its own verification. Say nothing and change
		// nothing rather than silently falling back to a pool that trusts less.
		return base
	}
	widened := transport.Clone()
	var public *http.Transport
	if len(pem) > 0 && !scoped {
		// The same organization's flows to everything that is not behind its connectors: isolated by
		// organization like the widened pool, verified against the platform's roots only.
		public = transport.Clone()
	}
	if len(pem) > 0 {
		// Preserve an explicitly configured root pool; otherwise start with the
		// operating system roots. Add only this tenant's authored authorities.
		var merged *x509.CertPool
		if widened.TLSClientConfig != nil && widened.TLSClientConfig.RootCAs != nil {
			merged = widened.TLSClientConfig.RootCAs.Clone()
		} else {
			merged, _ = x509.SystemCertPool()
			if merged == nil {
				merged = x509.NewCertPool()
			}
		}
		for _, anchor := range pem {
			merged.AppendCertsFromPEM([]byte(anchor))
		}
		if widened.TLSClientConfig == nil {
			widened.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		widened.TLSClientConfig.RootCAs = merged
		onlyThroughAConnector(widened)
	}
	var result http.RoundTripper = widened
	if scoped {
		result = scope.WithTenantConnectorTransport(tenantID, widened)
	} else if public != nil {
		result = &privateAnchorsOnlyBehindConnectors{resolve: resolve, tenantID: tenantID, connector: widened, public: public}
	}
	actual, _ := perOrganizationUpstreamTransports.LoadOrStore(cacheKey, result)
	return withThisRoute(actual.(http.RoundTripper), resolve)
}

// onlyThroughAConnector makes every connection of the pool that believes an organization's private authorities
// one a connector carried.
//
// Choosing this pool by the destination's NAME was the whole of the separation: a name registered behind a
// connector chose the pool, and the pool then dialled however the client it was cloned from dials — directly, on
// the ordinary path, and directly again on the connector-aware one whenever the route could not be looked up at
// the moment of the dial. A registered name that also resolves somewhere this Edge reaches was therefore
// believed under the organization's private authorities outside its connectors. The pool now asks for a
// connection through a connector or none, and refuses one whose dialer does not say a connector carried it.
func onlyThroughAConnector(t *http.Transport) {
	through := func(inner func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
		if inner == nil {
			inner = (&net.Dialer{}).DialContext
		}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, only := edgeplane.WithConnectorOnlyDial(ctx)
			upstream, err := inner(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if !only.Carried() {
				_ = upstream.Close()
				return nil, fmt.Errorf("%s: this organization's private authorities are believed only through "+
					"its connectors, and this connection would not have gone through one", addr)
			}
			return upstream, nil
		}
	}
	t.DialContext = through(t.DialContext)
	if t.DialTLSContext != nil {
		t.DialTLSContext = through(t.DialTLSContext)
	}
	// A proxy between this Edge and the connector's tunnel is another way round the connector.
	t.Proxy = nil
}

// withThisRoute keeps the cached pools (what the cache is for) and asks the caller's route resolver, not the
// one the first caller happened to pass.
func withThisRoute(rt http.RoundTripper, resolve edgeplane.ConnectorResolveFunc) http.RoundTripper {
	held, ok := rt.(*privateAnchorsOnlyBehindConnectors)
	if !ok {
		return rt
	}
	copy := *held
	copy.resolve = resolve
	return &copy
}

// ★★ THE STORE MUST KEEP SATISFYING THIS. The interface exists so the durable store can replace the memory
// one; this line is what makes that swap a compile error instead of a silent loss of the feature.
var _ organizationInternalCAPool = (*internalca.Store)(nil)

// privateAnchorsOnlyBehindConnectors sends a request to the pool that believes the organization's anchors only
// when the destination is fronted by one of its connectors. The call shape is the connector dialer's (host
// without port, empty namespace), so the two can never disagree about what "behind a connector" means.
type privateAnchorsOnlyBehindConnectors struct {
	resolve   edgeplane.ConnectorResolveFunc
	tenantID  string
	connector *http.Transport
	public    *http.Transport
}

func (p *privateAnchorsOnlyBehindConnectors) RoundTrip(req *http.Request) (*http.Response, error) {
	if p.behindConnector(req) {
		return p.connector.RoundTrip(req)
	}
	return p.public.RoundTrip(req)
}

// bothSWGEgressRoutesDialThroughConnectors gives the in-process route and the external one the same client: the
// one that reaches a destination through the connector that fronts it.
//
// The external route kept the client the deployment was started with, which dials the destination itself. That
// was never a way to an application behind a connector, and since the pool that believes an organization's
// private authorities accepts only a connection a connector carried, it became a refusal: an internal HTTPS
// site, registered and with its connector up, failed on that route alone. A destination no connector fronts is
// dialled as before on both.
//
// An external route handed a round tripper that is not a transport of ours keeps it: there is no dialer in it to
// route, and replacing it would discard what the deployment gave.
func bothSWGEgressRoutesDialThroughConnectors(device, external *edgeSWGHTTPEgressHandlerConfig, connectorAware *http.Client) {
	device.ProxyClient = connectorAware
	if external.ProxyClient != nil && external.ProxyClient.Transport != nil {
		if _, ours := external.ProxyClient.Transport.(*http.Transport); !ours {
			return
		}
	}
	external.ProxyClient = connectorAware
}

// thePoolThisRequestUses answers with the one pool of an organization's pair that req would be sent on, so that
// what is layered on afterwards — the organization's TLS mode, pinned trust for a host, the completion of
// missing public intermediates — is layered on a transport it can read. Anything else is returned as it is.
func thePoolThisRequestUses(rt http.RoundTripper, req *http.Request) http.RoundTripper {
	pair, ok := rt.(*privateAnchorsOnlyBehindConnectors)
	if !ok {
		return rt
	}
	if pair.behindConnector(req) {
		return pair.connector
	}
	return pair.public
}

func (p *privateAnchorsOnlyBehindConnectors) behindConnector(req *http.Request) bool {
	if p.resolve == nil || req == nil || req.URL == nil {
		return false
	}
	tenantID := edgeplane.FlowTenantFromContext(req.Context())
	if tenantID == "" {
		tenantID = p.tenantID
	}
	if tenantID != p.tenantID {
		// The pool was built for one organization; a request naming another never borrows its trust.
		return false
	}
	// Settled with the request; the dial holds to it. A request of an entrance that settles nothing is asked about.
	switch edgeplane.CarriageFromContext(req.Context()).By {
	case edgeplane.CarryByConnector:
		return true
	case edgeplane.CarryDirectly:
		return false
	}
	_, fronted, err := p.resolve(req.Context(), tenantID, req.URL.Hostname(), "")
	return err == nil && fronted
}
