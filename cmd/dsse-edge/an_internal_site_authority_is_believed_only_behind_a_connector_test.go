package main

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/internalca"
	"github.com/lantern-networks/dsse-core/model"
)

func everyDestinationBehindAConnector(context.Context, string, string, string) (model.ConnectorRegistration, bool, error) {
	return model.ConnectorRegistration{}, true, nil
}

// 0.5.0 integration walk (2026-11-24): an authority authored on the internal-site certificates screen was
// believed for every destination the organization's decrypted flows reached, and a walk used it to make a lab
// identity provider with a private CA on a public address verify. It is believed only for a destination one of
// the organization's connectors fronts; for the public web, for a route that cannot be resolved, without a
// route resolver, and for another organization's flow, the platform's roots alone decide.
func TestAnInternalSiteAuthorityIsBelievedOnlyBehindAConnector(t *testing.T) {
	now := time.Now().UTC()
	asset, authority := privateAsset(t)
	store, err := internalca.NewStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert(internalca.Authority{ID: "a", TenantID: "kaede", Name: "Kaede internal", CertificatePEM: authority}, now); err != nil {
		t.Fatal(err)
	}
	base := aTransportWhoseDialsAConnectorCarries()
	base.DisableKeepAlives = true
	t.Cleanup(base.CloseIdleConnections)

	var asked []string
	route := func(fronted bool, err error) edgeplane.ConnectorResolveFunc {
		return func(_ context.Context, tenant, host, namespace string) (model.ConnectorRegistration, bool, error) {
			asked = append(asked, tenant+"|"+host+"|"+namespace)
			return model.ConnectorRegistration{}, fronted, err
		}
	}
	get := func(rt http.RoundTripper, ctx context.Context) error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
		resp, err := (&http.Client{Transport: rt}).Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	bg := context.Background()

	if err := get(upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", now, route(true, nil)), bg); err != nil {
		t.Fatalf("behind one of the organization's connectors, its authority must be believed: %v", err)
	}
	if len(asked) != 1 || asked[0] != "kaede|127.0.0.1|" {
		t.Fatalf("the route is asked the connector dialer's question (organization, host without port, no namespace): %q", asked)
	}
	if err := get(upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", now, route(false, nil)), bg); err == nil {
		t.Fatal("a destination no connector fronts is the public web: the organization's authority must not vouch for it")
	}
	if err := get(upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", now, route(true, errors.New("route layer down"))), bg); err == nil {
		t.Fatal("a route that cannot be resolved must not borrow the organization's authority")
	}
	if err := get(upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", now, nil), bg); err == nil {
		t.Fatal("without a route resolver the authority is believed nowhere")
	}
	other := edgeplane.WithFlowTenant(bg, "northwind")
	if err := get(upstreamTransportTrustingTheOrganizationsPrivateAssets(context.Background(), base, store, "kaede", now, route(true, nil)), other); err == nil {
		t.Fatal("a request carrying another organization must not use this organization's authority")
	}
}

// The decrypted-flow handler asks its own connector registry, so an asset behind the organization's live
// connector is reached and the same asset with no connector in front of it is not.
func TestTheDecryptedFlowAsksTheConnectorRegistryBeforeBelievingAnInternalSiteAuthority(t *testing.T) {
	now := time.Now().UTC()
	asset, authority := privateAsset(t)
	store, _ := internalca.NewStore(nil)
	if _, err := store.Upsert(internalca.Authority{ID: "a", TenantID: "kaede", CertificatePEM: authority}, now); err != nil {
		t.Fatal(err)
	}
	withConnector := connector.NewRegistry()
	if _, err := withConnector.Register(model.ConnectorRegistration{ID: "conn-hq", TenantID: "kaede", Status: "active",
		PrivateBaseURL:  "https://internal.invalid",
		ReachableRoutes: model.ConnectorReachableRoutes{CIDRs: []string{"127.0.0.1/32"}}}, now); err != nil {
		t.Fatal(err)
	}
	base := aTransportWhoseDialsAConnectorCarries()
	base.DisableKeepAlives = true
	t.Cleanup(base.CloseIdleConnections)
	get := func(reg connectorRegistryStore) error {
		cfg := edgeSWGHTTPEgressHandlerConfig{InternalCAs: store, Registry: reg}
		resp, err := (&http.Client{Transport: swgHTTPEgressUpstreamForOrganization(context.Background(), base, cfg, "kaede", now)}).Get(asset.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(withConnector); err != nil {
		t.Fatalf("an asset behind the organization's connector must be reached with its authority: %v", err)
	}
	if err := get(connector.NewRegistry()); err == nil {
		t.Fatal("the same asset with no connector in front of it must be verified against public roots only")
	}
}
