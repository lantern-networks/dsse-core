package main

import (
	"strings"

	assetcatalog "github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// ★ A CONNECTOR WAS OFFERED AS A DEVICE IN THE RULE EDITOR (2026-12-10, feature walk). A connector enrols like a
// device, so it is in the enrolled ledger, and the catalog mirrored every ledger entry as a steered device. The
// rule editor's source list then carried the connector beside the laptops, marked "Device", and the catalog
// screen offered to remove it as one. The device list already withholds connectors
// (a_connector_is_not_a_device_on_the_devices_screen.go); the catalog asks the same two sources it does.
//
// A connector is no longer mirrored into the catalog. One mirrored before this change stays where it is — a
// rule may name it, and taking it away would change what that rule matches without anyone deciding so — and the
// list says what it is, so the editor stops offering it and the screens stop calling it a device.

// enrolledNonDevices is the set of enrolled identities that are not devices: the connectors the registry knows,
// and any identity the ledger itself declares not to be an endpoint.
func enrolledNonDevices(registry connectorRegistryStore, ledger *enrolledinventory.Ledger, tenant string) map[string]bool {
	out := connectorIdentitiesFor(registry, tenant)
	if ledger != nil {
		for _, e := range ledger.List() {
			if !e.IsEndpoint() {
				out[strings.ToLower(strings.TrimSpace(e.Identity))] = true
			}
		}
	}
	return out
}

// catalogEndpointView is an endpoint as the admin list returns it. Connector is worked out on every read and
// never stored: the catalog keeps what the administrator and the mirror wrote, and nothing else.
type catalogEndpointView struct {
	assetcatalog.Endpoint
	Connector bool `json:"connector,omitempty"`
}

func catalogEndpointViews(eps []assetcatalog.Endpoint, nonDevices map[string]bool) []catalogEndpointView {
	out := make([]catalogEndpointView, 0, len(eps))
	for _, e := range eps {
		connector := e.Source == assetcatalog.SourceEnrolled && nonDevices[strings.ToLower(strings.TrimSpace(e.Identity))]
		out = append(out, catalogEndpointView{Endpoint: e, Connector: connector})
	}
	return out
}
