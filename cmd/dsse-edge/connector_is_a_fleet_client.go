package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// connector_is_a_fleet_client.go — a connector connects to the FLEET, not to one Edge.
//
// ★★★ THE OPERATOR'S DECISION (2026-08-26): "a connector, like an agent, does region failover and connects to
// the Edge fleet, so it must not be bound to a single Edge."
//
// It was. Two things tied it to one node, and both were measured on the generated two-region lab, where a
// region has more than one Edge BY DEFAULT and the front door alternates between them:
//
//	the registry   authorisation began by asking whether THIS node's registry knows the connector. A node
//	               that had not seen it register answered "not registered for this tenant".
//	the secret     a runtime secret hash is established on the node a connector registers with, and lives
//	               nowhere else. Half of every connector's requests landed on the other Edge and were refused,
//	               for ever, alternating request by request.
//
// ★ THE CERTIFICATE ALREADY SAYS BOTH THINGS. It names the connector (the identity in the leaf) and it names
// the organization (the CA that issued it — the same rule a device's tenant comes from). Neither fact needs
// this node's registry, and neither changes from Edge to Edge, which is exactly what a fleet-facing credential
// has to mean. So the certificate IS the authentication, and the runtime secret becomes what it always
// actually was: a per-node convenience, verified when a node happens to hold one and never required.
//
// ★ NOTHING IS WIDENED. A caller with no certificate meets exactly the checks it met before, including the
// requirement to present one at all. What changes is that a connector holding the RIGHT certificate is no
// longer refused by an Edge that has simply never met it.

// ★★★ AND THE CERTIFICATE DOES NOT SAY THAT IT IS A CONNECTOR'S (2026-12-30). A device of the same organization
// holds a certificate from the same CA, under a name of its own, and "the name in the certificate is the name the
// caller gave" is true of a device that gives its own name. A device's certificate registered a Connector, with a
// name it declared for itself as a route, and was let into every entrance that asks for a Connector: the list of
// the organization's devices, the two logs, the record of what a name resolved to. What tells the two apart is how
// each was enrolled, which the enrolment records (enrolledinventory.Entry.ConnectorSite):
//
//	enrolled as a Connector            the certificate authenticates it on any Edge, as above
//	enrolled as a device               refused at every entrance a Connector uses, whatever else it presents
//	neither is recorded on this node   the certificate authenticates a Connector this node's registry already
//	                                   holds for the same organization; a first registration presents its
//	                                   Site's bootstrap secret, as a new Connector's first start does
//
// The third line is an Edge that has not been sent the enrolment yet, and an organization that issues its own
// certificates. A node that keeps no record of enrolments at all reads the certificate as it did before.

// connectorFleetIdentity is what a certificate establishes about a connector, on any Edge.
type connectorFleetIdentity struct {
	Presented bool   // a verified client certificate was presented at all
	BoundToID bool   // that certificate names THIS connector id
	TenantID  string // the organization whose device CA issued it ("" when this deployment has one CA)
	CertID    string // the identity in the certificate, for a refusal that names what was seen
	// What this node's record of enrolments says of the identity in the certificate. EnrolmentsKept is false on a
	// node that keeps no such record, and the other two are then false as well.
	EnrolmentsKept      bool
	EnrolledAsConnector bool
	EnrolledAsDevice    bool
}

// connectorFleetIdentityFromRequest reads the connector's identity from its certificate.
func connectorFleetIdentityFromRequest(r *http.Request, connectorID string, reg *tenantca.TenantCARegistry) connectorFleetIdentity {
	bound, certID, present := connectorMTLSIdentityBound(r, connectorID)
	out := connectorFleetIdentity{Presented: present, BoundToID: bound, CertID: certID}
	if !present {
		return out
	}
	if tenant, ok := transportTenantFromRequest(r, reg); ok {
		out.TenantID = strings.TrimSpace(tenant)
	}
	if ledger := enrolmentsKeptFor(r); ledger != nil {
		out.EnrolmentsKept = true
		if entry, ok := ledger.EntryFor(certID); ok {
			out.EnrolledAsConnector = entry.EnrolledAsConnectorOf() != ""
			out.EnrolledAsDevice = entry.EnrolledAsDevice()
		}
	}
	return out
}

// authenticatesAnywhere reports whether this certificate authenticates the connector on ANY Edge of the fleet.
// registryTenant is the organization this node's registry holds the connector for, "" when it holds none.
//
// A deployment with no tenant CA registry has exactly one CA, so every accepted certificate is this
// deployment's own and the organization needs no separate comparison — the pre-existing reading, kept.
func (i connectorFleetIdentity) authenticatesAnywhere(reg *tenantca.TenantCARegistry, registryTenant string) bool {
	if !i.Presented || !i.BoundToID || i.EnrolledAsDevice {
		return false
	}
	if reg != nil && i.TenantID == "" {
		return false
	}
	if !i.EnrolmentsKept || i.EnrolledAsConnector {
		return true
	}
	// Neither a Connector's nor a device's enrolment is recorded here for it: a Connector this node already
	// holds for the organization the certificate proves.
	registryTenant = strings.TrimSpace(registryTenant)
	return registryTenant != "" && (i.TenantID == "" || registryTenant == i.TenantID)
}

// errADevicesCertificate is the refusal of a device's certificate at an entrance a Connector uses.
func errADevicesCertificate(identity string) error {
	return fmt.Errorf("the certificate presented was issued to the device %q, and a device's certificate does not "+
		"authenticate a connector", identity)
}

// refusedAsADevice answers a request that presents a device's certificate at an entrance a Connector uses, or that
// names an enrolled device as the Connector it speaks for, and reports that it did.
func refusedAsADevice(w http.ResponseWriter, r *http.Request, connectorID string) bool {
	ledger := enrolmentsKeptFor(r)
	if ledger == nil {
		return false
	}
	if certID, verified := transportDeviceIdentityFromRequest(r); verified && strings.TrimSpace(certID) != "" {
		if entry, ok := ledger.EntryFor(certID); ok && entry.EnrolledAsDevice() {
			writeError(w, http.StatusUnauthorized, errADevicesCertificate(certID))
			return true
		}
	}
	if id := strings.TrimSpace(connectorID); id != "" {
		if entry, ok := ledger.EntryFor(id); ok && entry.EnrolledAsDevice() {
			writeError(w, http.StatusUnauthorized, fmt.Errorf("%q is an enrolled device, and a connector is not registered under a device's name", id))
			return true
		}
	}
	return false
}

type enrolmentsKeptKey struct{}

// knowingWhatEnrolled gives every request this node's record of enrolments, which the entrances a Connector uses
// ask about the certificate presented. A node that keeps none gives nothing.
func knowingWhatEnrolled(next http.Handler, ledger *enrolledinventory.Ledger) http.Handler {
	if ledger == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), enrolmentsKeptKey{}, ledger)))
	})
}

// enrolmentsKeptFor is the record knowingWhatEnrolled gave this request, or nil.
func enrolmentsKeptFor(r *http.Request) *enrolledinventory.Ledger {
	if r == nil {
		return nil
	}
	ledger, _ := r.Context().Value(enrolmentsKeptKey{}).(*enrolledinventory.Ledger)
	return ledger
}

// contradictsRegistry reports that this node's registry holds the connector for a DIFFERENT organization than
// the certificate claims.
//
// ★ THE ONE THING THE LOCAL REGISTRY IS STILL ASKED. It cannot make a connector unknown-here into a refusal
// any more, but a node that HAS a record and disagrees with the certificate about whose connector this is has
// found a real conflict, and answering "fine" to that would let one organization's CA speak for another's
// connector id.
func (i connectorFleetIdentity) contradictsRegistry(registryTenant string) bool {
	registryTenant = strings.TrimSpace(registryTenant)
	if registryTenant == "" || i.TenantID == "" {
		return false
	}
	return registryTenant != i.TenantID
}
