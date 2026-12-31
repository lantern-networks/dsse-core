package main

import (
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tenantca"
	"time"
)

// steerMuxFlowTenant is the organization a steered flow belongs to: the one the device's (T) certificate
// proves, not the one this node happens to be seeded with.
//
// ★★★ EVERY STEERED FLOW WAS THIS NODE'S OWN ORGANIZATION (2026-08-28, measured by putting a second
// organization on the lab and running one flow as one of its devices). The device's IDENTITY was bound from
// the moment the mux handler was written; its ORGANIZATION never was. Three things read the tenant on that
// request — which authority signs the certificate the browser is shown, whose policy is applied, and whose
// flow the record says it was — so for every organization but the operator's, all three were wrong.
//
// Measured: a device of "Suzuran Foods", holding a certificate from Suzuran's own device CA and dialling
// Suzuran's own transport name, was served a leaf for example.com signed by the DEPLOYMENT's interception
// root, while Suzuran's own issuing CA sat loaded on that same Edge.
//
// ★ IT SEEDS THE REQUEST RATHER THAN CORRECTING IT. enrichDecisionRequestWithTransportTenant refuses a
// request whose claimed tenant disagrees with the certificate — correctly; that is a cross-tenant claim — and
// this request would have "claimed" the node's own tenant on every flow. Correcting afterwards would have
// DENIED every organization but the operator's instead of misattributing them.
//
// ★ A FLOW NOTHING ATTRIBUTES IS REFUSED (2026-12-30). It used to be keyed to this node's own organization, which on
// a deployment the installer makes is the operator's: its rules decided the flow, its authority signed what the
// browser was shown, and its log kept the record. A certificate that CAs of two organizations stand behind reached
// that answer too. The organization is the one the certificate proves; without a registered CA behind it, the one
// the ledger enrolled the device into, as the agent's own configuration is chosen (steerDeviceTenant); and a
// certificate two organizations claim has none. Only a node that tells no organizations apart by certificate (no
// registry) has one answer for every device, its own.
func steerMuxFlowTenant(r *http.Request, reg *tenantca.TenantCARegistry, ledger *enrolledinventory.Ledger, nodeTenant, deviceID string) (string, bool) {
	if reg == nil {
		return nodeTenant, true
	}
	bound, ownership := transportOwnershipFromRequest(r, reg)
	switch ownership {
	case tenantca.ChainHasOneOwner:
		// ★★★ THE SUCCESS SIDE WAS INVISIBLE, AND THAT IS WHERE THE ANSWER WAS (2026-09-01). Only the FALLBACK
		// said anything, so a deployment attributing every flow to the wrong organization looked identical to
		// one attributing them correctly: no line either way. Hours went into the layers below this one —
		// connector lookup, egress guard, route fields — because the value they were all handed could not be
		// read anywhere. Said once per device, like its unresolved twin.
		logSteerMuxResolvedTenant(deviceID, bound)
		return bound, true
	case tenantca.ChainOwnersDisagree:
		logSteerMuxUnresolvedTenant(deviceID, "CAs that different organizations registered stand behind its certificate")
		return "", false
	}
	if ledger != nil {
		if e, ok := ledger.EntryFor(deviceID); ok && strings.TrimSpace(e.TenantID) != "" {
			logSteerMuxResolvedTenant(deviceID, strings.TrimSpace(e.TenantID))
			return strings.TrimSpace(e.TenantID), true
		}
	}
	logSteerMuxUnresolvedTenant(deviceID, "no organization's CA stands behind its certificate, and the enrolment ledger names no organization for it")
	return "", false
}

// logSteerMuxUnresolvedTenant says, once per device, that a steered flow could not be attributed to an
// organization and was refused.
//
// Once per device: a busy node must not turn one misconfigured laptop into a log nobody reads.
var steerMuxUnresolvedTenantSaid sync.Map

func logSteerMuxUnresolvedTenant(deviceID, why string) {
	if _, seen := steerMuxUnresolvedTenantSaid.LoadOrStore(deviceID, true); seen {
		return
	}
	log.Printf("steer_mux_tenant_unresolved device=%q — %s, so this device's flows are refused: nothing says whose "+
		"rules decide them. A device presents a certificate from a CA this deployment has registered for its "+
		"organization and for no other", deviceID, why)
}

var steerMuxResolvedTenantSaid sync.Map

// logSteerMuxResolvedTenant says, once per device, which organization a steered flow was proved to belong to.
// Its twin below says when that proof failed; between them, every device's attribution is readable.
func logSteerMuxResolvedTenant(deviceID, tenantID string) {
	if _, seen := steerMuxResolvedTenantSaid.LoadOrStore(deviceID, true); seen {
		return
	}
	log.Printf("steer_mux_tenant_resolved device=%q tenant=%q — this flow's organization was proved from the "+
		"device's certificate; its decision, its inspection authority and its record belong there",
		deviceID, tenantID)
}

// ingestSteerMuxConnect records what a steer-mux CONNECT reports (OS, posture, presence) under the organization
// the device's certificate proves — the same organization its flows are keyed to.
//
// ★★ IT WAS KEYED TO THIS NODE'S OWN ORGANIZATION (2026-11-06, measured on a three-region acceptance). The runtime
// store keeps one entry per device and starts a new one when a write names another organization, so the
// CONNECT (this node's organization) and the agent's 15-second report (the device's) replaced each other's
// entry all day. The OS arrives only on the CONNECT, and the customer's Devices screen showed the OS as unknown.
//
// ★ AND THE OS WAS KEPT FOR THIS NODE'S ORGANIZATION WHEN THE CERTIFICATE DID NOT SAY (review R8-5 of 0.5.2). With
// no organization's CA registered here, the OS a customer's Windows device sent was recorded, shipped and decided
// for the node's own organization, and its own organization's groups chosen by OS never had it. What the device
// says is kept for the organization its certificate proves or, without that, the one the ledger enrolled it into
// — as the agent's report is (steerDeviceTenant) — and the OS is returned for the groups, of the registration the
// ledger holds now. When neither says whose device it is, the rest is kept as before and the OS for nobody. The
// organization its flows are keyed to is steerMuxFlowTenant's, and is not changed by this.
func ingestSteerMuxConnect(store *endpointRuntimeStore, r *http.Request, reg *tenantca.TenantCARegistry, ledger *enrolledinventory.Ledger,
	nodeTenant, deviceID string, now time.Time) (model.DevicePostureSignals, bool, []enrolledinventory.OSReport) {
	owner := deviceOwnerTenant(r, reg, ledger, deviceID)
	tenant, headers := owner, r.Header
	if owner == "" {
		var attributed bool
		if tenant, attributed = steerMuxFlowTenant(r, reg, ledger, nodeTenant, deviceID); !attributed {
			return model.DevicePostureSignals{}, false, nil // nothing is kept for a device no organization can be named for
		}
		headers = r.Header.Clone()
		headers.Del(deviceHeaderOS)
	}
	posture, postured := store.ingestFromConnectOf(deviceID, tenant, headers, sourceIPFromRequest(r), now, registrationOf(ledger, deviceID))
	var reports []enrolledinventory.OSReport
	if report, ok := osReportOf(ledger, owner, deviceID, headers.Get(deviceHeaderOS), now); ok {
		reports = append(reports, report)
	}
	return posture, postured, reports
}

// deviceOwnerTenant is the organization a device belongs to: the one its certificate proves, or else the one the
// ledger enrolled it into; "" when neither says, and when CAs of different organizations stand behind the certificate.
func deviceOwnerTenant(r *http.Request, reg *tenantca.TenantCARegistry, ledger *enrolledinventory.Ledger, deviceID string) string {
	switch tid, ownership := transportOwnershipFromRequest(r, reg); ownership {
	case tenantca.ChainHasOneOwner:
		return strings.TrimSpace(tid)
	case tenantca.ChainOwnersDisagree:
		return "" // the ledger's answer is not given to a certificate two organizations claim
	}
	if ledger != nil {
		if e, ok := ledger.EntryFor(deviceID); ok && strings.TrimSpace(e.TenantID) != "" {
			return strings.TrimSpace(e.TenantID)
		}
	}
	return ""
}
