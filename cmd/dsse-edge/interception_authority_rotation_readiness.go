package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// interception_authority_rotation_readiness.go — may the staged interception authority be promoted yet?
//
// ★★★ WHY (2026-08-22). Handing over a replacement interception authority used to switch every Edge to
// signing under the new root on its next material fetch. Every device that had not yet added that root lost
// every HTTPS site, at once — the eighteen minutes of 2026-08-19, with both sides reporting healthy the whole
// time. Staging fixed the switch; this is what says when the switch is safe.
//
// ★ THIS IS THE TRANSPORT SHAPE, NOT THE DEVICE-IDENTITY ONE. The two rotations built this week run opposite
// ways and it decides which half is dangerous:
//
//	device identity   the DEVICE presents, the Edge verifies   → retiring early refuses devices
//	interception      the EDGE presents, the device verifies   → PROMOTING early breaks every device
//
// So the gate is on the promotion, and the evidence is what devices report HOLDING, not what they were sent.
// pinned_interception_root_sha256 is that report, and the lab's two real devices populate it.
//
// ★ AND A DEVICE THAT HAS SAID NOTHING IS NOT READY. It is the machine that was switched off during the
// rotation, and promoting takes every site away from it the moment it comes back — the failure this whole
// shape exists to prevent, and the one nobody is watching.

type interceptionAuthorityRotationReadiness struct {
	TenantID string `json:"tenant_id"`
	// Rotating is false when nothing is staged, in which case there is nothing to be ready for.
	Rotating       bool   `json:"rotating"`
	IncomingSHA256 string `json:"incoming_sha256,omitempty"`
	CurrentSHA256  string `json:"current_sha256,omitempty"`
	// Holds are devices that report holding the incoming root — the only group that counts as ready.
	Holds []string `json:"holds"`
	// DoesNotHold reported their roots and the incoming one was not among them.
	DoesNotHold []string `json:"does_not_hold"`
	// NeverReported have said nothing about their roots at all. Counted against the promotion, never folded in.
	NeverReported []string `json:"never_reported"`
	// NotAgents are enrolled identities with no interception trust store to hold a root in — a connector has
	// no browser. Named rather than dropped.
	NotAgents []string `json:"not_agents,omitempty"`
	// NotAdopted hold the incoming root and have not reported, within the switch's freshness, that they took the
	// organization's distribution in force — which the switch requires too (requireTheDistributionInForce).
	NotAdopted []string `json:"not_adopted"`
	MayPromote bool     `json:"may_promote"`
	Note       string   `json:"note"`
}

// measureInterceptionAuthorityRotation compares what each of an organization's devices reports HOLDING against
// the root it is being asked to adopt.
//
// enrolled is the denominator — every device that belongs to this organization. held maps an identity to the
// root fingerprints it reported; an identity absent from it has reported nothing.
func measureInterceptionAuthorityRotation(tenantID, currentSHA256, incomingSHA256 string, enrolled []string,
	held map[string][]string) interceptionAuthorityRotationReadiness {
	return measureInterceptionAuthorityRotationExcluding(tenantID, currentSHA256, incomingSHA256, enrolled, held, nil)
}

// measureInterceptionAuthorityRotationExcluding takes the identities that hold no interception trust store at
// all — see NotAgents. They are removed from the denominator and NAMED in the answer.
func measureInterceptionAuthorityRotationExcluding(tenantID, currentSHA256, incomingSHA256 string,
	enrolled []string, held map[string][]string,
	notAgents map[string]bool) interceptionAuthorityRotationReadiness {
	// ★★★ AN IDENTITY WITH NO TRUST STORE HELD THE PROMOTION SHUT (2026-08-22, measured — both devices held
	// the incoming root and conn_lab_001 did not, because a connector has no browser and no interception
	// trust store to hold one in). Third gate in one day with the same shape.
	//
	// ★ EVIDENCE-BASED AND SELF-CANCELLING, exactly like the transport-name gate. Excluded only while it is
	// not an endpoint AND has reported NO interception root at all. The day something reports one, it is
	// counted like anything else, with no code change and nobody having to remember.
	//
	// ★ AND NAMED, NOT SUBTRACTED. A denominator that shrinks without saying so is a gate that has stopped
	// measuring.
	kept := make([]string, 0, len(enrolled))
	excluded := []string{}
	for _, id := range enrolled {
		key := strings.ToLower(strings.TrimSpace(id))
		if notAgents[key] && len(held[key]) == 0 {
			excluded = append(excluded, id)
			continue
		}
		kept = append(kept, id)
	}
	sort.Strings(excluded)
	enrolled = kept
	out := interceptionAuthorityRotationReadiness{
		TenantID: strings.TrimSpace(tenantID), Holds: []string{}, DoesNotHold: []string{},
		NeverReported: []string{}, NotAgents: excluded, NotAdopted: []string{},
	}
	incoming := strings.ToLower(strings.TrimSpace(incomingSHA256))
	if incoming == "" {
		out.Note = "this organization is not moving to a new interception authority, so there is nothing to " +
			"be ready for"
		return out
	}
	out.Rotating = true
	out.IncomingSHA256 = incoming
	out.CurrentSHA256 = strings.ToLower(strings.TrimSpace(currentSHA256))
	if len(enrolled) == 0 {
		// Nobody to strand. An organization with no device still has to be able to switch, or the authority it
		// was given ends with no way to renew it; the control plane's gate allows the same.
		out.MayPromote = true
		out.Note = "no device belongs to this organization, so there is nobody to strand and it can be switched"
		return out
	}
	for _, id := range enrolled {
		identity := strings.TrimSpace(id)
		if identity == "" {
			continue
		}
		roots, reported := held[strings.ToLower(identity)]
		if !reported || len(roots) == 0 {
			out.NeverReported = append(out.NeverReported, identity)
			continue
		}
		found := false
		for _, r := range roots {
			if strings.EqualFold(strings.TrimSpace(r), incoming) {
				found = true
				break
			}
		}
		if found {
			out.Holds = append(out.Holds, identity)
			continue
		}
		out.DoesNotHold = append(out.DoesNotHold, identity)
	}
	for _, l := range [][]string{out.Holds, out.DoesNotHold, out.NeverReported} {
		sort.Strings(l)
	}
	out.MayPromote = len(out.Holds) > 0 && len(out.DoesNotHold) == 0 && len(out.NeverReported) == 0
	switch {
	case out.MayPromote:
		out.Note = fmt.Sprintf("every one of this organization's %d device(s) reports holding the incoming "+
			"root, so it can be promoted", len(out.Holds))
	case len(out.Holds) == 0 && len(out.NeverReported) == len(enrolled):
		out.Note = "no device has reported which roots it holds. That is not readiness — it is the absence of " +
			"evidence, and promoting now would take every HTTPS site away from all of them"
	default:
		out.Note = fmt.Sprintf("%d hold the incoming root, %d do not, %d have not said. Promoting now would "+
			"take every HTTPS site away from everything outside the first group, the moment this fleet starts "+
			"signing under it", len(out.Holds), len(out.DoesNotHold), len(out.NeverReported))
	}
	return out
}

// registerInterceptionAuthorityRotationRoute exposes the measurement on the EDGE, because only an Edge
// collects what a device reports holding. The control plane holds the promotion.
func registerInterceptionAuthorityRotationRoute(mux *http.ServeMux,
	adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, config serverConfig) {
	mux.HandleFunc("GET /admin/interception-authority-rotation", adminEndpoint("admin.endpoints.read",
		func(w http.ResponseWriter, r *http.Request) {
			tenant := strings.TrimSpace(adminTenantIDFromRequest(r))
			current, incoming := "", ""
			if config.NetworkExtensionLabTLS != nil {
				current, incoming = config.NetworkExtensionLabTLS.TenantRootFingerprints(tenant)
			}
			if current == "" && incoming == "" {
				// A control plane signs nothing itself: it reads the roots from the authority that holds them, and
				// answers from every Edge's reports (the shared store), as the switch does (E8 below).
				current, incoming = interceptionRootsOfTheAuthority(config.TenantInterceptionAuthority, tenant)
			}
			// ★ THE DENOMINATOR IS THE ENROLLED LEDGER. A list built from whoever happened to report would
			// shrink to the devices that are easy to satisfy, and the one that matters here is the one that
			// has not been heard from.
			enrolled := []string{}
			if config.EnrolledLedger != nil {
				for _, e := range config.EnrolledLedger.List() {
					if belongs, placeable := identityBelongsToTenant(config.EnrolledLedger, e.Identity, tenant); placeable && belongs {
						enrolled = append(enrolled, e.Identity)
					}
				}
			}
			held := map[string][]string{}
			latest := map[string]observedExclusionEntry{}
			if config.ObservedExclusions != nil {
				for _, e := range config.ObservedExclusions.Query(tenant, observedQueryFilter{}).Entries {
					id := strings.ToLower(strings.TrimSpace(e.DeviceIdentity))
					if len(e.PinnedInterceptionRootSHA256) > 0 {
						held[id] = e.PinnedInterceptionRootSHA256
					}
					if prev, ok := latest[id]; !ok || e.ReportedAt.After(prev.ReportedAt) {
						latest[id] = e
					}
				}
			}
			out := measureInterceptionAuthorityRotationExcluding(tenant, current, incoming,
				enrolled, held, interceptionRotationNotAgents(config.EnrolledLedger, config.Registry, tenant))
			requireTheDistributionInForce(&out, distributionSerialFor(config, tenant), latest, time.Now())
			writeJSON(w, http.StatusOK, out)
		}))
}

// interceptionRotationNotAgents are the identities that hold no interception trust store: what the ledger
// declares not to be an endpoint, and every connector the organization's connector registry names.
//
// ★ THE REGISTRY TOO (2026-12-05, the lab). Nothing in this product writes the ledger's service kind (the
// transport-anchor and PKI-population gates found that on 2026-09-06 and ask the registry), so on this route the
// ledger alone excluded nobody: a site's connector stayed in never_reported, may_promote stayed false, and the
// Console never offered the switch in an organization with a connector — with both of its devices holding the
// new root. The ledger's declaration is kept and wins when it is ever written.
func interceptionRotationNotAgents(ledger *enrolledinventory.Ledger, registry connectorRegistryStore, tenant string) map[string]bool {
	notAgents := map[string]bool{}
	if ledger != nil {
		for _, e := range ledger.List() {
			if !e.IsEndpoint() {
				notAgents[strings.ToLower(strings.TrimSpace(e.Identity))] = true
			}
		}
	}
	for id := range connectorIdentitiesFor(registry, tenant) {
		notAgents[id] = true
	}
	return notAgents
}

// requireTheDistributionInForce holds a promotion back for every device that holds the incoming root and has not
// reported, within pkiAdoptionFreshFor, the distribution this Edge serves its organization (serial).
//
// ★★ THE BUTTON SAID YES AND THE SWITCH SAID NO (2026-12-05, lab). This measurement asked only whether devices
// hold the incoming root; the control plane's switch also requires each of them to have taken the organization's
// distribution in force. A Mac held the root and had taken nothing, so the Console offered the switch and the
// switch refused it with its internal code. The two now ask the same thing of every device.
func requireTheDistributionInForce(out *interceptionAuthorityRotationReadiness, serial int64,
	latest map[string]observedExclusionEntry, now time.Time) {
	if out == nil || !out.Rotating || serial <= 0 {
		return
	}
	for _, id := range out.Holds {
		report := latest[strings.ToLower(strings.TrimSpace(id))]
		if report.AdoptedTrustSerial != serial || report.ReportedAt.IsZero() || now.Sub(report.ReportedAt) > pkiAdoptionFreshFor {
			out.NotAdopted = append(out.NotAdopted, id)
		}
	}
	if len(out.NotAdopted) == 0 {
		return
	}
	sort.Strings(out.NotAdopted)
	out.MayPromote = false
	out.Note = fmt.Sprintf("%d device(s) hold the incoming root and have not yet taken this organization's "+
		"distribution in force (serial %d), which the switch requires; it reaches a working device within minutes",
		len(out.NotAdopted), serial)
}

// interceptionRootsOfTheAuthority is the fingerprints of the root an organization is inspected under and of the
// one staged for it, as the control plane's authority holds them.
//
// ★★ AN EDGE SEES ONLY THE DEVICES THAT REPORT TO IT (2026-12-05, lab, E8). The Console read this measurement
// from an Edge, whose reports are the ones that reached it: with the Mac reporting to one region and Windows to
// another, no Edge said that every device held the new root, and the switch could not be offered. The control
// plane holds every Edge's reports and is where the switch is judged, so the Console asks it, and it answers from
// the authority's roots.
func interceptionRootsOfTheAuthority(a *tenantInterceptionAuthority, tenant string) (current, incoming string) {
	row, ok := a.Row(tenant)
	if !ok {
		return "", ""
	}
	if c, err := parseFirstCertificatePEM([]byte(row.RootPEM)); err == nil {
		current = certFingerprint(c)
	}
	if row.Incoming != nil {
		if c, err := parseFirstCertificatePEM([]byte(row.Incoming.RootPEM)); err == nil {
			incoming = certFingerprint(c)
		}
	}
	return current, incoming
}

// distributionSerialFor is the serial of the organization's signed distribution: the one this Edge serves, or on a
// control plane the one its distributor holds; 0 when neither.
func distributionSerialFor(config serverConfig, tenant string) int64 {
	if serial := distributionSerialServedFor(tenant); serial > 0 {
		return serial
	}
	if config.TenantTrustDistributor == nil {
		return 0
	}
	env, ok := config.TenantTrustDistributor.For(tenant)
	if !ok {
		return 0
	}
	return serialOfDistribution(env)
}

// distributionSerialServedFor is the serial of the signed distribution this Edge serves the organization, or 0.
func distributionSerialServedFor(tenant string) int64 {
	if installTrustBundleFor == nil {
		return 0
	}
	raw, ok := installTrustBundleFor(tenant)
	if !ok {
		return 0
	}
	env, ok := raw.(agentpolicy.Envelope)
	if !ok {
		return 0
	}
	return serialOfDistribution(env)
}

// serialOfDistribution reads the serial of a signed distribution this node made or serves (no verification: it is
// this deployment's own document, read for a number).
func serialOfDistribution(env agentpolicy.Envelope) int64 {
	payload, err := base64.StdEncoding.DecodeString(env.PayloadB64)
	if err != nil {
		return 0
	}
	var p agentpolicy.TrustBundlePayload
	if json.Unmarshal(payload, &p) != nil {
		return 0
	}
	return p.Serial
}
