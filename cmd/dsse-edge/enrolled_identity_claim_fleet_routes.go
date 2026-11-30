package main

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// enrolled_identity_claim_fleet_routes.go — the control plane answering "may this node claim that identity".
//
// The other half of enrolled_identity_claim_remote.go, and the same shape as the enrolment-token routes beside
// it: a device reaches an EDGE to enrol, and the one-time decision belongs to the authority. The single
// conditional write is unchanged and still in one place; only the caller moved.
//
// ★ THE ANSWER IS A BOOLEAN AND AN ERROR, AND THEY ARE NOT THE SAME. "No, somebody already holds it" is an
// answer; "I could not decide" is not. They are separated on the wire for the reason the client separates them:
// treating a failure as "not claimed" is exactly how two issuers both mint a certificate for one device name.

// ★ THE CLAIM IS TAKEN ON THE CONTROL PLANE'S ENTRY FOR THE NAME (eleventh review of 2026-11-20). ledger is the
// control plane's, and the claim is a field of its entry, written under the store's lock with what it depends on:
// the registration that stands, enabled, the permission in force, not enrolled or claimed under it already. A
// name not registered is registered by its claim. The tenth round kept the claim in a table beside the ledger and
// checked the one before writing the other; a device disabled, or a name registered again, in between was claimed
// all the same, and an erasure cleared the table after the ledger, by name. claims says only that this node is the
// authority Edges ask: the table it holds is no longer written here.
//
// ★★ AND ONLY WHERE THE LEDGER IS EVERY CONTROL PLANE'S, AND ONLY FOR THE FLEET (twelfth review of 2026-11-20). A
// control plane that keeps its ledger on its own machine took claims there, and control planes that take turns
// leading each took their own: the one that led next did not see them, and the one-time permission was spent
// twice. Such a control plane answers every claim with why it cannot take it, and says so as it starts. And the
// routes answer an Edge's credential or the operator — not an administrator of one organization, who holds the
// same permission (a_fleet_route_is_the_fleets.go).
func registerEnrolledIdentityClaimFleetRoutes(mux *http.ServeMux,
	adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, claims enrolledinventory.IdentityClaimer,
	ledger *enrolledinventory.Ledger, logf func(string, ...interface{})) {
	if claims == nil || adminEndpoint == nil {
		// Nothing authoritative to ask. Registering the routes anyway would answer "claimed" to everything or
		// "not claimed" to everything, and either is worse than an Edge discovering there is no authority.
		return
	}
	notShared := errors.New("this control plane keeps its enrolled inventory on its own machine, so it cannot take a " +
		"claim for the whole fleet: control planes that take turns leading would each take their own. Keep the " +
		"inventory in the deployment's database (-enrolled-inventory-store=postgres)")
	if !ledger.SharedByEveryControlPlane() && logf != nil {
		logf("identity-claim authority: REFUSING every claim — %v", notShared)
	}
	// named says whether the request names a device: a batch of offers names one in each.
	decode := func(w http.ResponseWriter, r *http.Request, named bool) (identityClaimRemoteRequest, bool) {
		if !authorizeFleetDecision(w, r, "admin.enrollment.write") {
			return identityClaimRemoteRequest{}, false
		}
		var req identityClaimRemoteRequest
		if err := decodeLimitedJSONBody(w, r, &req, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return req, false
		}
		if named && strings.TrimSpace(req.Identity) == "" {
			writeError(w, http.StatusBadRequest, errors.New("a claim names the device it is for"))
			return req, false
		}
		if !ledger.SharedByEveryControlPlane() {
			writeJSON(w, http.StatusOK, identityClaimRemoteResponse{Error: notShared.Error()})
			return req, false
		}
		return req, true
	}

	// control-plane-only: the fleet surface exists only where the fleet is aggregated (measured: an Edge answers 404)
	mux.HandleFunc("POST /admin/fleet/identity-claim/claim", adminEndpoint("admin.enrollment.write", func(w http.ResponseWriter, r *http.Request) {
		req, ok := decode(w, r, true)
		if !ok {
			return
		}
		claimed, named, reason, err := ledger.ClaimForAnIssuer(r.Context(), req.TenantID, req.Identity, req.Registration,
			req.Grant, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			// A failure the authority itself had. Reported as an error rather than as "not claimed", because
			// the caller must refuse the enrolment rather than proceed on an unknown outcome.
			writeJSON(w, http.StatusOK, identityClaimRemoteResponse{Error: err.Error()})
			return
		}
		if logf != nil && !claimed {
			logf("identity_claim_refused tenant=%q identity=%q grant=%d reason=%q", req.TenantID, req.Identity,
				req.Grant, reason.Error())
		}
		writeJSON(w, http.StatusOK, identityClaimRemoteResponse{Claimed: claimed, Registration: named})
	}))

	// control-plane-only: the fleet surface exists only where the fleet is aggregated (measured: an Edge answers 404)
	mux.HandleFunc("POST /admin/fleet/identity-claim/release", adminEndpoint("admin.enrollment.write", func(w http.ResponseWriter, r *http.Request) {
		req, ok := decode(w, r, true)
		if !ok {
			return
		}
		if err := ledger.ReleaseForAnIssuer(r.Context(), req.TenantID, req.Identity, req.Registration, req.Grant); err != nil {
			writeJSON(w, http.StatusOK, identityClaimRemoteResponse{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, identityClaimRemoteResponse{})
	}))

	// control-plane-only: the fleet surface exists only where the fleet is aggregated (measured: an Edge answers 404)
	mux.HandleFunc("POST /admin/fleet/identity-claim/backfill", adminEndpoint("admin.enrollment.write", func(w http.ResponseWriter, r *http.Request) {
		req, ok := decode(w, r, false)
		if !ok {
			return
		}
		recorded, err := ledger.RecordClaimsOffered(r.Context(), req.Claims, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			writeJSON(w, http.StatusOK, identityClaimRemoteResponse{Error: err.Error()})
			return
		}
		if logf != nil && recorded > 0 {
			// Worth a line: an Edge handing the authority identities it enrolled whose reports have not arrived.
			logf("identity_claims_backfilled recorded=%d at=%s", recorded, time.Now().UTC().Format(time.RFC3339))
		}
		writeJSON(w, http.StatusOK, identityClaimRemoteResponse{Recorded: recorded})
	}))
	if logf != nil {
		logf("identity-claim authority: POST /admin/fleet/identity-claim/{claim,release,backfill} registered — " +
			"Edges ask here rather than holding a database of their own")
	}
}
