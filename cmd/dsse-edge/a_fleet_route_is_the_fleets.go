package main

import (
	"crypto/subtle"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
)

// a_fleet_route_is_the_fleets.go — who may ask the control plane to take a one-time decision for the fleet, or read
// what the whole fleet is given.
//
// ★★★ TWELFTH REVIEW OF 2026-11-20. The routes an Edge uses to have its control plane take a decision that is once
// for the whole fleet — the claim on a device's name, the spend of an enrolment token — sit on the admin surface
// under admin.enrollment.write, and an administrator of any one organization holds that permission too, while the
// organization a decision is for travels in the body. An administrator of one organization is not the fleet.
//
// ★★★ AND THE FLEET IS NOT AN ADMINISTRATOR'S CREDENTIAL AT ALL (thirteenth and fourteenth reviews). Told apart by
// an API token's organization, any administrator of the operator's organization minted one that passed; told
// apart by a role on the token, the role could be given to a person, and a token carrying it renewed or revoked
// by any administrator there, which cut every Edge off; and a person who was the operator used the fleet's routes
// for an organization they were not delegated. Each of those is a property of a credential an administrator
// issues. The fleet's credential is not one: it is the deployment's secret the installer writes as FLEET_SECRET,
// given to the control plane as -fleet-token and to every Edge as its credential for the control plane. Nothing on
// the admin surface mints it, renews it, revokes it or gives it to anybody; it is changed where it is kept, and
// the control plane and the Edges restarted (docs/operations.md). A request presenting it is the fleet, with the
// permissions the fleet needs and no other (fleetCredentialScopes), on the routes Edges call and no other (fleetMayCall); no other credential is the fleet.

// fleetTokenFlag is the deployment's secret for the fleet, given to the control plane.
var fleetTokenFlag = flag.String("fleet-token", "", "control plane: the deployment's secret the Edges present as their "+
	"credential for it (FLEET_SECRET). A request presenting it is answered as the fleet — pulling the configuration, "+
	"taking the one-time decisions of enrolment, receiving releases — and no administrator's credential is. Empty: no "+
	"Edge is answered as the fleet")

// adminFleetAuthMethod is the authentication method of the fleet's credential.
const adminFleetAuthMethod = "fleet_credential"

// fleetCredentialScopes are the permissions of the routes Edges call (edge_control_plane_credential.go), and the
// fleet's credential is answered on those routes only (fifteenth review of 2026-11-20).
var fleetCredentialScopes = edgeControlPlaneScopes()

// fleetCredential is the deployment's secret for the fleet, as this control plane holds it.
type fleetCredential struct {
	secret string
	// tenant and scopes are what the identity carries; empty, the operator's organization and fleetCredentialScopes.
	tenant string
	scopes []string
}

var theFleetsCredential atomic.Pointer[fleetCredential]

// configureFleetCredential records the deployment's secret for the fleet.
func configureFleetCredential(secret string) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		theFleetsCredential.Store(nil)
		return
	}
	theFleetsCredential.Store(&fleetCredential{secret: secret})
	log.Printf("admin_auth: the fleet's credential (-fleet-token) is configured — Edges presenting it are answered as " +
		"the fleet, and no other credential is")
}

// fleetIdentityFrom returns the fleet's identity when the request presents the fleet's credential.
func fleetIdentityFrom(r *http.Request) (adminIdentity, bool) {
	c := theFleetsCredential.Load()
	if c == nil {
		return adminIdentity{}, false
	}
	for _, candidate := range adminCredentialCandidates(r) {
		if candidate != "" && subtle.ConstantTimeCompare([]byte(candidate), []byte(c.secret)) == 1 {
			tenant, scopes := c.tenant, c.scopes
			if tenant == "" {
				tenant = operatorTenantConfigured()
			}
			if scopes == nil {
				scopes = fleetCredentialScopes
			}
			return adminIdentity{PrincipalID: "fleet", TenantID: tenant, Roles: []string{"admin"},
				Scopes: append([]string(nil), scopes...), AuthMethod: adminFleetAuthMethod}, true
		}
	}
	return adminIdentity{}, false
}

// adminIdentityIsTheFleet reports whether identity was authenticated by the fleet's credential.
func adminIdentityIsTheFleet(identity adminIdentity) bool {
	return identity.AuthMethod == adminFleetAuthMethod
}

// operatorEdgeToken reports whether the request is the fleet, holding permission.
func operatorEdgeToken(r *http.Request, _, permission string) bool {
	identity, ok := adminIdentityFromRequest(r)
	return ok && adminIdentityIsTheFleet(identity) &&
		adminPermissionAllowed(identity.Roles, permission) && adminScopeAllowed(identity, permission)
}

// authorizeFleetDecision admits to a route that takes a one-time decision for the fleet the fleet's credential, and
// the deployment's own break-glass credential, which is its owner's — and answers anybody else 403: an
// administrator of an organization, the operator's included, is not the fleet. A person acts on an organization
// through the routes that ask which organization and whether they are delegated to it (fourteenth review). A node
// with no administrator authentication at all, or in lab mode, makes no such distinction.
func authorizeFleetDecision(w http.ResponseWriter, r *http.Request, permission string) bool {
	identity, ok := adminIdentityFromRequest(r)
	switch {
	case !ok:
		return true
	case adminIdentityIsTheFleet(identity):
		if operatorEdgeToken(r, "", permission) {
			return true
		}
	case identity.AuthMethod == "legacy_admin_token" || identity.AuthMethod == adminLabBypassAuthMethod:
		return true
	}
	writeError(w, http.StatusForbidden, fmt.Errorf("this route takes a decision for the whole fleet: it answers the "+
		"fleet's credential (FLEET_SECRET), not an administrator"))
	return false
}
