package main

import (
	"log"
	"strings"

	"github.com/lantern-networks/dsse-core/edgeplane"
)

// loadTenantInterceptionMaterialIntoEngine installs what the control plane handed this Edge for one
// organization's interception: the tier it signs under, the root it is moving to, and the roots it was moved
// off.
func loadTenantInterceptionMaterialIntoEngine(interception *edgeplane.NetworkExtensionLabTLSInterception, mat tenantInterceptionMaterial) error {
	_, lerr := interception.LoadOfflineTenantIntermediate(mat.TenantID,
		[]byte(mat.RootPEM), []byte(mat.ChainPEM), []byte(mat.KeyPEM))
	if lerr != nil {
		return lerr
	}
	// ★★★ AND THE ROOT THIS ORGANIZATION IS MOVING TO, ANNOUNCED AND SIGNED UNDER BY NOTHING
	// (2026-08-22). Until now the only way to fill offlineTenantIncomingRoots was an operator
	// calling the announce route by hand on each node — so a node that joined mid-rotation
	// quietly announced nothing, and the devices it served were never asked to adopt.
	//
	// Not fatal: an Edge that cannot announce the incoming root still serves the current one
	// correctly. Refusing here would take interception away over a rotation that has not
	// started yet.
	if root := strings.TrimSpace(mat.IncomingRootPEM); root != "" {
		if _, aerr := interception.AnnounceTenantInterceptionRoot(mat.TenantID, []byte(root)); aerr != nil &&
			!strings.Contains(aerr.Error(), "nothing to announce") {
			log.Printf("interception: %q is moving to a new root and this node could not announce "+
				"it (%v) — its devices will not be asked to adopt it, so do not promote until "+
				"this is resolved", mat.TenantID, aerr)
		}
	} else if interception.WithdrawIncomingTenantRoot(mat.TenantID) {
		// ★★★ AND THE WITHDRAWAL HAS TO TRAVEL TOO (2026-08-22, measured). Withdrawing a staged
		// authority on the control plane stops the material carrying it — and used to tell the
		// Edges nothing, so they went on announcing a root that existed nowhere. Every device
		// would have kept looking for it, and the readiness measurement would have kept
		// reporting a rotation that could no longer be finished or cancelled.
		log.Printf("interception: %q is no longer moving to a new root — this node has stopped "+
			"announcing the one its devices were being asked to adopt", mat.TenantID)
	}
	// ★★ AND THE ROOTS IT WAS MOVED OFF. A device keeps the pin it was installed with until it is installed
	// again, so those roots stay announced on every Edge — this one included when it restarted, was replaced
	// or joined after the switch, which are exactly the nodes that never saw it.
	//
	// Not fatal, for the same reason as the incoming root: what this node signs under is unaffected. But said
	// loudly, because the devices still pinned to such a root disagree with this node until it is resolved.
	if len(mat.RetiringRootPEMs) > 0 {
		added, rerr := interception.AnnounceControlPlaneRetiringRoots(mat.TenantID, mat.RetiringRootPEMs)
		if rerr != nil {
			log.Printf("interception WARNING: %q was moved off %d root(s) its devices may still be pinned to, and "+
				"this node could not announce them (%v) — a device installed under one of them reads a mismatch "+
				"against this node", mat.TenantID, len(mat.RetiringRootPEMs), rerr)
		} else if added > 0 {
			// The signed documents devices read name the announced roots, so they are rebuilt.
			invalidateTrustBundles()
		}
	}
	return nil
}
