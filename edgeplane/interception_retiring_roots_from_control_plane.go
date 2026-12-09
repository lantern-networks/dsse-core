package edgeplane

import (
	"crypto/x509"
	"fmt"
	"log"
)

// AnnounceControlPlaneRetiringRoots announces, beside the root an organization signs under, the roots the
// control plane says it was moved off. It reports how many this node was not already announcing.
//
// A device is pinned to the root in the configuration it was installed with, and that pin moves only when the
// device is installed again. So every root an organization was moved off has to be announced by EVERY Edge
// for as long as the control plane holds it — including a node that restarted, was replaced, or joined after
// the switch. None of those saw the switch happen, and the retiring set a live switch records exists only in
// the memory of the node that performed it.
//
// It only adds. A root revoked on this node is never announced, the root this node signs under is not listed
// twice, and a root the control plane holds cannot be withdrawn on this node alone (WithdrawRetiringTenantRoot
// refuses it), because the next fetch would bring it back.
func (interception *NetworkExtensionLabTLSInterception) AnnounceControlPlaneRetiringRoots(tenantID string, rootPEMs []string) (int, error) {
	if interception == nil {
		return 0, fmt.Errorf("interception not enabled")
	}
	key := normalizeInterceptionTenantKey(tenantID)
	if key == "" {
		return 0, fmt.Errorf("an organization must be named: a root announced to nobody is announced to everybody")
	}
	roots := make([]*x509.Certificate, 0, len(rootPEMs))
	for _, text := range rootPEMs {
		root, err := ParseInterceptionCertPEM([]byte(text))
		if err != nil {
			return 0, fmt.Errorf("read a root %q was moved off: %w", key, err)
		}
		if !root.IsCA {
			return 0, fmt.Errorf("a root %q was moved off is not a CA, so no device could be pinned to it", key)
		}
		roots = append(roots, root)
	}
	interception.issuerMu.Lock()
	defer interception.issuerMu.Unlock()
	if interception.revocationStoreUnreadableReason != "" {
		return 0, fmt.Errorf("interception revocation store is unavailable; refusing to announce roots for %q", key)
	}
	if _, quarantined := interception.revocationQuarantinedTenants[key]; quarantined {
		return 0, fmt.Errorf("interception revocation record for %q is unreadable; refusing to announce its roots", key)
	}
	added := 0
	for _, root := range roots {
		fingerprint := interceptionCertSHA256Hex(root)
		if _, revoked := interception.revokedTenantRoots[fingerprint]; revoked {
			continue
		}
		if current := interception.offlineTenantRoots[key]; current != nil && current.Equal(root) {
			continue
		}
		if interception.offlineTenantRetiringFromControlPlane == nil {
			interception.offlineTenantRetiringFromControlPlane = map[string]map[string]bool{}
		}
		if interception.offlineTenantRetiringFromControlPlane[key] == nil {
			interception.offlineTenantRetiringFromControlPlane[key] = map[string]bool{}
		}
		interception.offlineTenantRetiringFromControlPlane[key][fingerprint] = true
		already := false
		for _, r := range interception.offlineTenantRetiringRoots[key] {
			if r.Equal(root) {
				already = true
				break
			}
		}
		if already {
			continue
		}
		if interception.offlineTenantRetiringRoots == nil {
			interception.offlineTenantRetiringRoots = map[string][]*x509.Certificate{}
		}
		interception.offlineTenantRetiringRoots[key] = append(interception.offlineTenantRetiringRoots[key], root)
		added++
		log.Printf("network_extension_lab_tls progress=offline_tenant_root_retiring_from_control_plane tenant=%q "+
			"retiring_cn=%q sha256=%s — still announced so devices installed under it keep matching; nothing "+
			"signs under it", key, root.Subject.CommonName, fingerprint[:16])
	}
	return added, nil
}
