package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	enrolledinventory "github.com/lantern-networks/dsse-core/enrolledinventory"
	steerexclusion "github.com/lantern-networks/dsse-core/steerexclusion"
)

// A steering exclusion scoped to a device group reaches a device whose enrolment assigns it that group, compared
// under the registry's name relation, trimmed and case-insensitive (steerexclusion.Store.ResolveForDevice against
// the ledger's Entry.Group, which the group assignment fills with the registry name). A name that is not in the organization's device-group registry
// used to be saved: the exclusion applied to no device, the devices stayed steered, and the administrator believed
// they had excluded them. The registry is consulted here, at the routes that save, so the store stays free of it.

// steerExclusionGroupNotFoundReason lets the Console tell this refusal (nothing was saved) from an unconfirmed save.
const steerExclusionGroupNotFoundReason = "device_group_not_found"

var errSteerExclusionGroupsUnreadable = errors.New("the device groups could not be read on this server, so the exclusion was not saved; retry later")

// steerExclusionGroupScopeRefused writes a refusal and reports true when p is scoped to a device group that the
// tenant's registry does not hold (400), or when the registry cannot be read here (503). Nothing is saved in
// either case. Scopes other than device_group, and an empty scope_id (the store refuses it), pass through.
func steerExclusionGroupScopeRefused(w http.ResponseWriter, config serverConfig, tenantID string, p steerexclusion.Policy) bool {
	// Normalized the way the store normalizes before it saves.
	if strings.TrimSpace(strings.ToLower(p.ScopeType)) != "device_group" {
		return false
	}
	name := strings.TrimSpace(p.ScopeID)
	if name == "" {
		return false
	}
	// Readable under the same conditions as GET /admin/device-groups: a ledger is configured, and this node is not a
	// control-plane standby, whose copy of the registry is not authoritative (admissionReadRefusedOnAStandby).
	if config.EnrolledLedger == nil || (edgeIsControlPlane && cpLeaderElectorInstance != nil && !cpLeaderElectorInstance.IsLeader()) {
		writeError(w, http.StatusServiceUnavailable, errSteerExclusionGroupsUnreadable)
		return true
	}
	for _, g := range config.EnrolledLedger.ListGroups() {
		if deviceGroupVisibleToTenant(g.TenantID, tenantID) && enrolledinventory.NormalizeGroupName(g.Name) == enrolledinventory.NormalizeGroupName(name) {
			return false
		}
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{
		"error": fmt.Sprintf("device group %q is not one of this organization's device groups, so an exclusion scoped to it "+
			"would apply to no device; nothing was saved", name),
		"reason": steerExclusionGroupNotFoundReason,
	})
	return true
}
