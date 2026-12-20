package main

import (
	"context"
	"strings"
	"time"

	assetcatalog "github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// ★ A CUSTOMER'S DEVICES NEVER REACHED ITS CATALOG (2026-12-14, the help walk). The mirror of enrolled devices
// into "Groups and services" read the ledger for the node's own organization only — the operator's, which has no
// devices — so a steered Windows device in a customer's organization was missing from the endpoint list and from
// the members a group could be made of, while the screen and its help said enrolled devices appear there. The
// mirror now runs for the organization being read, and at startup for every organization the ledger holds.

// syncLocked mirrors one organization's enabled, enrolled devices into its catalog as steered endpoints. The
// ledger is authoritative for which devices exist; the OS of each is decided as
// an_os_a_device_reports_reaches_its_groups.go says, and the inventory names a device (its host name) when it
// has its registration. Connectors and identities the ledger declares not to be endpoints are not added. An alias
// the administrator set is kept. Reports whether the catalog changed. Called with c.mu held.
//
// ★ A DEVICE DISABLED OR REMOVED STAYED IN ITS GROUPS (review R6-1 of 0.5.2). This only ever added: a device
// taken out of the ledger was still listed, and still a member of every group it had been in. Now an enrolled
// endpoint whose device the ledger no longer admits is removed. "Enrolled" is what the ledger says, not whether
// the device is connected now: a device that is offline for a while is still a member.
//
// ★ AND A LEDGER THAT COULD NOT BE READ KEPT THE ONES IT HAD BEEN TOLD OF (review R7-4 of 0.5.2). A device
// missing from a list this process could not read is no reason to take it out of a deny, so such a device stays.
// A device the ledger holds as disabled or removed was decided about — by an administrator here, or by the
// control plane in what it sent — and is taken out of every group, allowing or denying, whether or not the rest
// could be read.
//
// ★ AND A DEVICE CHANGED INTO A SERVICE WAS STILL A STEERED DEVICE (review R7-4 of 0.5.2). An entry the ledger or
// the registry says is not a device is not added; one already listed keeps its place, so a rule or a group that
// names it and a name an administrator gave it still do, and is marked so that no condition of a group counts
// it. Changed back into a device, it is counted again.
//
// ★ BUT ONLY UNTIL THE NEXT START, AND AN EDGE KEPT IT PAST ITS REMOVAL (review R8-3 of 0.5.2). Only the row of the
// running process said the service had been listed, and enrolled rows are not stored: after a restart the group
// that picked it and the rule that named it named nothing, and a deny at 5 became the allow at 20. And a row kept
// for being a service was kept before the removal of its device was read, so an Edge went on listing a device the
// control plane had removed. The ledger now says that a service was a device, and of which registration
// (enrolledinventory.Entry.ServiceWasADevice); the node that decides lists it from that. What the ledger holds
// as removed or disabled is read first, and nothing is kept for it; a device merely missing from a ledger that
// could not be read is not taken out.
//
// ★ AND AN EDGE PUT ITS OWN OS OVER THE CONTROL PLANE'S (review R7-3 of 0.5.2). A node whose ledger follows a
// control plane's takes each device's OS from the row the control plane sent, and nothing it holds itself —
// what a device reported to it is shipped to the control plane, which decides and sends the answer to every
// Edge alike. The node that decides takes it from the ledger (an_os_a_device_reports_reaches_its_groups.go).
func (c *enrolledCatalog) syncLocked(ctx context.Context, tenant string, now time.Time) bool {
	tenant = strings.TrimSpace(tenant)
	if c.assets == nil || c.ledger == nil || tenant == "" {
		return false
	}
	follows := c.ledger.IsFollowingAControlPlane()
	held := map[string]assetcatalog.Endpoint{}
	for _, e := range c.assets.ListEndpoints(tenant) {
		if e.Source == assetcatalog.SourceEnrolled {
			held[enrolledinventory.NormalizeIdentity(e.Identity)] = e
		}
	}
	_, unread := c.ledger.ListRead()
	entries := c.ledger.Authoritative()
	refused := map[string]bool{} // disabled or removed: decided about, not merely missing
	for _, e := range entries {
		if strings.TrimSpace(e.RemovedAt) != "" || (strings.TrimSpace(e.TenantID) == tenant && !e.Enabled) {
			refused[enrolledinventory.NormalizeIdentity(e.Identity)] = true
		}
	}
	nonDevices := enrolledNonDevices(c.registry, c.ledger, tenant)
	inv := &inventoryLookup{ctx: ctx, store: c.inventory, tenant: tenant}
	devices := make([]assetcatalog.EnrolledDevice, 0)
	listed := map[string]bool{}
	for id, h := range held {
		if !refused[id] && (nonDevices[id] || (follows && h.NotADevice)) {
			devices = append(devices, assetcatalog.EnrolledDevice{Identity: h.Identity, Name: h.Alias, Platform: h.Platform, NotADevice: true})
			listed[id] = true
		}
	}
	for _, e := range entries {
		id := enrolledinventory.NormalizeIdentity(e.Identity)
		if listed[id] || refused[id] || strings.TrimSpace(e.TenantID) != tenant {
			continue
		}
		if nonDevices[id] {
			if !follows && e.ServiceWasADeviceOfThisRegistration() {
				platform, _ := e.DecidedOS(tenant)
				devices = append(devices, assetcatalog.EnrolledDevice{Identity: e.Identity, Name: nameOf(e, inv), Platform: platform, NotADevice: true})
			}
			continue
		}
		name, platform := e.Identity, ""
		if follows {
			if h, ok := held[id]; ok {
				name, platform = h.Alias, h.Platform
			}
		} else {
			name = nameOf(e, inv)
			platform, _ = e.DecidedOS(tenant)
		}
		devices = append(devices, assetcatalog.EnrolledDevice{Identity: e.Identity, Name: name, Platform: platform})
	}
	remove := func(identity string) bool {
		id := enrolledinventory.NormalizeIdentity(identity)
		return refused[id] || (unread == nil && !nonDevices[id])
	}
	return c.assets.FollowEnrolledDevices(tenant, devices, remove, now)
}

// enrolledTenants lists every organization that has an entry in the ledger, for the startup mirror.
func enrolledTenants(ledger *enrolledinventory.Ledger) []string {
	if ledger == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range ledger.List() {
		t := strings.TrimSpace(e.TenantID)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}
