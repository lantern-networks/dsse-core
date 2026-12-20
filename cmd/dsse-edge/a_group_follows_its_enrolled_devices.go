package main

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	assetcatalog "github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/endpointinventory"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// ★★ A DEVICE ENROLLED AFTER START WAS NOT IN THE DENY ITS GROUP WAS NAMED IN (review R6-1 of 0.5.2). A rule
// that names a group is compiled with the group's members at that moment. The enrolled devices were mirrored into
// the catalog at start and whenever the catalog was listed, and the rules were compiled at start and when a rule
// or an asset changed — so a second device enrolled into an organization whose "steered devices" group was
// denied at priority 10 matched the allow at 20 below it. Listing the group showed both devices and changed
// nothing that was enforced; disabling or removing a device took it out of neither.
//
// enrolledCatalog ties the two together. Whatever changes the ledger — an enrolment here or reported from
// another Edge, a device enabled, disabled, removed or declared a connector, an organization retired — and a
// device reporting an OS other than the one decided for it (an_os_a_device_reports_reaches_its_groups.go), bring
// the organization's enrolled endpoints up to date, and when they changed, the rules are compiled again from the
// catalog as it now is; the catalog's distribution version moves with it, so every Edge takes the change too. The
// compiler derives the devices itself before it compiles, so start-up, promotion to leader and a configuration
// applied from the control plane give the same answer.
//
// Only a node that may write follows a change as it happens: a standby control plane derives and compiles when it
// starts and when it is promoted, not from changes it did not make.
type enrolledCatalog struct {
	assets *assetcatalog.Store
	ledger *enrolledinventory.Ledger

	mu        sync.Mutex
	bound     bool
	registry  connectorRegistryStore
	inventory endpointinventory.RuntimeStore
	devices   deviceRuntimeStore
	recompile func()
	// compileTenant compiles one organization's rules, for a change that is that organization's alone: a device
	// reporting an OS other than the one decided for it (an_os_a_device_reports_reaches_its_groups.go).
	compileTenant func(tenant string)

	seen atomic.Uint64 // the ledger generation last followed
}

func newEnrolledCatalog(assets *assetcatalog.Store, ledger *enrolledinventory.Ledger) *enrolledCatalog {
	return &enrolledCatalog{assets: assets, ledger: ledger}
}

// compilesOneOrganizationWith gives the catalog the compiler of one organization's rules (newAuthoredRuleCompiler).
func (c *enrolledCatalog) compilesOneOrganizationWith(compile func(tenant string)) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.compileTenant = compile
}

// bind gives the catalog the stores a device's name, OS and kind are read from, and the compiler to run when the
// catalog changed. Until it is bound nothing is derived: a name or an OS guessed without them would move devices
// between groups.
func (c *enrolledCatalog) bind(registry connectorRegistryStore, inventory endpointinventory.RuntimeStore, devices deviceRuntimeStore, recompile func()) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.registry, c.inventory, c.devices, c.recompile, c.bound = registry, inventory, devices, recompile, true
}

// deriveLocked brings the enrolled endpoints of one organization — or, given none, of every organization the
// ledger or the catalog holds — up to date. Reports whether any changed.
func (c *enrolledCatalog) deriveLocked(tenant string) bool {
	if !c.bound || c.assets == nil || c.ledger == nil {
		return false
	}
	now := time.Now().UTC()
	// The inventory is a copy of what devices last reported; read it as of now, as the admin list does.
	refreshAdminEndpointInventory(c.inventory, strings.TrimSpace(tenant), c.devices, now)
	tenants := []string{strings.TrimSpace(tenant)}
	if tenants[0] == "" {
		seen := map[string]bool{}
		tenants = tenants[:0]
		for _, t := range append(enrolledTenants(c.ledger), c.assets.TenantsWithEnrolledEndpoints()...) {
			if !seen[t] {
				seen[t] = true
				tenants = append(tenants, t)
			}
		}
	}
	changed := false
	for _, t := range tenants {
		if c.syncLocked(context.Background(), t, now) {
			changed = true
		}
	}
	return changed
}

// derive is what the compiler runs before it compiles.
func (c *enrolledCatalog) derive() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen.Store(c.ledger.ConfigGeneration())
	c.deriveLocked("")
}

// follow brings one organization (or, given none, every organization) up to date now, and compiles the rules
// again when anything changed.
func (c *enrolledCatalog) follow(tenant string) {
	if c == nil || !thisNodeMayWrite() {
		return
	}
	c.mu.Lock()
	if strings.TrimSpace(tenant) == "" {
		c.seen.Store(c.ledger.ConfigGeneration())
	}
	changed := c.deriveLocked(tenant)
	recompile := c.recompile
	c.mu.Unlock()
	if changed && recompile != nil {
		recompile()
	}
}

// followLedger follows the ledger when it changed since it was last followed. Cheap when it did not.
func (c *enrolledCatalog) followLedger() {
	if c == nil || c.ledger == nil || c.ledger.ConfigGeneration() == c.seen.Load() {
		return
	}
	c.follow("")
}

// thisNodeMayWrite is false on a standby control plane.
func thisNodeMayWrite() bool {
	return cpLeaderElectorInstance == nil || cpLeaderElectorInstance.IsLeader()
}

// followingTheLedger follows the ledger after each request: the requests that change it — an enrolment, a report
// of one made at another Edge, an administrator enabling, disabling or removing a device, an organization being
// retired — are finished only once the catalog and the rules agree with it. And before each: a change made
// outside a request would otherwise be in the ledger an Edge is sent and not yet in the catalog sent beside it.
func followingTheLedger(next http.Handler, c *enrolledCatalog) http.Handler {
	if c == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.followLedger()
		next.ServeHTTP(w, r)
		c.followLedger()
	})
}
