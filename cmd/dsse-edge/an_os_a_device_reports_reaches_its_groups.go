package main

import (
	"context"
	"encoding/json"
	"log"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/endpointinventory"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// ★★ THE OS A DEVICE REPORTED NEVER REACHED A GROUP CHOSEN BY OS (review R7-1, R7-2 and R7-3 of 0.5.2). A Mac
// says its OS in the report it sends every 15 seconds and a Windows device in the header of each connection it
// opens; both were recorded for the device list and read by nothing that decides. The groups read only the OS a
// registration carried — which neither agent sends — and otherwise guessed from the device's name, so a device
// called pc-7001 was in no group chosen by OS, and a deny for "Windows devices" let it through. An Edge applying
// the control plane's configuration put the OS it held itself over the one the control plane sent.
//
// One node decides: the control plane, or a node that follows none. The catalog row carries the decision, so the
// screen, the rules compiled here and every Edge's rules are made from one value; an Edge takes it as it was sent
// (a_customers_devices_reach_its_catalog.go). The name of a device is never read as its OS.
//
// ★★ AND THE DECISION DIED WITH THE PROCESS THAT MADE IT (review R8-1 and R8-2 of 0.5.2). It was held in memory and,
// after a restart or a promotion to leader, read back from a search of the node's own organization's latest 2,000
// history rows — so a customer's device, or a quiet one, left the deny it was in until it next reported, and a row
// reported before the device was removed and enrolled again put it back into an allow. The decision is now kept in
// the device's ledger entry with the registration it is of (enrolledinventory.Entry.ReportedOS): start-up and
// promotion read it before the first rule is compiled, a registration made since starts with none, and history is
// for the device list only. A device that has not reported under its registration has no OS. A decision that could
// not be read is not taken for none: a ledger this process could not read again keeps what it last read, a standby
// whose read fails is not promoted, and a control plane that issues certificates does not start on one.
//
// What a device reports places it in groups and does nothing else, and only a report of the registration in force
// is kept: the node that hears it names the registration its own ledger holds for the device at that moment, and
// a report that arrives late, of a registration that has ended, is of nothing (review R8-2). It is taken from the
// device itself, its certificate proving whose report it is; or from an Edge the operator named for the device's
// organization, which heard it so (review R8-5). Only a report that changes the OS of one device costs anything:
// that device's row and its organization's rules, and nobody else's (review R8-6).

// osReportOf is a report of os by identity for the organization tenant, of the registration this node's ledger holds
// for the device now. ok is false when the OS is not one a group chooses by, or nobody can say whose device it is.
func osReportOf(ledger *enrolledinventory.Ledger, tenant, identity, os string, at time.Time) (enrolledinventory.OSReport, bool) {
	kind := normalizeAssetPlatform(os)
	of := registrationOf(ledger, identity)
	tenant = strings.TrimSpace(tenant)
	if kind == "" || tenant == "" || !of.known {
		return enrolledinventory.OSReport{}, false
	}
	return enrolledinventory.OSReport{Identity: enrolledinventory.NormalizeIdentity(identity), TenantID: tenant,
		Registration: of.registration, ReenrolmentNonce: of.nonce, OS: kind, At: at.UTC()}, true
}

// registrationOf is the registration this node's ledger holds for a device now.
func registrationOf(ledger *enrolledinventory.Ledger, identity string) osRegistration {
	if ledger == nil {
		return osRegistration{}
	}
	e, ok := ledger.EntryFor(identity)
	if !ok || strings.TrimSpace(e.RemovedAt) != "" {
		return osRegistration{}
	}
	return osRegistration{registration: e.Registration, nonce: e.ReenrolmentNonce, known: true}
}

// osReportShipped is the report a shipped device state carries: the OS, and the registration the Edge that heard
// it held for the device then. A state that names no registration — an Edge of an earlier release shipped it — is
// shown in the device list and decides nothing.
func osReportShipped(row map[string]any) (enrolledinventory.OSReport, bool) {
	of := osRegistrationFromRow(row)
	kind := normalizeAssetPlatform(stringFromRow(row, "os"))
	tenant := strings.TrimSpace(stringFromRow(row, "tenant_id"))
	device := enrolledinventory.NormalizeIdentity(stringFromRow(row, "device_id"))
	if !of.known || kind == "" || tenant == "" || device == "" {
		return enrolledinventory.OSReport{}, false
	}
	at := runtimeTime(runtimeTimesFromRow(row)["os"])
	if at.IsZero() {
		at = runtimeTime(stringFromRow(row, "timestamp"))
	}
	if at.IsZero() {
		return enrolledinventory.OSReport{}, false
	}
	return enrolledinventory.OSReport{Identity: device, TenantID: tenant, Registration: of.registration,
		ReenrolmentNonce: of.nonce, OS: kind, At: at.UTC()}, true
}

// osRegistrationFromRow is the registration a shipped or stored device state names for its OS.
func osRegistrationFromRow(row map[string]any) osRegistration {
	registration, named := row["os_registration"].(string)
	var nonce float64
	counted := true
	switch n := row["os_reenrolment_nonce"].(type) {
	case float64:
		nonce = n
	case int:
		nonce = float64(n)
	case int64:
		nonce = float64(n)
	case json.Number:
		f, err := n.Float64()
		nonce, counted = f, err == nil
	default:
		counted = false
	}
	if !named || !counted || nonce < 0 || nonce != math.Trunc(nonce) || nonce > math.MaxInt32 {
		return osRegistration{}
	}
	return osRegistration{registration: registration, nonce: int(nonce), known: true}
}

// inventoryLookup finds a device's registration by organization and identity, however many the organization
// has. It asks for the one device; an entry kept under another spelling of the identity is found in the whole
// list, read once.
type inventoryLookup struct {
	ctx      context.Context
	store    endpointinventory.RuntimeStore
	tenant   string
	index    map[string]endpointinventory.Entry
	indexErr error
	indexed  bool
}

func (l *inventoryLookup) get(identity string) (endpointinventory.Entry, bool, error) {
	if l == nil || l.store == nil {
		return endpointinventory.Entry{}, false, nil
	}
	id := enrolledinventory.NormalizeIdentity(identity)
	if e, ok, err := l.store.Get(l.ctx, l.tenant, id); err != nil {
		return endpointinventory.Entry{}, false, err
	} else if ok {
		return e, true, nil
	}
	if !l.indexed {
		l.indexed = true
		l.index, l.indexErr = wholeInventory(l.ctx, l.store, l.tenant)
	}
	if l.indexErr != nil {
		return endpointinventory.Entry{}, false, l.indexErr
	}
	e, ok := l.index[id]
	return e, ok, nil
}

// wholeInventory reads every entry of an organization: as many as the inventory says it holds, not a page.
func wholeInventory(ctx context.Context, store endpointinventory.RuntimeStore, tenant string) (map[string]endpointinventory.Entry, error) {
	page, err := store.List(ctx, tenant, endpointinventory.ListOptions{Limit: 1})
	if err != nil {
		return nil, err
	}
	if page.Count > len(page.Endpoints) {
		if page, err = store.List(ctx, tenant, endpointinventory.ListOptions{Limit: page.Count}); err != nil {
			return nil, err
		}
	}
	out := make(map[string]endpointinventory.Entry, len(page.Endpoints))
	for _, e := range page.Endpoints {
		out[enrolledinventory.NormalizeIdentity(e.EndpointID)] = e
	}
	return out, nil
}

// nameOf is the name a new catalog row of an enrolled device starts under: the host name its registration carried,
// and otherwise its identity.
func nameOf(e enrolledinventory.Entry, inv *inventoryLookup) string {
	if entry, found, err := inv.get(e.Identity); err == nil && found {
		if host := strings.TrimSpace(entry.Hostname); host != "" {
			return host
		}
	}
	return e.Identity
}

// osReported keeps what devices said of their OS — one report, or all an Edge shipped in one request — and before it
// returns, brings the row of each device whose OS that changed, and the rules of its organization, up to date: one
// compilation for each organization that changed, none for any other. A report of what was decided already, or of
// a registration that is not in force, changes nothing and writes nothing.
func (c *enrolledCatalog) osReported(reports ...enrolledinventory.OSReport) {
	if c == nil || c.ledger == nil || len(reports) == 0 || c.ledger.IsFollowingAControlPlane() || !thisNodeMayWrite() {
		return
	}
	c.mu.Lock()
	before := c.ledger.ConfigGeneration()
	followed := c.seen.Load() == before
	kept, alone, err := c.ledger.RecordReportedOS(context.Background(), reports)
	if err != nil {
		log.Printf("device OS: %d report(s) not kept: %v", len(reports), err)
	}
	// Writing the OS moved the ledger's version and nothing else of it: a ledger followed before is followed still,
	// and the next request does not bring every organization up to date for it. Anything else changed with it, or
	// since, moved it further or came with the write, and is followed as before.
	if alone && followed && c.ledger.ConfigGeneration() == before+1 {
		c.seen.Store(before + 1)
	}
	changed := map[string]bool{}
	if c.bound && c.assets != nil {
		for _, r := range kept {
			e, ok := c.ledger.EntryFor(r.Identity)
			if !ok {
				continue
			}
			if os, _ := e.DecidedOS(r.TenantID); os != "" && c.assets.SetEnrolledPlatform(r.TenantID, e.Identity, os) {
				changed[r.TenantID] = true
			}
		}
	}
	compileOne, compileAll := c.compileTenant, c.recompile
	c.mu.Unlock()
	tenants := make([]string, 0, len(changed))
	for t := range changed {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)
	for _, t := range tenants {
		switch {
		case compileOne != nil:
			compileOne(t)
		case compileAll != nil:
			compileAll()
			return
		}
	}
}
