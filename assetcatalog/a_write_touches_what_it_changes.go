package assetcatalog

import (
	"fmt"
	"maps"
	"reflect"
	"strings"
)

// a_write_touches_what_it_changes.go — a candidate that shares the lists of the store it was taken from, and
// knows which records it changed.
//
// ★★★ KEPT AS ROWS, A WRITE STORED TWO ROWS AND STILL TOOK AS LONG (measured 2026-11-18 on three regions,
// 17,500 destinations: 0.36 to 0.45 seconds a write before and after the move). The database had stopped
// being the cost. Every write still copied every record of every organization into a candidate, built the
// stored form of all of it twice, and compared all of it to find the two records that differed — and a write
// refused for a malformed address, which stores nothing, took 0.25 seconds. On a machine doing other work
// most of that was the collector clearing the copies away.
//
// A candidate taken for a write to a catalog kept as rows copies nothing up front. It shares each
// organization's lists with the live store, takes its own copy of a list the first time it changes it, and
// notes each record it changes. What is stored is those records.
//
// ★ A SHARED LIST IS NEVER WRITTEN. Every change to a list goes through the five functions below, which hand
// back a list this candidate owns; the values in a list are replaced, never altered in place. A write that is
// refused, or not confirmed, leaves the live store as it was because the candidate never wrote to it. The
// tests run with checkCandidates set: each such write is compared against a full copy taken before it, and
// what the notes say changed against a comparison of everything.

type touched struct{ kind, tenant, id string }

// sharing is carried by a candidate that shares lists with the live store.
type sharing struct {
	owned   map[touched]bool // kind and tenant of the lists this candidate has its own copy of
	touched map[touched]struct{}
	// all is set by a change that is not made record by record — an organization erased, the whole authored
	// catalog replaced. What changed is then found by comparing everything.
	all bool
}

// checkCandidates makes every write through a sharing candidate prove both things it relies on. Set by the
// tests of this package.
var checkCandidates = false

// candidateSharingLocked is candidateLocked without the copy: the organizations' lists are shared until
// changed. The caller holds the live store's lock for as long as the candidate lives.
func (s *Store) candidateSharingLocked() *Store {
	n := NewStore()
	n.seq, n.generation = s.seq, s.generation
	n.builtInEndpoints, n.builtInGroups, n.builtInServices = s.builtInEndpoints, s.builtInGroups, s.builtInServices
	n.endpoints, n.groups, n.services = maps.Clone(s.endpoints), maps.Clone(s.groups), maps.Clone(s.services)
	n.aliases, n.enrolledAliases = maps.Clone(s.aliases), maps.Clone(s.enrolledAliases)
	n.shares = &sharing{owned: map[touched]bool{}, touched: map[touched]struct{}{}}
	return n
}

func own[V any](s *Store, kind string, lists map[string]map[string]V, tenant string) map[string]V {
	if s.shares != nil && !s.shares.owned[touched{kind: kind, tenant: tenant}] {
		s.shares.owned[touched{kind: kind, tenant: tenant}] = true
		if lists[tenant] != nil {
			lists[tenant] = maps.Clone(lists[tenant])
		}
	}
	if lists[tenant] == nil {
		lists[tenant] = map[string]V{}
	}
	return lists[tenant]
}

// The lists of one organization, to be written to.
func (s *Store) endpointsToChange(tenant string) map[string]Endpoint {
	return own(s, rowEndpoint, s.endpoints, tenant)
}
func (s *Store) groupsToChange(tenant string) map[string]Group {
	return own(s, rowGroup, s.groups, tenant)
}
func (s *Store) servicesToChange(tenant string) map[string]Service {
	return own(s, rowService, s.services, tenant)
}
func (s *Store) aliasesToChange(tenant string) map[string]string {
	return own(s, rowAlias, s.aliases, tenant)
}
func (s *Store) enrolledAliasesToChange(tenant string) map[string]string {
	return own(s, rowEnrolledAlias, s.enrolledAliases, tenant)
}

// touch notes that a record was changed. Noting one that was not is harmless: what is stored is decided by
// comparing each noted record with what the rows hold.
func (s *Store) touch(kind, tenant, id string) {
	if s.shares != nil {
		s.shares.touched[touched{kind, tenant, id}] = struct{}{}
	}
}

// touchEverything says this change was not made record by record.
func (s *Store) touchEverything() {
	if s.shares != nil {
		s.shares.all = true
	}
}

// storedRecord is what the rows should hold for one record of the candidate — by the rules
// authoredStateLocked applies to all of them — or present false when they should hold nothing.
func (n *Store) storedRecord(k touched) (record any, present bool) {
	switch k.kind {
	case rowEndpoint:
		e, ok := n.endpoints[k.tenant][k.id]
		return e, ok && e.Source != SourceEnrolled
	case rowGroup:
		g, ok := n.groups[k.tenant][k.id]
		return g, ok
	case rowService:
		v, ok := n.services[k.tenant][k.id]
		return v, ok
	case rowAlias:
		owner, ok := n.aliases[k.tenant][k.id]
		if ok && strings.HasPrefix(owner, enrolledOwnerPrefix) && n.enrolledAliases[k.tenant][owner] != k.id {
			return nil, false // a device's own name is not stored; only a name an administrator gave it
		}
		return owner, ok
	case rowEnrolledAlias:
		alias, ok := n.enrolledAliases[k.tenant][k.id]
		return alias, ok
	}
	return nil, false
}

func heldRecord(c persistedCatalog, k touched) (record any, present bool) {
	switch k.kind {
	case rowEndpoint:
		v, ok := c.Endpoints[k.tenant][k.id]
		return v, ok
	case rowGroup:
		v, ok := c.Groups[k.tenant][k.id]
		return v, ok
	case rowService:
		v, ok := c.Services[k.tenant][k.id]
		return v, ok
	case rowAlias:
		v, ok := c.Aliases[k.tenant][k.id]
		return v, ok
	case rowEnrolledAlias:
		v, ok := c.EnrolledAliases[k.tenant][k.id]
		return v, ok
	}
	return nil, false
}

// touchedDifference is the rows to store for the records this candidate noted, given what the rows hold.
func (n *Store) touchedDifference(held persistedCatalog) ([]RowChange, error) {
	var out []RowChange
	for k := range n.shares.touched {
		want, present := n.storedRecord(k)
		had, was := heldRecord(held, k)
		switch {
		case present && was && reflect.DeepEqual(want, had):
		case present:
			row, err := rowOf(k.kind, k.tenant, k.id, want)
			if err != nil {
				return nil, err
			}
			out = append(out, row)
		case was:
			out = append(out, RowChange{Kind: k.kind, TenantID: k.tenant, ID: k.id, Deleted: true})
		}
	}
	sortRows(out)
	return out, nil
}

func sameRows(a, b []RowChange) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind || a[i].TenantID != b[i].TenantID || a[i].ID != b[i].ID || a[i].Deleted != b[i].Deleted || string(a[i].Record) != string(b[i].Record) {
			return false
		}
	}
	return true
}

// proveTouched panics when the records a candidate noted are not exactly the difference found by comparing
// everything. Only under checkCandidates.
func (n *Store) proveTouched(held persistedCatalog, noted []RowChange) {
	whole, err := catalogDifference(held, copyCatalog(n.authoredStateLocked()))
	if err != nil || !sameRows(whole, noted) {
		panic(fmt.Sprintf("a write noted %d changed records and comparing everything finds %d (%v)\nnoted: %+v\nwhole: %+v", len(noted), len(whole), err, noted, whole))
	}
}

// liveForProof is a full copy of the live store's lists, taken before a write, and proveUntouched panics when
// a write that was not adopted left them any different. Only under checkCandidates.
func (s *Store) liveForProof() *Store { return s.candidateLocked() }

func (s *Store) proveUntouched(before *Store) {
	if !reflect.DeepEqual(s.endpoints, before.endpoints) || !reflect.DeepEqual(s.groups, before.groups) || !reflect.DeepEqual(s.services, before.services) ||
		!reflect.DeepEqual(s.aliases, before.aliases) || !reflect.DeepEqual(s.enrolledAliases, before.enrolledAliases) || s.seq != before.seq || s.generation != before.generation {
		panic("a write that was not adopted changed the live catalog")
	}
}
