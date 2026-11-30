package enrolledinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// ErrInventorySave hides storage details and does not promise that an uncertain
// commit was rolled back. Callers must reload before retrying.
var ErrInventorySave = errors.New("enrolled inventory saving could not be confirmed; reload and retry when storage and write authority are available")

// mutateShared runs existing ledger rules against a private copy of the latest
// locked row. No callbacks or identity claims may be performed by edit. The
// published ledger changes only after commit. File callers keep their contracts.
func (l *Ledger) mutateShared(ctx context.Context, edit func(*Ledger) error) (bool, error) {
	return l.mutateSharedThen(ctx, edit, nil)
}

// mutateSharedThen is mutateShared with something done as soon as the shared store has answered, under the same
// hold of this ledger's lock as the answer is taken under. What depends on whether the write happened is done
// there, so that two writes finishing one after the other leave what the later one decided: done after the
// lock was given up, the earlier one's could come last (sixth review of 2026-11-19).
func (l *Ledger) mutateSharedThen(ctx context.Context, edit func(*Ledger) error, then func(err error)) (bool, error) {
	l.mu.Lock()
	p, shared := l.persister.(contextUpdater)
	if !shared {
		l.mu.Unlock()
		return false, edit(l)
	}
	defer l.mu.Unlock()
	err := l.mutateSharedLocked(ctx, p, edit)
	if then != nil {
		then(err)
	}
	return true, err
}

// privateCopyLocked is a ledger of these entries and groups for a change to be calculated on: no store and no
// shared claimer, and the same organizations being retired, so that the operations refuse on it what they
// refuse here (an_organization_being_retired.go, rule 4).
func (l *Ledger) privateCopyLocked(entries map[string]Entry, groups map[string]Group) *Ledger {
	c := NewLedger()
	c.entries, c.groups, c.retiring, c.follows = entries, groups, l.retiring, l.follows
	return c
}

// takeWhatTheStoreHeldLocked makes what a write read from the store, under the store's lock, what is held: the
// write that followed did not happen, and what it read is still the latest this process knows
// (an_organization_being_retired.go, rule 2).
func (l *Ledger) takeWhatTheStoreHeldLocked(entries map[string]Entry, groups map[string]Group) {
	l.refuseRetiringLocked(entries)
	changed := !maps.Equal(l.entries, entries) || !maps.Equal(l.groups, groups)
	l.entries, l.groups = entries, groups
	l.snapshotKnown, l.neverWritten = true, false
	if changed {
		l.generation.Add(1)
	}
}

func (l *Ledger) mutateSharedLocked(ctx context.Context, p contextUpdater, edit func(*Ledger) error) error {
	if l.persistBlocked != nil {
		return ErrInventorySave
	}
	if handled, ruleErr, err := l.mutateRowsLocked(ctx, edit); handled {
		if ruleErr != nil {
			return ruleErr
		}
		if err != nil {
			return ErrInventorySave
		}
		return nil
	}
	var candidate *Ledger
	var ruleErr error
	// What the snapshot held when it was read under the store's lock, before the change was calculated.
	var readEntries map[string]Entry
	var readGroups map[string]Group
	moved := false
	err := p.UpdateContext(ctx, func(raw []byte) ([]byte, error) {
		if blobstore.IsKeptAsRowsMarker(raw) {
			moved = true
			return nil, blobstore.ErrKeptAsRows
		}
		var before map[string]Entry
		if raw == nil {
			if l.snapshotKnown {
				return nil, ErrInventoryLoad
			}
			candidate = l.privateCopyLocked(maps.Clone(l.entries), maps.Clone(l.groups))
			before = l.entries
		} else {
			f, err := decodeInventorySnapshot(raw)
			if err != nil {
				return nil, err
			}
			readEntries, readGroups = f.Entries, f.Groups
			if f.Later {
				// A later release wrote the snapshot since: what was read is held, and nothing is written.
				l.noteWrittenLaterLocked(true)
				ruleErr = ErrWrittenByALaterRelease
				return nil, ruleErr
			}
			// The whole of the snapshot, under the store's lock: an organization whose retirement was written
			// elsewhere, or that was decided about since, is seen here before the change is calculated.
			l.followTheStoreLocked(readEntries, nil)
			candidate = l.privateCopyLocked(maps.Clone(f.Entries), maps.Clone(f.Groups))
			before = readEntries
		}
		// The copy has no persister or shared claimer: edit is a local calculation.
		if ruleErr = edit(candidate); ruleErr != nil {
			return nil, ruleErr
		}
		if l.changesAnOrganizationBeingRetiredLocked(before, candidate.entries) {
			ruleErr = ErrOrganizationBeingRetired
			return nil, ruleErr
		}
		// What the reader would refuse is written in no form (twelfth review).
		if ruleErr = changedEntriesHold(before, candidate.entries); ruleErr != nil {
			return nil, ruleErr
		}
		return json.Marshal(stateFile{SchemaVersion: enrolledInventoryStateSchemaVersion, Entries: candidate.entries, Groups: candidate.groups})
	})
	if moved {
		// Another control plane moved the ledger to rows since this one last looked. Nothing was written; the
		// change is made there.
		if _, ok := l.persister.(blobstore.RowStore); !ok {
			return ErrInventorySave
		}
		l.rowsMode, l.rowsVersion = true, 0
		handled, ruleErr, err := l.mutateRowsLocked(ctx, edit)
		if ruleErr != nil {
			return ruleErr
		}
		if err != nil || !handled {
			return ErrInventorySave
		}
		return nil
	}
	if ruleErr != nil || err != nil {
		if readEntries != nil {
			l.takeWhatTheStoreHeldLocked(readEntries, readGroups)
		}
		if ruleErr != nil {
			return ruleErr
		}
		return ErrInventorySave
	}
	l.entries, l.groups = candidate.entries, candidate.groups
	// The candidate is what the snapshot now holds.
	l.followTheStoreLocked(l.entries, nil)
	l.refuseRetiringLocked(l.entries)
	l.snapshotKnown, l.neverWritten = true, false
	l.generation.Add(1)
	return nil
}

func ownedEntry(l *Ledger, id, tenant string) error {
	e, ok := l.EntryFor(id)
	if !ok || (strings.TrimSpace(tenant) != "" && !sameGroupTenant(e.TenantID, tenant)) {
		return ErrIdentityNotFound
	}
	return nil
}
func ownedGroup(l *Ledger, id, tenant string) (Group, error) {
	g, ok := l.GroupByID(id)
	if !ok || (strings.TrimSpace(tenant) != "" && !sameGroupTenant(g.TenantID, tenant)) {
		return Group{}, ErrIdentityNotFound
	}
	return g, nil
}

func (l *Ledger) EnrollGroupForTenantContext(ctx context.Context, id, claimant, assignTo, group, note, now string, adopt bool) (entry Entry, err error) {
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		var e error
		entry, e = c.EnrollGroupForTenant(id, claimant, assignTo, group, note, now, adopt)
		return e
	})
	if shared && err != nil {
		entry = Entry{}
	}
	return entry, err
}
func (l *Ledger) AllowReenrolmentContext(ctx context.Context, id, tenant, now string) (entry, before Entry, err error) {
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		var e error
		entry, before, e = c.AllowReenrolment(id, tenant, now)
		return e
	})
	if shared && err != nil {
		entry, before = Entry{}, Entry{}
	}
	return entry, before, err
}
func (l *Ledger) SetGroupContext(ctx context.Context, id, tenant, group, now string) (entry Entry, ok bool, err error) {
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		if e := ownedEntry(c, id, tenant); e != nil {
			return e
		}
		var e error
		entry, ok, e = c.SetGroup(id, group, now)
		if !ok && e == nil {
			return ErrIdentityNotFound
		}
		return e
	})
	if shared && err != nil {
		entry, ok = Entry{}, false
	}
	return entry, ok, err
}
func (l *Ledger) SetKindContext(ctx context.Context, id, tenant, kind, now string) (entry Entry, ok bool, err error) {
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		if e := ownedEntry(c, id, tenant); e != nil {
			return e
		}
		var e error
		entry, ok, e = c.SetKind(id, kind, now)
		return e
	})
	if shared && err != nil {
		entry, ok = Entry{}, false
	}
	return entry, ok, err
}
func (l *Ledger) RemoveCheckedContext(ctx context.Context, id, tenant, now string) (entry Entry, err error) {
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		if e := ownedEntry(c, id, tenant); e != nil {
			return e
		}
		var e error
		entry, e = c.RemoveChecked(id, now)
		return e
	})
	if shared && err != nil {
		entry = Entry{}
	}
	return entry, err
}
func (l *Ledger) RecordReportedMachineContext(ctx context.Context, id, tenant, ref, now string) error {
	_, err := l.mutateShared(ctx, func(c *Ledger) error {
		if e := ownedEntry(c, id, tenant); e != nil {
			return e
		}
		return c.RecordReportedMachine(id, ref, now)
	})
	return err
}
func (l *Ledger) CreateGroupContext(ctx context.Context, name, tenant, description, risk, now string) (group Group, err error) {
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		var e error
		group, e = c.CreateGroup(name, tenant, description, risk, now)
		return e
	})
	if shared && err != nil {
		group = Group{}
	}
	return group, err
}
func (l *Ledger) UpdateGroupContext(ctx context.Context, id, tenant string, name, description, risk *string, now string) (group Group, reassigned int, err error) {
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		if _, e := ownedGroup(c, id, tenant); e != nil {
			return e
		}
		var e error
		group, reassigned, e = c.UpdateGroup(id, name, description, risk, now)
		return e
	})
	if shared && err != nil {
		group, reassigned = Group{}, 0
	}
	return group, reassigned, err
}

var ErrGroupAssigned = errors.New("device group still has assigned devices")

func (l *Ledger) DeleteGroupContext(ctx context.Context, id, tenant string, force bool) (removed bool, group Group, err error) {
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		var e error
		group, e = ownedGroup(c, id, tenant)
		if e != nil {
			return e
		}
		if !force {
			for _, entry := range c.List() {
				if sameGroupTenant(entry.TenantID, group.TenantID) && NormalizeGroupName(entry.Group) == NormalizeGroupName(group.Name) {
					return fmt.Errorf("%w; reassign them first or use force", ErrGroupAssigned)
				}
			}
		}
		removed, e = c.DeleteGroup(id)
		return e
	})
	if shared && err != nil {
		removed = false
	}
	return removed, group, err
}

// RecordEnrolmentReportContext records an already issued identity, without taking
// another identity claim. The marker and machine binding commit together.
func (l *Ledger) RecordEnrolmentReportContext(ctx context.Context, id, tenant, group, note, machineRef, now string, made MadeUnder) (entry Entry, err error) {
	shared, err := l.mutateShared(ctx, func(c *Ledger) error {
		var e error
		entry, e = c.recordEnrolmentReport(id, tenant, group, note, machineRef, now, made)
		return e
	})
	if shared && err != nil {
		entry = Entry{}
	}
	return entry, err
}
