package enrolledinventory

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/lantern-networks/dsse-core/blobstore"
)

type contextUpdater interface {
	UpdateContext(context.Context, func([]byte) ([]byte, error)) error
}

// SetEnabledContext preserves other entries/groups and rechecks ownership in
// the locked shared snapshot. The caller's authority is validated by storage.
func (l *Ledger) SetEnabledContext(ctx context.Context, id, tenant string, enabled bool, now string) (Entry, error) {
	l.mu.Lock()
	p, ok := l.persister.(contextUpdater)
	if !ok {
		l.mu.Unlock()
		entry, exists, err := l.setEnabledForTenant(id, tenant, enabled, now)
		if err != nil {
			return Entry{}, err
		}
		if !exists {
			return Entry{}, ErrIdentityNotFound
		}
		return entry, nil
	}
	defer l.mu.Unlock()
	if l.persistBlocked != nil {
		return Entry{}, ErrInventoryLoad
	}
	var candidate stateFile
	var entry Entry
	var absent, refused, read, later bool
	// The entry as the store held it, and its key, once it has been changed in the copy.
	var original Entry
	var changed string
	// The same change on a private copy, for a ledger kept as rows.
	onRows := func(c *Ledger) error {
		key := NormalizeIdentity(id)
		held, exists := c.entries[key]
		owner := strings.TrimSpace(tenant)
		if !exists || (owner != "" && !sameGroupTenant(strings.TrimSpace(held.TenantID), owner)) {
			return ErrIdentityNotFound
		}
		// The caller may see the device: its organization being retired is the answer before anything else,
		// as in every other form of the ledger (seventh review: a removed device answered 404 here and 409 in
		// a file).
		if e := c.notWhileBeingRetiredLocked(held.TenantID); e != nil {
			return e
		}
		if held.isTombstone() {
			return ErrIdentityNotFound
		}
		if enabled && !held.Enabled {
			// An act that admits (an_organization_being_retired.go, rule 1).
			held.Decision = newDecision()
		}
		held.Enabled, held.UpdatedAt = enabled, now
		c.entries[key], entry = held, held
		return nil
	}
	rows := func() (Entry, bool, error) {
		handled, ruleErr, err := l.mutateRowsLocked(ctx, onRows)
		if !handled {
			return Entry{}, false, nil
		}
		if ruleErr != nil {
			return Entry{}, true, ruleErr
		}
		if err != nil {
			return Entry{}, true, errors.New("enrolled inventory save was not confirmed")
		}
		return entry, true, nil
	}
	if l.rowsMode {
		if e, handled, err := rows(); handled {
			return e, err
		}
	}
	moved := false
	err := p.UpdateContext(ctx, func(raw []byte) ([]byte, error) {
		if blobstore.IsKeptAsRowsMarker(raw) {
			moved = true
			return nil, blobstore.ErrKeptAsRows
		}
		if raw == nil {
			return nil, ErrInventoryLoad
		}
		var err error
		candidate, err = decodeInventorySnapshot(raw)
		if err != nil {
			return nil, err
		}
		read = true
		if candidate.Later {
			// A later release wrote the snapshot since: what was read is held, and nothing is written.
			later = true
			return nil, ErrWrittenByALaterRelease
		}
		l.followTheStoreLocked(candidate.Entries, nil)
		key := NormalizeIdentity(id)
		var exists bool
		entry, exists = candidate.Entries[key]
		tenant = strings.TrimSpace(tenant)
		if !exists || (tenant != "" && !sameGroupTenant(strings.TrimSpace(entry.TenantID), tenant)) {
			absent = true
			return nil, ErrIdentityNotFound
		}
		if l.isBeingRetiredLocked(entry.TenantID) {
			refused = true
			return nil, ErrOrganizationBeingRetired
		}
		if entry.isTombstone() {
			absent = true
			return nil, ErrIdentityNotFound
		}
		original = entry
		if enabled && !entry.Enabled {
			// An act that admits (an_organization_being_retired.go, rule 1).
			entry.Decision = newDecision()
		}
		entry.Enabled = enabled
		entry.UpdatedAt = now
		candidate.Entries[key], changed = entry, key
		candidate.SchemaVersion = enrolledInventoryStateSchemaVersion
		return json.Marshal(candidate)
	})
	if moved {
		if _, ok := l.persister.(blobstore.RowStore); ok {
			l.rowsMode, l.rowsVersion = true, 0
			if e, handled, err := rows(); handled {
				return e, err
			}
		}
		return Entry{}, errors.New("enrolled inventory save was not confirmed")
	}
	if err != nil {
		if read {
			// The write did not happen. What was read is the latest this process knows of the store.
			if changed != "" {
				candidate.Entries[changed] = original
			}
			l.takeWhatTheStoreHeldLocked(candidate.Entries, candidate.Groups)
		}
		if later {
			l.noteWrittenLaterLocked(true)
			return Entry{}, ErrWrittenByALaterRelease
		}
		if refused {
			return Entry{}, ErrOrganizationBeingRetired
		}
		if absent {
			return Entry{}, ErrIdentityNotFound
		}
		return Entry{}, errors.New("enrolled inventory save was not confirmed")
	}
	l.entries, l.groups = candidate.Entries, candidate.Groups
	l.refuseRetiringLocked(l.entries)
	l.snapshotKnown = true
	l.generation.Add(1)
	return entry, nil
}
