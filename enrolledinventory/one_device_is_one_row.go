package enrolledinventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// one_device_is_one_row.go — the shared ledger of enrolled devices kept as one row for each device.
//
// ★★★ ENROLLING ONE DEVICE WROTE EVERY DEVICE. The ledger of every organization is one stored snapshot: to
// record one enrolment the control plane read it whole, checked every entry, and wrote every entry back. With
// ten thousand devices that was measured as the cost of each enrolment growing with the fleet; the endpoint
// catalog, stored the same way, passed the time a write is given at a hundred thousand records.
//
// Kept as rows (blobstore/rows.go), a write stores the entries and groups it changed, and a control plane that
// did not make the change reads those. The rules of the ledger do not change: every mutation still runs on a
// private copy of what the store holds, under the store's lock, and is published only after the commit; every
// entry read back is checked exactly as an entry of a snapshot is.
//
// What a write still does in proportion to the fleet is in memory only: it copies the two maps and compares
// them afterwards to find what changed. Entries are small flat values; nothing is encoded, sent or stored for
// the ones that did not change.
//
// A deployment installed with this release keeps its ledger as rows from the first write
// (KeepNewLedgersAsRows). A ledger that already exists as a snapshot stays one, and a store that cannot keep
// rows — a file on one machine — is used as it always was.

const (
	rowEntry = "entry"
	rowGroup = "group"
)

type ledgerRowsMeta struct {
	SchemaVersion string `json:"schema_version"`
}

// errLedgerNotMoved is a move to rows that found the ledger already written as a snapshot.
var errLedgerNotMoved = errors.New("the enrolled inventory already exists as a snapshot")

// KeepNewLedgersAsRows makes a shared ledger nothing was ever written to be kept as rows from its first write,
// where the store can keep rows.
func (l *Ledger) KeepNewLedgersAsRows() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.newAsRows = true
}

// KeptAs says how this control plane last found the shared ledger kept: "rows", "snapshot", or "" when it is
// not shared.
func (l *Ledger) KeptAs() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, shared := l.persister.(contextUpdater); !shared {
		return ""
	}
	if l.rowsMode {
		return "rows"
	}
	return "snapshot"
}

func ledgerNeverWritten(raw []byte) bool {
	return len(raw) == 0 || string(bytes.TrimSpace(raw)) == "{}"
}

// ledgerDifference is the rows to store so that a ledger stored as before becomes after.
//
// A row is filed under the organization its record names. An entry that changes organization therefore leaves
// one row and arrives in another, and both are written: the row it left is marked removed.
func ledgerDifference(beforeEntries, afterEntries map[string]Entry, beforeGroups, afterGroups map[string]Group) ([]blobstore.RowChange, error) {
	var out []blobstore.RowChange
	for id, e := range afterEntries {
		old, held := beforeEntries[id]
		if held && old == e {
			continue
		}
		if held && old.TenantID != e.TenantID {
			out = append(out, blobstore.RowChange{Kind: rowEntry, TenantID: old.TenantID, ID: id, Deleted: true})
		}
		b, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		out = append(out, blobstore.RowChange{Kind: rowEntry, TenantID: e.TenantID, ID: id, Record: b})
	}
	for id, old := range beforeEntries {
		if _, ok := afterEntries[id]; !ok {
			out = append(out, blobstore.RowChange{Kind: rowEntry, TenantID: old.TenantID, ID: id, Deleted: true})
		}
	}
	for id, g := range afterGroups {
		old, held := beforeGroups[id]
		if held && old == g {
			continue
		}
		if held && old.TenantID != g.TenantID {
			out = append(out, blobstore.RowChange{Kind: rowGroup, TenantID: old.TenantID, ID: id, Deleted: true})
		}
		b, err := json.Marshal(g)
		if err != nil {
			return nil, err
		}
		out = append(out, blobstore.RowChange{Kind: rowGroup, TenantID: g.TenantID, ID: id, Record: b})
	}
	for id, old := range beforeGroups {
		if _, ok := afterGroups[id]; !ok {
			out = append(out, blobstore.RowChange{Kind: rowGroup, TenantID: old.TenantID, ID: id, Deleted: true})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		// The row an entry left is stored before the row it arrived in.
		return a.Deleted && !b.Deleted
	})
	return out, nil
}

// applyLedgerRows brings the two maps forward by the rows read. Every record is checked as a record of a
// snapshot is.
//
// ★ A REMOVAL NAMES THE ROW, NOT THE DEVICE. Rows are filed by organization and a device is known by its
// identity alone, so a device that changed organization is read as two rows — removed under one, present under
// the other — in whatever order the store returns them. The removal is taken only when the entry held is the
// one filed under that organization; otherwise it is the row the device already left.
//
// The rows are of the version their store names (meta) — this release's, or a later one's, which are read leaving
// out what this release does not know, and reported (later). Rows began at this release's version: an earlier
// one is not a version rows were ever written in.
func applyLedgerRows(entries map[string]Entry, groups map[string]Group, changes []blobstore.RowChange, meta []byte) (later bool, err error) {
	schema := enrolledInventoryStateSchemaVersion
	if len(bytes.TrimSpace(meta)) > 0 {
		// By its exact name: a later release's meta may hold more, and nothing of it is taken for the version.
		fields, err := inventoryObject(meta)
		if err != nil || isAbsentOrNull(fields["schema_version"]) || json.Unmarshal(fields["schema_version"], &schema) != nil {
			return false, ErrInventoryLoad
		}
	}
	return applyLedgerRowsOf(entries, groups, changes, schema)
}

// applyLedgerRowsOf is applyLedgerRows for rows of the version schema.
func applyLedgerRowsOf(entries map[string]Entry, groups map[string]Group, changes []blobstore.RowChange, schema string) (later bool, err error) {
	later, ok := schemaOf(schema)
	if !ok || schema == enrolledInventoryStateSchemaVersionV1 {
		return false, ErrInventoryLoad
	}
	for _, row := range changes {
		if row.Erase {
			for id, e := range entries {
				if e.TenantID == row.TenantID {
					delete(entries, id)
				}
			}
			for id, g := range groups {
				if g.TenantID == row.TenantID {
					delete(groups, id)
				}
			}
			continue
		}
		switch row.Kind {
		case rowEntry:
			if row.Deleted {
				if held, ok := entries[row.ID]; ok && held.TenantID == row.TenantID {
					delete(entries, row.ID)
				}
				continue
			}
			e, err := decodeEntryRow(row.ID, row.Record, schema)
			if err != nil || e.TenantID != row.TenantID {
				return false, ErrInventoryLoad
			}
			entries[row.ID] = e
		case rowGroup:
			if row.Deleted {
				if held, ok := groups[row.ID]; ok && held.TenantID == row.TenantID {
					delete(groups, row.ID)
				}
				continue
			}
			g, err := decodeGroupRow(row.ID, row.Record, later)
			if err != nil || g.TenantID != row.TenantID {
				return false, ErrInventoryLoad
			}
			groups[row.ID] = g
		default:
			if later {
				// A kind of row a later release added: left out of what is read, as a section of a later
				// snapshot is (tenth review: one such row made the whole ledger unreadable as rows, and
				// readable as a snapshot).
				continue
			}
			return false, ErrInventoryLoad
		}
	}
	return later, nil
}

func ledgerRowsMetaNow() []byte {
	b, _ := json.Marshal(ledgerRowsMeta{SchemaVersion: enrolledInventoryStateSchemaVersion})
	return b
}

// withErasures replaces, for each organization this change erased, the notes that its rows were removed by one
// instruction to forget the organization — so that no row naming it stays, not even one saying a device of it
// was removed. It is done only when nothing of that organization remains in the ledger, and it is done for an
// organization this change removed nothing of too: the rows may hold the deletion of a group removed before.
func withErasures(changes []blobstore.RowChange, c *Ledger) []blobstore.RowChange {
	if len(c.erased) == 0 {
		return changes
	}
	gone := map[string]bool{}
	for _, organization := range c.erased {
		if organization = strings.TrimSpace(organization); organization != "" {
			gone[organization] = true
		}
	}
	for _, row := range changes {
		if !row.Deleted || row.TenantID == "" {
			continue
		}
		for _, organization := range c.erased {
			if sameGroupTenant(strings.TrimSpace(row.TenantID), strings.TrimSpace(organization)) {
				gone[row.TenantID] = true
			}
		}
	}
	for _, e := range c.entries {
		delete(gone, e.TenantID)
	}
	for _, g := range c.groups {
		delete(gone, g.TenantID)
	}
	if len(gone) == 0 {
		return changes
	}
	out := changes[:0:0]
	for _, row := range changes {
		if !gone[row.TenantID] {
			out = append(out, row)
		}
	}
	organizations := make([]string, 0, len(gone))
	for organization := range gone {
		organizations = append(organizations, organization)
	}
	sort.Strings(organizations)
	for _, organization := range organizations {
		out = append(out, blobstore.RowChange{TenantID: organization, Erase: true})
	}
	return out
}

func (l *Ledger) leaveRowsLocked() { l.rowsMode, l.rowsVersion = false, 0 }

// catchUpRowsLocked reads what changed since the version held and takes it.
func (l *Ledger) catchUpRowsLocked(rs blobstore.RowStore) error {
	changes, meta, version, whole, err := rs.ReadRows(context.Background(), l.rowsVersion)
	if err != nil {
		return err
	}
	entries, groups := map[string]Entry{}, map[string]Group{}
	if !whole {
		entries, groups = maps.Clone(l.entries), maps.Clone(l.groups)
	}
	later, err := applyLedgerRows(entries, groups, changes, meta)
	if err != nil {
		return err
	}
	l.noteWrittenLaterLocked(later)
	// What the store holds of every device a whole read brings, and of each device a reading of what changed
	// names (an_organization_being_retired.go, rule 4).
	if whole {
		l.followTheStoreLocked(entries, nil)
	} else {
		l.followTheStoreLocked(entries, touchedBy(changes, l.entries))
	}
	l.refuseRetiringLocked(entries)
	changed := !maps.Equal(l.entries, entries) || !maps.Equal(l.groups, groups)
	l.entries, l.groups = entries, groups
	l.rowsMode, l.rowsVersion, l.snapshotKnown, l.neverWritten = true, version, true, false
	if changed {
		l.generation.Add(1)
	}
	return nil
}

// reloadRowsLocked is ReloadFromStore while rows are the ledger. handled is false when they no longer are.
func (l *Ledger) reloadRowsLocked(rs blobstore.RowStore) (handled bool, err error) {
	rows, version, err := rs.RowsVersion(context.Background())
	if err != nil {
		return true, ErrInventoryLoad
	}
	if !rows {
		l.leaveRowsLocked()
		return false, nil
	}
	if version == l.rowsVersion && l.rowsVersion != 0 {
		return true, nil
	}
	if err := l.catchUpRowsLocked(rs); err != nil {
		if errors.Is(err, blobstore.ErrNotKeptAsRows) {
			l.leaveRowsLocked()
			return false, nil
		}
		return true, ErrInventoryLoad
	}
	return true, nil
}

// notEmptyWhileRowsHoldDevices refuses to take a snapshot never written for an empty ledger when the store
// holds devices as rows beside it: a snapshot lost with the only copy next to it. Read as empty, every device
// of the fleet would look unenrolled to a control plane that issues certificates.
func (l *Ledger) notEmptyWhileRowsHoldDevices() error {
	held, ok := l.persister.(interface {
		RecordsKeptAsRows(context.Context) (int, error)
	})
	if !ok {
		return nil
	}
	records, err := held.RecordsKeptAsRows(context.Background())
	if err != nil {
		return ErrInventoryLoad
	}
	if records > 0 {
		return fmt.Errorf("%w: the snapshot is missing or empty and %d records are held as rows beside it", ErrInventoryLoad, records)
	}
	return nil
}

// beginAsRowsLocked moves a ledger never written to rows before its first write. What becomes the rows is what
// this process holds — the entries seeded from its configuration — exactly as the first write of a snapshot
// would have stored them. A ledger found written since is left as it is kept; any other refusal is the write's.
func (l *Ledger) beginAsRowsLocked(ctx context.Context) error {
	rs, ok := l.persister.(blobstore.RowStore)
	if !ok || !l.newAsRows || !l.neverWritten || l.rowsMode || l.persistBlocked != nil {
		return nil
	}
	err := rs.MoveToRows(ctx, func(snapshot []byte) ([]blobstore.RowChange, []byte, error) {
		if !ledgerNeverWritten(snapshot) {
			return nil, nil, errLedgerNotMoved
		}
		rows, err := ledgerDifference(nil, l.entries, nil, l.groups)
		return rows, ledgerRowsMetaNow(), err
	})
	if err != nil {
		if errors.Is(err, errLedgerNotMoved) {
			// Written as a snapshot since this process looked: it stays so, and the write goes there.
			l.neverWritten = false
			return nil
		}
		// Any other refusal is the write's (see the catalog's beginAsRowsLocked).
		return err
	}
	l.neverWritten, l.rowsMode, l.rowsVersion = false, true, 0
	return nil
}

// mutateRowsLocked makes one change in a ledger kept as rows. handled is false when it is not kept so; nothing
// has been done then. ruleErr is what edit refused with; err is a write that could not be confirmed.
func (l *Ledger) mutateRowsLocked(ctx context.Context, edit func(*Ledger) error) (handled bool, ruleErr, err error) {
	if l.writtenLater && l.rowsMode {
		return true, ErrWrittenByALaterRelease, nil
	}
	if err := l.beginAsRowsLocked(ctx); err != nil {
		return true, nil, err
	}
	rs, ok := l.persister.(blobstore.RowStore)
	if !ok || !l.rowsMode {
		return false, nil, nil
	}
	var candidate *Ledger
	// What the rows held, and at which version, when they were read under the store's lock — where they were
	// read at all, and what is held was not already that.
	var readEntries map[string]Entry
	var readGroups map[string]Group
	var readVersion int64
	version, uerr := rs.UpdateRows(ctx, func(stored int64, read func(int64) ([]blobstore.RowChange, []byte, bool, error)) ([]blobstore.RowChange, []byte, error) {
		entries, groups := l.entries, l.groups
		// While an organization is being retired, what is held shows its devices as retired and is not what the
		// store holds: the write starts from the store (an_organization_being_retired.go, rule 2).
		fromTheStore := l.rowsUnconfirmed || len(l.retiring) > 0
		if stored != l.rowsVersion || l.rowsVersion == 0 || fromTheStore {
			// Another control plane wrote, or nothing is held yet, or what is held carries a change that was
			// never confirmed written. The store is locked: what is read now is what this write changes. In
			// the last case the base is the whole of the rows: the held copy is not what they hold.
			since := l.rowsVersion
			if fromTheStore {
				since = 0
			}
			changes, meta, whole, err := read(since)
			if err != nil {
				return nil, nil, err
			}
			if whole || since == 0 {
				entries, groups = map[string]Entry{}, map[string]Group{}
			} else {
				entries, groups = maps.Clone(entries), maps.Clone(l.groups)
			}
			later, err := applyLedgerRows(entries, groups, changes, meta)
			if err != nil {
				return nil, nil, err
			}
			readEntries, readGroups, readVersion = entries, groups, stored
			if later {
				// A later release wrote the rows since: what was read is held, and nothing is written.
				l.noteWrittenLaterLocked(true)
				ruleErr = ErrWrittenByALaterRelease
				return nil, nil, ruleErr
			}
			if whole || since == 0 {
				// The whole of the rows, under their lock: an organization whose retirement was written
				// elsewhere, or that was decided about since, is seen here before the change is calculated.
				l.followTheStoreLocked(entries, nil)
			}
		}
		// The copy has no persister and no shared claimer: edit is a local calculation.
		candidate = l.privateCopyLocked(maps.Clone(entries), maps.Clone(groups))
		if ruleErr = edit(candidate); ruleErr != nil {
			return nil, nil, ruleErr
		}
		if l.changesAnOrganizationBeingRetiredLocked(entries, candidate.entries) {
			ruleErr = ErrOrganizationBeingRetired
			return nil, nil, ruleErr
		}
		// What the reader would refuse is written in no form (twelfth review).
		if ruleErr = changedEntriesHold(entries, candidate.entries); ruleErr != nil {
			return nil, nil, ruleErr
		}
		changes, err := ledgerDifference(entries, candidate.entries, groups, candidate.groups)
		if err != nil {
			return nil, nil, err
		}
		return withErasures(changes, candidate), ledgerRowsMetaNow(), nil
	})
	if candidate == nil && errors.Is(uerr, blobstore.ErrNotKeptAsRows) {
		l.leaveRowsLocked()
		return false, nil, nil
	}
	if ruleErr != nil || uerr != nil {
		// The write did not happen. What it read is still the latest this process knows of the rows, and
		// becomes what is held (an_organization_being_retired.go, rule 2).
		if readEntries != nil {
			l.takeWhatTheStoreHeldLocked(readEntries, readGroups)
			l.rowsVersion, l.rowsUnconfirmed = readVersion, false
		}
		if ruleErr != nil {
			return true, ruleErr, nil
		}
		return true, nil, uerr
	}
	l.entries, l.groups = candidate.entries, candidate.groups
	l.rowsVersion, l.snapshotKnown, l.rowsUnconfirmed = version, true, false
	// The candidate is what the rows now hold.
	l.followTheStoreLocked(l.entries, nil)
	l.refuseRetiringLocked(l.entries)
	l.generation.Add(1)
	return true, nil, nil
}

// saveRowsLocked is the save of what this process holds, for the callers that change the ledger in place and
// then store it. It makes the rows equal to what is held, as their save of a snapshot made the snapshot equal
// to it: what the store holds is read under its lock, and the difference is written.
func (l *Ledger) saveRowsLocked() (handled bool, err error) {
	if err := l.beginAsRowsLocked(context.Background()); err != nil {
		return true, err
	}
	rs, ok := l.persister.(blobstore.RowStore)
	if !ok || !l.rowsMode {
		return false, nil
	}
	read := false
	version, uerr := rs.UpdateRows(context.Background(), func(_ int64, readRows func(int64) ([]blobstore.RowChange, []byte, bool, error)) ([]blobstore.RowChange, []byte, error) {
		changes, meta, _, err := readRows(0)
		if err != nil {
			return nil, nil, err
		}
		read = true
		entries, groups := map[string]Entry{}, map[string]Group{}
		later, err := applyLedgerRows(entries, groups, changes, meta)
		if err != nil {
			// Rows that do not check, read under their lock: nothing is written over them.
			return nil, nil, nothingWritten(err)
		}
		if later {
			l.noteWrittenLaterLocked(true)
			return nil, nil, ErrWrittenByALaterRelease
		}
		out, err := ledgerDifference(entries, l.entries, groups, l.groups)
		return withErasures(out, l), ledgerRowsMetaNow(), err
	})
	if !read && errors.Is(uerr, blobstore.ErrNotKeptAsRows) {
		l.leaveRowsLocked()
		return false, nil
	}
	if uerr != nil {
		// What is held was changed in place and is not what the rows hold.
		l.rowsUnconfirmed = true
		return true, uerr
	}
	// What is held, restrictions included, is what the rows now hold.
	l.rowsVersion, l.snapshotKnown, l.rowsUnconfirmed = version, true, false
	return true, nil
}

// populationFromRows is the devices of a ledger read whole as rows, removed ones left out.
func populationFromRows(changes []blobstore.RowChange, meta []byte) ([]Entry, error) {
	entries, groups := map[string]Entry{}, map[string]Group{}
	if _, err := applyLedgerRows(entries, groups, changes, meta); err != nil {
		return nil, fmt.Errorf("read PKI population: %w", err)
	}
	out := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		if !entry.isTombstone() {
			out = append(out, entry)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identity < out[j].Identity })
	return out, nil
}

// DecodePKIPopulationRows is DecodePKIPopulation for a ledger kept as rows: every row of it, read whole inside
// a PKI transaction.
func DecodePKIPopulationRows(rows []blobstore.RowChange, meta []byte) ([]Entry, error) {
	return populationFromRows(rows, meta)
}
