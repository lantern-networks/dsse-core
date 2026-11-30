package enrolledinventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// a_change_is_recorded_after_the_snapshot.go — a ledger kept in a file records what changed, not every device.
//
// The machine at the door keeps its own copy of the ledger in one file, and recorded each enrolment by encoding
// and writing all of it under the lock every admission decision takes (blobstore/
// one_file_holds_a_snapshot_and_its_changes.go has the measurement, and why the changes are in the same file as
// the snapshot). Where the file store can record a change, the ledger hands it the entries and groups that
// differ from what the store holds — the same rows a ledger kept in the database stores — and writes the whole
// only when enough changes stand after the snapshot.
//
// What the store holds is remembered as a second pair of maps, so that "what differs" is a comparison in memory
// and never a reading of the file. A save that changes nothing writes nothing.
//
// ★ WHAT IS HELD IS WHAT COUNTS, AND AFTER ANY SAVE THAT FAILED THE WHOLE IS WRITTEN. A save that fails may
// still have reached the disk — a file replaced whose directory could not be flushed, a line whose flush
// reported an error — and the caller, told it failed, puts what is held back as it was. What the store holds
// is then not known here, so it is forgotten (persistCheckedLocked), and the next save writes the whole from
// what is held: the store is made to say what this process says, as every save did before changes were
// recorded one at a time. Nothing is read back from the file to repair what is held. An Edge's ledger is what
// the control plane last sent it, whether or not its disk could be written; a file read back over it would be
// an earlier one.

const (
	// The file is written whole when this many changes, or this many bytes of them, stand after the snapshot. Both bound
	// what a start has to read back; neither is a limit on what the ledger holds.
	ledgerChangesBeforeWhole     = 4096
	ledgerChangeBytesBeforeWhole = 8 << 20
	// A difference of more rows than this is a replacement of the ledger, and the file is the record of that.
	ledgerRowsInOneChangeAtMost = 2048
	ledgerChangeRecordFormat    = "enrolled_inventory_change.v1"
)

type ledgerChange struct {
	Format string `json:"format"`
	// SchemaVersion is the version of the entries in Rows, as a snapshot names its own: a later release's change
	// is read leaving out what this release does not know (schemaOf). Absent, it is this release's.
	SchemaVersion string                `json:"schema_version,omitempty"`
	Rows          []blobstore.RowChange `json:"rows"`
}

// applyLedgerChanges replays the changes recorded after the snapshot onto it, and reports whether any of them is a
// later release's.
func applyLedgerChanges(entries map[string]Entry, groups map[string]Group, changes [][]byte) (later bool, err error) {
	for _, raw := range changes {
		c, err := decodeLedgerChange(raw)
		if err != nil {
			return false, err
		}
		changeLater, err := applyLedgerRowsOf(entries, groups, c.Rows, c.SchemaVersion)
		if err != nil {
			return false, err
		}
		later = later || changeLater
	}
	return later, nil
}

// decodeLedgerChange reads one recorded change by the exact names of what it holds, as a stored entry is read
// (snapshot.go, inventoryRow): a change of a later version may hold more, which is left out; one of a version this
// release knows holds nothing else.
func decodeLedgerChange(raw []byte) (ledgerChange, error) {
	invalid := func() (ledgerChange, error) { return ledgerChange{}, ErrInventoryLoad }
	fields, err := inventoryObject(raw)
	if err != nil {
		return invalid()
	}
	c := ledgerChange{SchemaVersion: enrolledInventoryStateSchemaVersion}
	if fields["format"] == nil || json.Unmarshal(fields["format"], &c.Format) != nil || c.Format != ledgerChangeRecordFormat {
		return invalid()
	}
	// Absent, it is this release's; null is not a version (eleventh review: it was read as this release's).
	if v := fields["schema_version"]; v != nil && (isAbsentOrNull(v) || json.Unmarshal(v, &c.SchemaVersion) != nil) {
		return invalid()
	}
	later, ok := schemaOf(c.SchemaVersion)
	if !ok {
		return invalid()
	}
	for key := range fields {
		if key != "format" && key != "schema_version" && key != "rows" && !later {
			return invalid()
		}
	}
	var rows []json.RawMessage
	if isAbsentOrNull(fields["rows"]) || json.Unmarshal(fields["rows"], &rows) != nil {
		return invalid()
	}
	for _, r := range rows {
		rowFields, err := inventoryObject(r)
		if err != nil {
			return invalid()
		}
		known := make(map[string]json.RawMessage, len(rowFields))
		for key, value := range rowFields {
			switch key {
			case "Kind", "TenantID", "ID", "Record", "Deleted", "Erase":
				known[key] = value
			default:
				if !later {
					return invalid()
				}
			}
		}
		var row blobstore.RowChange
		exact, err := json.Marshal(known)
		if err != nil || json.Unmarshal(exact, &row) != nil {
			return invalid()
		}
		c.Rows = append(c.Rows, row)
	}
	return c, nil
}

// keptWithChangesLocked reports whether the ledger is kept in a store that records changes after its snapshot.
func (l *Ledger) keptWithChangesLocked() bool {
	_, ok := l.persister.(blobstore.ChangeJournal)
	return ok
}

// fileMayStillNameLocked reports whether a ledger kept in a file that records changes after its snapshot may
// still hold anything of an organization of which nothing is held here: unless this process knows what the file
// holds — read or written by it, and no save failed since — and nothing stands after its snapshot.
func (l *Ledger) fileMayStillNameLocked() bool {
	journal, ok := l.persister.(blobstore.ChangeJournal)
	if !ok {
		return false
	}
	if l.storedEntries == nil || !l.snapshotKnown {
		return true
	}
	// What this process knows the file holds is what it holds — a save that did not fail made them the same, and
	// nothing of the organization is held — except what stands after the snapshot: records of changes, or the
	// beginning of one whose write did not finish.
	if _, after := journal.ChangesRecorded(); after > 0 {
		return true
	}
	// ★ AND IF NOBODY ELSE HAS WRITTEN IT SINCE (eleventh review). Another writer — a later release among them —
	// may have put the organization in the file since this process read it, where this process does not look.
	// The file is written whole then, which a file written by another is refused.
	if still, ok := l.persister.(interface{ StillAsRead() error }); ok && still.StillAsRead() != nil {
		return true
	}
	return false
}

// rememberStoredLocked notes that the store now holds exactly what this process holds.
func (l *Ledger) rememberStoredLocked() {
	if _, ok := l.persister.(blobstore.ChangeJournal); !ok {
		l.storedEntries, l.storedGroups = nil, nil
		return
	}
	l.storedEntries, l.storedGroups = maps.Clone(l.entries), maps.Clone(l.groups)
}

// recordChangeLocked records what differs from the store as one change after its snapshot. handled is false when
// the whole has to be written instead: nothing is known of what the store holds, the difference is large, or
// enough changes already stand there.
func (l *Ledger) recordChangeLocked() (handled bool, err error) {
	journal, ok := l.persister.(blobstore.ChangeJournal)
	if !ok || l.storedEntries == nil || !l.snapshotKnown {
		return false, nil
	}
	if len(l.erased) > 0 {
		// ★ AN ERASURE IS WRITTEN WHOLE (seventh review). Recorded as one more change, it left the organization's
		// devices — their notes, their names — in the snapshot and the changes before it, in the file every
		// backup copies. The whole holds only what is held.
		return false, nil
	}
	rows, err := ledgerDifference(l.storedEntries, l.entries, l.storedGroups, l.groups)
	if err != nil {
		return false, nil
	}
	if len(rows) == 0 {
		return true, nil
	}
	if count, size := journal.ChangesRecorded(); len(rows) > ledgerRowsInOneChangeAtMost || count >= ledgerChangesBeforeWhole || size >= ledgerChangeBytesBeforeWhole {
		return false, nil
	}
	raw, err := json.Marshal(ledgerChange{Format: ledgerChangeRecordFormat, SchemaVersion: enrolledInventoryStateSchemaVersion, Rows: rows})
	if err != nil {
		return false, nil
	}
	if err := journal.AppendChange(raw); err != nil {
		if errors.Is(err, blobstore.ErrConcurrentWriter) {
			return true, err
		}
		if !errors.Is(err, blobstore.ErrWriteNotCommitted) {
			// The record may stand, in part or whole. A whole written now and refused before writing would be
			// answered as nothing written, and the change taken back while the record of it stands (twelfth
			// review); the failure is said as it is, and the next save writes the whole.
			return true, err
		}
		// Anything else: the file written whole is still a complete record.
		log.Printf("enrolled_inventory persist: the change was not recorded as one line (%v); writing the whole", err)
		return false, nil
	}
	for _, row := range rows {
		switch row.Kind {
		case rowEntry:
			if held, ok := l.entries[row.ID]; ok {
				l.storedEntries[row.ID] = held
			} else {
				delete(l.storedEntries, row.ID)
			}
		case rowGroup:
			if held, ok := l.groups[row.ID]; ok {
				l.storedGroups[row.ID] = held
			} else {
				delete(l.storedGroups, row.ID)
			}
		}
	}
	return true, nil
}

// SnapshotOfFile returns, for the bytes of a ledger's file, the whole ledger as one snapshot: the snapshot in the
// file with every change recorded after it applied. A ledger as earlier releases wrote it — the snapshot alone —
// is returned as it is, and nothing is returned for no bytes. Anything else is not a ledger and is refused.
//
// ★ THE FILE IS READ BY MORE THAN THE LEDGER. A start seeds its static list from it, and a move to a shared
// database carries it across; both read it as one snapshot, which it was. Since changes are recorded after the
// snapshot, the snapshot alone is an earlier ledger — one in which a device disabled since is still enabled.
//
// ★ AND NOT EVERY FILE IS A LEDGER (seventh review). Bytes that did not begin as this form were handed back as
// "an earlier release's ledger" whatever they were; a file whose first line was damaged was carried into the
// shared database by a move, which then held something no control plane could read, and kept it after the file
// was restored. Bytes in neither form are refused here, before anyone stores them.
//
// A ledger a later release wrote is read too, leaving out what this release does not know: for the list a start
// seeds from, which takes nothing else. ReadLedgerFile, which carries the ledger into a shared database, refuses it.
func SnapshotOfFile(raw []byte) ([]byte, error) {
	out, _, err := snapshotOfFile(raw)
	return out, err
}

// snapshotOfFile is SnapshotOfFile, reporting whether what it read is a later release's.
func snapshotOfFile(raw []byte) ([]byte, bool, error) {
	if len(raw) == 0 {
		return raw, false, nil
	}
	snapshot, changes, inThisForm, err := blobstore.ReadSnapshotAndChanges(raw)
	if err != nil {
		return nil, false, err
	}
	if !inThisForm {
		f, err := decodeInventorySnapshot(raw)
		if err != nil {
			return nil, false, fmt.Errorf("%w: the file is neither a ledger with its changes nor a ledger as earlier releases wrote it", ErrInventoryLoad)
		}
		return raw, f.Later, nil
	}
	f, err := decodeInventorySnapshot(snapshot)
	if err != nil {
		return nil, false, err
	}
	changesLater, err := applyLedgerChanges(f.Entries, f.Groups, changes)
	if err != nil {
		return nil, false, err
	}
	later := f.Later || changesLater
	if !f.Later {
		// One snapshot of what was read, in this release's version — or, read from a later one, still named so.
		f.SchemaVersion = enrolledInventoryStateSchemaVersion
	}
	out, err := json.Marshal(f)
	return out, later, err
}

// ReadLedgerFile reads a ledger's file, by its path, as SnapshotOfFile returns it: between two of its writes —
// under the lock every writer of the file takes — so that a change whose write failed and was taken back is
// never read in the moment it stood there (seventh review: a move to a shared database read one, and the
// database kept it). Every reader of the file that is not its ledger reads it here.
//
// A ledger a later release wrote is refused: carried across as this release reads it, the shared database would
// hold it without what this release does not know.
func ReadLedgerFile(path string) ([]byte, error) {
	raw, err := blobstore.ReadFileBetweenWrites(path)
	if err != nil {
		return nil, err
	}
	out, later, err := snapshotOfFile(raw)
	if err != nil {
		return nil, err
	}
	if later {
		return nil, fmt.Errorf("%q: %w", path, ErrWrittenByALaterRelease)
	}
	return out, nil
}
