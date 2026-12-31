package enrolledinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"reflect"
	"strings"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// Durable persistence for the Enrolled Inventory ledger (W7). The admin runtime changes (enroll / disable /
// remove) were in-memory only — lost on an Edge restart, leaving only the static seed file. They now persist
// to a durable store: on boot the durable state is AUTHORITATIVE (it overlays the static seed), so a Console
// enroll/disable/remove survives a restart and a device admitted/revoked at runtime stays that way. With a
// shared (Postgres) persister it also survives a CP failover.

type stateFile struct {
	SchemaVersion string           `json:"schema_version"`
	Entries       map[string]Entry `json:"entries"`
	// Groups: the first-class device-group registry (key = group id). Optional/omitempty so an old snapshot
	// (no groups key) loads cleanly into an empty registry — backward compatible.
	Groups map[string]Group `json:"groups,omitempty"`
	// Later is set on a snapshot read that a later release wrote (schemaOf). It is not stored.
	Later bool `json:"-"`
}

// enrolledInventoryStateSchemaVersion is bumped when a load has to DO something rather than just parse.
//
// ★ v2 EXISTS SO "MIGRATED" IS ANSWERABLE (2026-08-12, twenty-first review). v1 files predate
// Entry.DeviceEnrolledAt, and an absent marker there means "written before the field existed", not "no device
// has enrolled" — reading it as the latter hands every existing identity in the fleet one free enrolment to
// whoever holds a credential for its tenant. The two states are indistinguishable in the DATA, so the version
// is what distinguishes them, and without it a migration cannot tell whether it has already run.
//
// v3 (0.5.1) added the key of an enrolment's certificate; v4 (0.5.2) the OS decided for a registration and that a
// service was a device (Entry.ReportedOS, Entry.ServiceWasADevice); v5 (0.6.0) the Site an identity was enrolled as
// a Connector of and when it was last permitted to enrol again (Entry.ConnectorSite, Entry.ReenrolmentAllowedAt).
// A field added is a new version (snapshot.go).
const enrolledInventoryStateSchemaVersion = "enrolled_inventory_state.v5"

// enrolledInventoryStateSchemaVersionV1 is the version that predates the device-enrolment marker.
const enrolledInventoryStateSchemaVersionV1 = "enrolled_inventory_state.v1"

// migratedDeviceEnrolmentSentinel marks an identity that a v1 store carried. It is not a real timestamp
// because none was recorded; it says "assume enrolled" and is deliberately readable as what it is.
const migratedDeviceEnrolmentSentinel = "migrated:assumed-enrolled"

// seededDeviceEnrolmentSentinel is the same statement for an identity that arrived from the STATIC admission
// list rather than from a durable store. Distinct so the record says which route it came in by.
const seededDeviceEnrolmentSentinel = "seeded:assumed-enrolled"

// SetStatePath keeps the ledger in the file at path, in the form the Edge keeps its own: a snapshot and the
// changes recorded after it (blobstore.SnapshotAndChangesFile). A file an earlier release wrote is read, and
// takes this form at the first save. Call once at boot, AFTER SeedFromStatic: what the file holds is then
// authoritative over the seed.
//
// What it cannot read is not reported here: the ledger keeps what it held and writes nothing to the file until
// it has read it. A caller that needs to know uses SetPersisterChecked(blobstore.NewSnapshotAndChangesFile(path)).
//
// ★ SEVENTH REVIEW: this kept the file as one JSON document, which the Edge stopped doing. Pointed at the
// Edge's file it read nothing, said nothing, and left the seed in force — a device disabled since admitted, and
// one enrolled since not known.
func (l *Ledger) SetStatePath(path string) {
	if l == nil {
		return
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	l.SetPersister(blobstore.NewSnapshotAndChangesFile(path))
}

// SetPersister enables durable persistence via any Persister (file or shared Postgres) and loads existing state
// (authoritative over the static seed already applied).
func (l *Ledger) SetPersister(p blobstore.Persister) {
	_ = l.SetPersisterChecked(p)
}

// SetPersisterChecked is SetPersister with the load failure RETURNED.
//
// ★ AN UNREADABLE LEDGER MUST NOT BE READ AS AN EMPTY ONE (2026-08-13, twenty-sixth review). loadLocked logs
// a read or parse failure and carries on with whatever is in memory — which is the static seed, or nothing.
// For an Edge that ISSUES certificates that is the worst possible reading: every identity in the fleet looks
// unenrolled, and the node is about to claim them and start handing out certificates in their names. A
// caller that is about to issue needs to be able to refuse.
func (l *Ledger) SetPersisterChecked(p blobstore.Persister) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.persister = p
	if p == nil {
		return nil
	}
	if err := l.loadLocked(); err != nil {
		// ★ A STORE THIS PROCESS COULD NOT READ MUST NOT BE OVERWRITTEN BY IT (2026-08-13, twenty-seventh
		// review). The persister is attached by the line above, so the next admin change or bundle merge would
		// Save the whole ledger — seed only — over a durable file whose contents were merely unreadable a
		// moment ago, and every enrolment marker and device group in it would be gone. The SingleWriter guard
		// cannot help: it arms on a successful Load, and there was not one, so its changed-underneath check is
		// skipped and the overwrite is unconditional and silent.
		//
		// So writes are latched off until somebody has actually read the file. An Edge that only enforces
		// keeps running on the static seed and the control plane's next bundle, which is what it is for.
		l.persistBlocked = err
		return err
	}
	l.persistBlocked = nil
	return nil
}

func (l *Ledger) loadLocked() error {
	if l.persister == nil {
		return nil
	}
	rs, canKeepRows := l.persister.(blobstore.RowStore)
	if l.rowsMode && canKeepRows {
		if handled, err := l.reloadRowsLocked(rs); handled {
			return err
		}
	}
	var data []byte
	var changes [][]byte
	var err error
	if journal, ok := l.persister.(blobstore.ChangeJournal); ok {
		data, changes, err = journal.LoadWithChanges()
	} else {
		data, err = l.persister.Load()
	}
	l.storedEntries, l.storedGroups = nil, nil
	if err != nil {
		// The error returned says nothing of the backend (snapshot.go). The store's own error names the file and
		// what is wrong with it, which an operator restoring the ledger needs; it goes to the log here
		// (re-review of 2026-11-19: it was dropped).
		log.Printf("enrolled_inventory: the store could not be read: %v", err)
		return ErrInventoryLoad
	}
	if blobstore.IsKeptAsRowsMarker(data) {
		// The ledger is kept as one row for each device (one_device_is_one_row.go).
		if !canKeepRows {
			return ErrInventoryLoad
		}
		l.rowsVersion = 0
		if err := l.catchUpRowsLocked(rs); err != nil {
			return ErrInventoryLoad
		}
		return nil
	}
	l.leaveRowsLocked()
	if ledgerNeverWritten(data) {
		if err := l.notEmptyWhileRowsHoldDevices(); err != nil {
			return err
		}
	}
	if len(data) == 0 {
		if l.snapshotKnown || l.persistBlocked != nil {
			return ErrInventoryLoad
		}
		l.neverWritten = true
		return nil // first boot retains the static seed
	}
	f, err := decodeInventorySnapshot(data)
	if err != nil {
		return err
	}
	// The changes recorded after the snapshot, in order.
	changesLater, err := applyLedgerChanges(f.Entries, f.Groups, changes)
	if err != nil {
		return err
	}
	l.noteWrittenLaterLocked(f.Later || changesLater)
	// What was read is the store's, and is remembered as the store's before the devices of an organization being
	// retired are shown as retired: the next save writes what differs from the store, and that is such a
	// difference.
	held, heldGroups := l.entries, l.groups
	l.entries, l.groups = f.Entries, f.Groups
	l.snapshotKnown, l.neverWritten = true, false
	l.rememberStoredLocked()
	l.followTheStoreLocked(l.entries, nil)
	l.refuseRetiringLocked(l.entries)
	changed := !reflect.DeepEqual(held, l.entries) || !reflect.DeepEqual(heldGroups, l.groups)
	if changed {
		l.generation.Add(1)
	}
	return nil
}

// noteWrittenLaterLocked records whether the store, as just read, holds what a later release wrote, and says so
// in the log when that changes.
func (l *Ledger) noteWrittenLaterLocked(later bool) {
	if later && !l.writtenLater {
		log.Printf("enrolled_inventory: the store holds what a later release wrote; this release reads it, leaving " +
			"out what it does not know, and changes nothing in it — every change to devices here is refused until " +
			"this machine runs that release")
	}
	l.writtenLater = later
}

// persistLocked atomically writes the current ledger to the durable store. Caller holds l.mu. Best-effort:
// write errors are logged, never fail the admin op. No-op when persistence is disabled.
//
// ★ persistCheckedLocked IS THE ONE TO USE WHERE THE WRITE IS THE SECURITY DECISION (2026-08-12, twenty-first
// review). "Best-effort, logged, never fails the op" is right for an admin edit and wrong for the record that
// a device has enrolled: a failure there returns a certificate and forgets that it did.
// ★ WHAT STILL USES IT, AND WHY (2026-08-13, thirty-first review #8). The security-bearing mutators no longer
// do: CreateGroup, UpdateGroup, DeleteGroup, SetGroup (the WAVE GROUP — which ring a device updates in) and the
// enrol path all return the error now, because each of them answers an administrator who is entitled to know
// whether the change lasted.
//
// The two that remain are ReplaceAll and ReplaceAllGroups, and the argument for them is different rather than
// weaker: they are the bulk apply of a control-plane-authored set, re-driven by the next pull. A lost write
// there is re-applied minutes later by the same mechanism that produced it, so failing the call would report an
// outage that does not exist. That is the whole distinction this seam was supposed to encode — and it is
// recorded here rather than left to be rediscovered, because the seam's previous justification covered
// everything and was wrong about most of it.
func (l *Ledger) persistLocked() { _ = l.persistCheckedLocked() }

// persistCheckedLocked is persistLocked with the error returned instead of only logged.
func (l *Ledger) persistCheckedLocked() error {
	if l == nil || l.persister == nil {
		return nil
	}
	// An ordinary change made in place to an organization being retired is not saved: the device is shown as
	// retired again and the caller is told why (an_organization_being_retired.go, rule 3).
	if l.holdsAnAdmissibleDeviceBeingRetiredLocked() {
		l.refuseRetiringLocked(l.entries)
		return ErrOrganizationBeingRetired
	}
	err := l.persistHeldLocked()
	if err != nil {
		// A save that failed may still have reached the store. What it holds is not known here any more, so
		// the next save writes the whole from what is held (a_change_is_recorded_after_the_snapshot.go).
		l.storedEntries, l.storedGroups = nil, nil
		return err
	}
	// What is held — the devices kept by a retirement shown as retired — is what the store now holds: such a
	// retirement is written.
	l.followTheStoreLocked(l.entries, nil)
	return nil
}

func (l *Ledger) persistHeldLocked() error {
	// The organizations noted as erased are for this save, whichever form it takes, and whether or not it is
	// made (tenth review: a refused save kept them, and every erasure delivered again added the organization).
	defer func() { l.erased = nil }()
	if l.persistBlocked != nil {
		return nothingWritten(fmt.Errorf("this process never read the enrolled inventory (%w), so it will not overwrite it: "+
			"the file holds enrolment markers and device groups this process cannot see", l.persistBlocked))
	}
	if l.writtenLater {
		return ErrWrittenByALaterRelease
	}
	// What the reader would refuse is written in no form (twelfth review).
	if err := changedEntriesHold(l.storedEntries, l.entries); err != nil {
		return nothingWritten(err)
	}
	// A ledger kept as rows is saved as the rows that differ from what is held.
	if handled, err := l.saveRowsLocked(); handled {
		if err != nil {
			log.Printf("enrolled_inventory persist: save failed: %v", err)
		}
		return err
	}
	// A ledger kept in a file records what changed as one line after its snapshot, where the store can.
	if handled, err := l.recordChangeLocked(); handled {
		if err != nil {
			log.Printf("enrolled_inventory persist: save failed: %v", err)
		}
		return err
	}
	data, err := json.Marshal(stateFile{SchemaVersion: enrolledInventoryStateSchemaVersion, Entries: l.entries, Groups: l.groups})
	if err != nil {
		log.Printf("enrolled_inventory persist: marshal failed: %v", err)
		return err
	}
	if err := l.saveWholeLocked(data); err != nil {
		// A completed synced in-place write is not a failure; an unconfirmed flush
		// is still rejected even when it carries that compatibility warning. Reporting a completed write
		// as failed would tell an operator their
		// change was lost when it was written; saying nothing would hide that an interrupted write could
		// truncate it. Both are worth exactly one accurate sentence.
		if errors.Is(err, blobstore.ErrSavedWithoutAtomicity) && !errors.Is(err, blobstore.ErrDurabilityUnconfirmed) {
			log.Printf("enrolled_inventory persist: saved, but NOT atomically — %v", err)
			l.snapshotKnown = true
			l.rememberStoredLocked()
			return nil
		}
		if errors.Is(err, blobstore.ErrKeptAsRows) {
			// Another control plane moved the ledger to rows since this one last looked.
			if _, ok := l.persister.(blobstore.RowStore); ok {
				l.rowsMode, l.rowsVersion = true, 0
				if handled, rerr := l.saveRowsLocked(); handled {
					return rerr
				}
			}
		}
		log.Printf("enrolled_inventory persist: save failed: %v", err)
		return err
	}
	l.snapshotKnown, l.neverWritten = true, false
	l.rememberStoredLocked()
	return nil
}

// saveWholeLocked saves the ledger whole. A shared store is written under its lock as its own save writes it — not
// over the marker a move to rows leaves — and only over a ledger this release reads whole: not over what a later
// release wrote since this process read it, which a save of what was read would put back without what this
// release does not know, and not over bytes that do not check at all (tenth review: a later release's value this
// release could not read was not "a later release's" to it, and was written over).
func (l *Ledger) saveWholeLocked(data []byte) error {
	p, shared := l.persister.(contextUpdater)
	if !shared {
		return l.persister.Save(data)
	}
	var refused error
	err := p.UpdateContext(context.Background(), func(current []byte) ([]byte, error) {
		if blobstore.IsKeptAsRowsMarker(current) {
			return nil, blobstore.ErrKeptAsRows
		}
		if ledgerNeverWritten(current) && l.snapshotKnown {
			// ★ THE LEDGER THIS PROCESS READ IS NOT THERE (eleventh review). Gone, or emptied: written here, the
			// ledger would be made again from what this process holds, without what other control planes wrote
			// since it read it. Only a process that has never found a ledger makes the first.
			refused = ErrStoreNotUnderstood
			return nil, refused
		}
		if !ledgerNeverWritten(current) {
			f, err := decodeInventorySnapshot(current)
			switch {
			case err != nil:
				refused = ErrStoreNotUnderstood
			case f.Later:
				refused = ErrWrittenByALaterRelease
			}
			if refused != nil {
				return nil, refused
			}
		}
		return data, nil
	})
	if errors.Is(refused, ErrWrittenByALaterRelease) {
		l.noteWrittenLaterLocked(true)
	}
	if refused != nil {
		return refused
	}
	return err
}

// errNothingWritten marks a save refused before anything was written: this process had not read the store, the
// rows it read under their lock did not check, and the like.
var errNothingWritten = errors.New("nothing was written")

// nothingWritten is err, marked as refused before anything was written.
func nothingWritten(err error) error { return fmt.Errorf("%w (%w)", err, errNothingWritten) }

// refusedByTheStore reports whether a save is known to have written nothing: refused because the store is not as
// this process may write it — a later release's, another writer's since this process read it, bytes that do not
// check, a store this process could not read — or failed before anything of it reached the store (a file that
// could not be opened, a transaction that did not reach COMMIT: twelfth review).
func refusedByTheStore(err error) bool {
	return errors.Is(err, ErrWrittenByALaterRelease) || errors.Is(err, ErrStoreNotUnderstood) ||
		errors.Is(err, blobstore.ErrConcurrentWriter) || errors.Is(err, errNothingWritten) ||
		errors.Is(err, blobstore.ErrWriteNotCommitted)
}

// saveInPlaceLocked saves a change made in place, and puts back what it held when the store refused the save, so
// that this process does not answer with a change it never stored (tenth review: a group changed here and refused
// by the store was answered here until a restart; eleventh review: so it was again on the second try, once the
// first had found the store unreadable; twelfth review: so it was when the save failed before the file was opened).
// A save whose outcome is not known — it may have reached the store — leaves what was applied, as callers have
// relied on since 2026-09: what is held then says it stands, and the next save writes it whole, so the store comes
// to hold what is held. Reading the store instead would take back, on an Edge, the control plane's configuration
// applied and not yet saved.
//
// A store found, by this save, to be a later release's or not to check is read again, so that what is held is what
// it holds. Not one already known to be so: what is held then may be the control plane's configuration, applied
// and not saved, which a reading of the store would take back (eleventh review). Nor a file another process wrote:
// this process goes on from what it holds and writes again only after a restart, which keeps two writers of one
// file loud (docs/operations.md).
func (l *Ledger) saveInPlaceLocked(putBack func()) error {
	known := l.writtenLater || l.persistBlocked != nil
	err := l.persistCheckedLocked()
	if err == nil || !refusedByTheStore(err) {
		return err
	}
	putBack()
	l.generation.Add(1)
	if !known && (errors.Is(err, ErrWrittenByALaterRelease) || errors.Is(err, ErrStoreNotUnderstood)) {
		if lerr := l.loadLocked(); lerr != nil {
			l.persistBlocked = lerr
		}
	}
	return err
}

// ReloadFromStore re-reads the durable store and replaces this process's view with what it holds.
//
// ★★★ READING A SHARED STORE ONCE AT START-UP IS THE DEFECT THIS DEPLOYMENT KEEPS FINDING (2026-08-25, and
// the tenant CA registry says the same thing three findings earlier). Two control planes share one database
// precisely so that the standby holds what the leader authored — and the standby loaded the blob at boot and
// never looked again. Measured: a device enrolled while both were running appeared on the leader and not on
// the standby, and appeared on the standby the moment it was restarted. A standby that only learns by
// restarting is not warm; it is a cold copy with a fast start.
//
// ★★ IT IS FOR THE NODE THAT IS NOT WRITING. The leader takes the writes — the front door sends administration
// to whichever node holds leadership — so a leader re-reading could only overwrite itself with an older
// snapshot. The caller decides; this call does what it is told.
//
// Reports whether anything changed, so a caller can stay quiet on a settled deployment.
func (l *Ledger) ReloadFromStore() (changed bool, err error) {
	if l == nil {
		return false, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	before := l.generation.Load()
	if err := l.loadLocked(); err != nil {
		l.persistBlocked = err
		return false, err
	}
	l.persistBlocked = nil
	return before != l.generation.Load(), nil
}
