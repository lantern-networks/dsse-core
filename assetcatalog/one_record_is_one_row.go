package assetcatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// one_record_is_one_row.go — the shared catalog kept as one row for each record, and the two ways of keeping
// it side by side.
//
// ★★★ ADDING ONE DESTINATION WROTE EVERY DESTINATION (measured 2026-11-17 and 2026-11-18 on three regions).
// The catalog of every organization is one snapshot. With 17,000 destinations a write took 0.7 seconds, of
// which 0.3 was writing the 3.6 MB snapshot back — and an organization with five destinations paid the same,
// because the snapshot is everyone's. The time and what the database logs both grow with the catalog, without
// a bound.
//
// Kept as rows, a write stores the records it changed and a version, and a reader asks for the records
// changed since the version it holds.
//
// ★★ TWO WAYS OF KEEPING IT, AND ONE OF THEM IS THE CATALOG AT ANY MOMENT. A release that only knows the
// snapshot may share the database while machines are replaced one at a time, so the snapshot stays the
// catalog until an administrator moves it to rows; the move is one transaction, and it leaves in the
// snapshot's place a marker that a release which only knows the snapshot cannot read as a catalog — it
// refuses, rather than serve and write the catalog as it was before the move. Moving back writes the
// snapshot again from the rows.
//
// Which way is in force is read under the same lock as the write that depends on it: the snapshot's row for a
// writer of the snapshot, the store's row for a writer of rows, and both, in that order, for a move.
//
// What is checked does not change with how it is kept. A write builds the same candidate from the stored
// catalog, applies the same change, and stores the difference.

// RowChange and RowStore are the shared row form (blobstore/rows.go); the catalog is one of the stores kept so.
type (
	RowChange = blobstore.RowChange
	RowStore  = blobstore.RowStore
)

const (
	rowEndpoint      = "endpoint"
	rowGroup         = "group"
	rowService       = "service"
	rowAlias         = "alias"          // id is the name; the record is the id of what holds it
	rowEnrolledAlias = "enrolled_alias" // id is the inventory id; the record is the name an administrator gave
)

// ErrNotKeptAsRows is returned by a RowStore whose catalog is kept as a snapshot. Nothing has been done.
var ErrNotKeptAsRows = blobstore.ErrNotKeptAsRows

// errKeptAsRows is how a write of the snapshot learns, under the snapshot's lock, that the catalog moved.
var errKeptAsRows = errors.New("the shared catalog is kept as rows")

// What a release that only knows the snapshot finds in its place after the move.
var keptAsRowsMarker = blobstore.KeptAsRowsMarker

func isKeptAsRowsMarker(raw []byte) bool { return blobstore.IsKeptAsRowsMarker(raw) }

type rowsMeta struct {
	Seq        int    `json:"seq"`
	Generation uint64 `json:"generation"`
}

func emptyCatalog() persistedCatalog {
	return persistedCatalog{
		EnrolledAliases: map[string]map[string]string{},
		Endpoints:       map[string]map[string]Endpoint{},
		Groups:          map[string]map[string]Group{},
		Services:        map[string]map[string]Service{},
		Aliases:         map[string]map[string]string{},
	}
}

func copyCatalog(c persistedCatalog) persistedCatalog {
	n := emptyCatalog()
	n.Seq, n.Generation = c.Seq, c.Generation
	for tenant, rows := range c.Endpoints {
		n.Endpoints[tenant] = make(map[string]Endpoint, len(rows))
		for id, e := range rows {
			n.Endpoints[tenant][id] = copyEndpoint(e)
		}
	}
	for tenant, rows := range c.Groups {
		n.Groups[tenant] = make(map[string]Group, len(rows))
		for id, g := range rows {
			n.Groups[tenant][id] = copyGroup(g)
		}
	}
	for tenant, rows := range c.Services {
		n.Services[tenant] = make(map[string]Service, len(rows))
		for id, v := range rows {
			n.Services[tenant][id] = copyService(v)
		}
	}
	for tenant, rows := range c.Aliases {
		n.Aliases[tenant] = make(map[string]string, len(rows))
		for alias, owner := range rows {
			n.Aliases[tenant][alias] = owner
		}
	}
	for tenant, rows := range c.EnrolledAliases {
		n.EnrolledAliases[tenant] = make(map[string]string, len(rows))
		for id, alias := range rows {
			n.EnrolledAliases[tenant][id] = alias
		}
	}
	return n
}

func catalogMeta(c persistedCatalog) []byte {
	b, _ := json.Marshal(rowsMeta{Seq: c.Seq, Generation: c.Generation})
	return b
}

func rowOf(kind, tenant, id string, record any) (RowChange, error) {
	b, err := json.Marshal(record)
	if err != nil {
		return RowChange{}, err
	}
	return RowChange{Kind: kind, TenantID: tenant, ID: id, Record: b}, nil
}

func sortRows(rows []RowChange) {
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.TenantID != b.TenantID {
			return a.TenantID < b.TenantID
		}
		return a.ID < b.ID
	})
}

// diffTable appends what turns before into after for one kind of record.
func diffTable[V any](out *[]RowChange, kind string, before, after map[string]map[string]V) error {
	for tenant, rows := range after {
		for id, v := range rows {
			if old, ok := before[tenant][id]; ok && reflect.DeepEqual(old, v) {
				continue
			}
			row, err := rowOf(kind, tenant, id, v)
			if err != nil {
				return err
			}
			*out = append(*out, row)
		}
	}
	for tenant, rows := range before {
		for id := range rows {
			if _, ok := after[tenant][id]; !ok {
				*out = append(*out, RowChange{Kind: kind, TenantID: tenant, ID: id, Deleted: true})
			}
		}
	}
	return nil
}

// catalogDifference is the rows to store so that a catalog stored as before becomes after.
func catalogDifference(before, after persistedCatalog) ([]RowChange, error) {
	var out []RowChange
	if err := diffTable(&out, rowEndpoint, before.Endpoints, after.Endpoints); err != nil {
		return nil, err
	}
	if err := diffTable(&out, rowGroup, before.Groups, after.Groups); err != nil {
		return nil, err
	}
	if err := diffTable(&out, rowService, before.Services, after.Services); err != nil {
		return nil, err
	}
	if err := diffTable(&out, rowAlias, before.Aliases, after.Aliases); err != nil {
		return nil, err
	}
	if err := diffTable(&out, rowEnrolledAlias, before.EnrolledAliases, after.EnrolledAliases); err != nil {
		return nil, err
	}
	sortRows(out)
	return out, nil
}

func setRow[V any](table map[string]map[string]V, row RowChange) error {
	if row.TenantID == "" || row.ID == "" {
		return fmt.Errorf("a stored %s has no organization or no id", row.Kind)
	}
	if row.Deleted {
		delete(table[row.TenantID], row.ID)
		if len(table[row.TenantID]) == 0 {
			delete(table, row.TenantID)
		}
		return nil
	}
	var v V
	if err := json.Unmarshal(row.Record, &v); err != nil {
		return fmt.Errorf("a stored %s cannot be read: %w", row.Kind, err)
	}
	if table[row.TenantID] == nil {
		table[row.TenantID] = map[string]V{}
	}
	table[row.TenantID][row.ID] = v
	return nil
}

// applyRows brings a catalog forward by the rows read. What the rows say is checked where every stored
// catalog is checked, in sharedCandidateFromLocked; this only puts them in place.
func applyRows(c *persistedCatalog, changes []RowChange, meta []byte) error {
	for _, row := range changes {
		var err error
		if row.Erase {
			delete(c.Endpoints, row.TenantID)
			delete(c.Groups, row.TenantID)
			delete(c.Services, row.TenantID)
			delete(c.Aliases, row.TenantID)
			delete(c.EnrolledAliases, row.TenantID)
			continue
		}
		switch row.Kind {
		case rowEndpoint:
			err = setRow(c.Endpoints, row)
		case rowGroup:
			err = setRow(c.Groups, row)
		case rowService:
			err = setRow(c.Services, row)
		case rowAlias:
			err = setRow(c.Aliases, row)
		case rowEnrolledAlias:
			err = setRow(c.EnrolledAliases, row)
		default:
			// A kind this release does not know is a catalog it cannot hold correctly.
			err = fmt.Errorf("a stored record is of a kind this release does not know: %q", row.Kind)
		}
		if err != nil {
			return err
		}
	}
	if len(bytes.TrimSpace(meta)) > 0 {
		var m rowsMeta
		if err := json.Unmarshal(meta, &m); err != nil {
			return err
		}
		c.Seq, c.Generation = m.Seq, m.Generation
	}
	return nil
}

// snapshotToRows turns a stored snapshot into every row of the same catalog.
func snapshotToRows(raw []byte) ([]RowChange, []byte, error) {
	c := emptyCatalog()
	if raw != nil {
		var snap persistedCatalog
		if err := json.Unmarshal(raw, &snap); err != nil || snap.Endpoints == nil || snap.Groups == nil || snap.Services == nil || snap.Aliases == nil || snap.Seq < 0 {
			return nil, nil, ErrPersistence
		}
		if snap.EnrolledAliases == nil {
			snap.EnrolledAliases = map[string]map[string]string{}
		}
		c = snap
	}
	rows, err := catalogDifference(emptyCatalog(), c)
	if err != nil {
		return nil, nil, err
	}
	return rows, catalogMeta(c), nil
}

// rowsToSnapshot turns every row of a catalog into the snapshot a write of the snapshot would have stored.
func rowsToSnapshot(rows []RowChange, meta []byte) ([]byte, error) {
	c := emptyCatalog()
	if err := applyRows(&c, rows, meta); err != nil {
		return nil, err
	}
	return json.Marshal(storedForm(c))
}

// storedForm is a catalog in the shape a snapshot has always been written in: an empty list of names an
// administrator gave to devices is left out.
func storedForm(c persistedCatalog) persistedCatalog {
	if len(c.EnrolledAliases) == 0 {
		c.EnrolledAliases = nil
	}
	return c
}

func (s *Store) sharedBaseLocked() *Store {
	n := NewStore()
	n.generation = s.generation
	n.builtInEndpoints, n.builtInGroups, n.builtInServices = s.builtInEndpoints, s.builtInGroups, s.builtInServices
	return n
}

// candidateFromRowsLocked is the candidate every write and every read builds from the stored catalog.
func (s *Store) candidateFromRowsLocked(stored persistedCatalog) (*Store, error) {
	c := storedForm(copyCatalog(stored))
	return s.sharedCandidateFromLocked(s.sharedBaseLocked(), &c)
}

// catchUpRowsLocked reads what changed since the version held and adopts it.
func (s *Store) catchUpRowsLocked(rs RowStore) error {
	changes, meta, version, whole, err := rs.ReadRows(context.Background(), s.rowsVersion)
	if err != nil {
		return err
	}
	state := emptyCatalog()
	if !whole {
		state = copyCatalog(s.rowsState)
	}
	if err := applyRows(&state, changes, meta); err != nil {
		return err
	}
	n, err := s.candidateFromRowsLocked(state)
	if err != nil {
		return err
	}
	s.adoptLocked(n)
	s.rowsMode, s.rowsState, s.rowsVersion, s.sharedRevision = true, state, version, 0
	return nil
}

// refreshRowsLocked is RefreshShared while rows are the catalog. handled is false when they no longer are.
func (s *Store) refreshRowsLocked(rs RowStore) (handled bool, err error) {
	rows, version, err := rs.RowsVersion(context.Background())
	if err != nil {
		return true, err
	}
	if !rows {
		s.leaveRowsLocked()
		return false, nil
	}
	if version == s.rowsVersion && s.rowsVersion != 0 {
		return true, nil
	}
	if err := s.catchUpRowsLocked(rs); err != nil {
		if errors.Is(err, ErrNotKeptAsRows) {
			s.leaveRowsLocked()
			return false, nil
		}
		return true, err
	}
	return true, nil
}

func (s *Store) leaveRowsLocked() {
	s.rowsMode, s.rowsVersion, s.rowsState, s.sharedRevision = false, 0, persistedCatalog{}, 0
}

func (s *Store) enterRowsLocked() {
	s.rowsMode, s.rowsVersion, s.rowsState, s.sharedRevision = true, 0, emptyCatalog(), 0
}

// mutateRows makes one change in a catalog kept as rows. handled is false when it is no longer kept so;
// nothing has been done then.
func mutateRows[T any](ctx context.Context, s *Store, rs RowStore, apply func(*Store) (T, error)) (handled bool, result T, err error) {
	var n *Store
	var validation error
	var after persistedCatalog
	var changes []RowChange
	var meta []byte
	record := false // the write was made record by record on a candidate sharing the live lists
	var live *Store
	if checkCandidates {
		live = s.liveForProof()
	}
	version, uerr := rs.UpdateRows(ctx, func(stored int64, read func(int64) ([]RowChange, []byte, bool, error)) ([]RowChange, []byte, error) {
		state := s.rowsState
		var err error
		if stored == s.rowsVersion && s.rowsVersion != 0 {
			// The store is locked and carries the version held: what this control plane holds is the stored
			// catalog, and no other write is between them. Nothing is copied
			// (a_write_touches_what_it_changes.go).
			n = s.candidateSharingLocked()
		} else {
			// Another control plane wrote, or nothing is held yet. What is read now, under the lock, is what
			// this write changes.
			read, meta, whole, err := read(s.rowsVersion)
			if err != nil {
				return nil, nil, err
			}
			if whole {
				state = emptyCatalog()
			} else {
				state = copyCatalog(s.rowsState)
			}
			if err := applyRows(&state, read, meta); err != nil {
				return nil, nil, err
			}
			if n, err = s.candidateFromRowsLocked(state); err != nil {
				return nil, nil, err
			}
		}
		result, validation = apply(n)
		if validation != nil {
			return nil, nil, validation
		}
		if n.shares != nil && !n.shares.all {
			record = true
			if changes, err = n.touchedDifference(state); err != nil {
				return nil, nil, err
			}
			if checkCandidates {
				n.proveTouched(state, changes)
			}
			meta, _ = json.Marshal(rowsMeta{Seq: n.seq, Generation: n.generation})
		} else {
			after = copyCatalog(n.authoredStateLocked())
			if changes, err = catalogDifference(state, after); err != nil {
				return nil, nil, err
			}
			meta = catalogMeta(after)
		}
		for _, organization := range n.erased {
			changes = append(changes, RowChange{TenantID: organization, Erase: true})
		}
		n.erased = nil
		return changes, meta, nil
	})
	var zero T
	if n == nil && errors.Is(uerr, ErrNotKeptAsRows) {
		s.leaveRowsLocked()
		return false, zero, nil
	}
	if validation != nil || uerr != nil {
		if checkCandidates {
			s.proveUntouched(live)
		}
		if validation != nil {
			return true, result, validation
		}
		return true, zero, ErrPersistence
	}
	s.adoptLocked(n)
	if record {
		// What the rows hold moves forward by the same records. If that cannot be done, nothing is held, and
		// the next write or read fetches every record.
		if err := applyRows(&s.rowsState, changes, meta); err != nil {
			s.rowsState, s.rowsVersion = emptyCatalog(), 0
			return true, result, nil
		}
		s.rowsVersion = version
		return true, result, nil
	}
	s.rowsState, s.rowsVersion = after, version
	return true, result, nil
}

// KeepNewCatalogsAsRows makes a shared catalog nothing was ever written to be kept as rows from its first
// write, where the store can keep rows.
//
// ★ ROWS ARE HOW A NEW DEPLOYMENT KEEPS ITS CATALOG (decided 2026-11-18). Kept as a snapshot, every change
// rewrites every record of every organization; at a hundred thousand records that took seconds, and on a busy
// machine passed the time a write is given — registrations were refused four times in a row and leadership
// changed in that minute. The snapshot had been the default so that a release that only reads the snapshot
// could share the database while machines were replaced; this release is installed, not arrived at from one
// of those, so nothing is waiting to read a new catalog as a snapshot. A catalog that already holds records as
// a snapshot is left as it is until an operator moves it.
func (s *Store) KeepNewCatalogsAsRows() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newAsRows = true
}

// errCatalogNotMoved is a move to rows that found the catalog already written as a snapshot.
var errCatalogNotMoved = errors.New("the catalog already exists as a snapshot")

// beginAsRowsLocked moves a catalog never written to rows before its first write. A catalog found written
// since is left as it is kept and the write goes on; any other refusal is the write's.
//
// ★ A REFUSED MOVE IS NOT PERMISSION TO WRITE THE SNAPSHOT (review of 2026-11-19). Rows were restored beside a
// catalog this process had read empty; the move saw them and refused, and the write went on to the snapshot
// as though nothing had been found — a catalog of one record over the restored ones.
func (s *Store) beginAsRowsLocked(ctx context.Context) error {
	rs, ok := s.persister.(RowStore)
	if !ok || !s.newAsRows || !s.neverWritten || s.rowsMode {
		return nil
	}
	if err := rs.MoveToRows(ctx, func(snapshot []byte) ([]RowChange, []byte, error) {
		// ★ READ AGAIN UNDER THE STORE'S LOCK (review of 2026-11-19). This process found the catalog never
		// written when it started. A control plane that keeps it as a snapshot may have written it since, and
		// moving that catalog here made it rows behind the back of a control plane that reads only the snapshot.
		// A catalog someone has written stays as it was kept.
		if neverWritten(snapshot) != nil {
			return nil, nil, errCatalogNotMoved
		}
		return snapshotToRows(nil)
	}); err != nil {
		if errors.Is(err, errCatalogNotMoved) {
			s.neverWritten = false
			return nil
		}
		return err
	}
	s.neverWritten = false
	s.enterRowsLocked()
	return nil
}

// KeptAs says how this control plane last found the shared catalog kept: "rows", "snapshot", or "" when it is
// not shared.
func (s *Store) KeptAs() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, shared := catalogUpdater(s.persister); !shared {
		return ""
	}
	if s.rowsMode {
		return "rows"
	}
	return "snapshot"
}

// ErrCannotKeepAsRows is returned when the store this catalog is on has no rows to keep it in.
var ErrCannotKeepAsRows = errors.New("this store cannot keep the catalog as rows")

// ErrNotMoved is a move that did not happen: the catalog is kept as it was. ErrMoveNotConfirmed is a move
// whose commit was sent and not answered: the catalog is kept one way or the other, and only reading it says
// which. An administrator deciding whether an earlier release may be started must not be told the first when
// the second is true.
var (
	ErrNotMoved         = errors.New("the catalog was not moved")
	ErrMoveNotConfirmed = errors.New("whether the catalog was moved is not confirmed")
)

// ErrSnapshotUnreadable is a store kept as a snapshot whose snapshot is not a catalog. Nothing was changed.
var ErrSnapshotUnreadable = blobstore.ErrSnapshotUnreadable

func moveError(err error) error {
	if errors.Is(err, ErrSnapshotUnreadable) {
		return ErrSnapshotUnreadable
	}
	if errors.Is(err, blobstore.ErrWriteNotCommitted) || errors.Is(err, ErrPersistence) {
		return ErrNotMoved
	}
	return ErrMoveNotConfirmed
}

// KeepAsRows moves the shared catalog from its snapshot to one row for each record. A release that only
// knows the snapshot refuses the catalog from then on, so every control plane is on this release first.
func (s *Store) KeepAsRows(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, ok := s.persister.(RowStore)
	if !ok {
		return ErrCannotKeepAsRows
	}
	if err := rs.MoveToRows(ctx, func(snapshot []byte) ([]RowChange, []byte, error) {
		// What is moved is what a control plane would have accepted on reading it; a snapshot it would have
		// refused is not carried into another shape.
		if _, err := s.sharedCandidateLocked(neverWritten(snapshot)); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrSnapshotUnreadable, err)
		}
		return snapshotToRows(neverWritten(snapshot))
	}); err != nil {
		return moveError(err)
	}
	// The move is committed. If this control plane cannot read the rows at this moment, it holds nothing of
	// them and reads every record with its next read or write; the answer to "was it moved" is still yes.
	s.enterRowsLocked()
	_ = s.catchUpRowsLocked(rs)
	return nil
}

// KeepAsSnapshot moves the shared catalog back to its snapshot, in the form a release that only knows the
// snapshot reads.
func (s *Store) KeepAsSnapshot(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, ok := s.persister.(RowStore)
	if !ok {
		return ErrCannotKeepAsRows
	}
	if err := rs.MoveToSnapshot(ctx, rowsToSnapshot, func(snapshot []byte) error {
		_, err := s.sharedCandidateLocked(neverWritten(snapshot))
		return err
	}); err != nil {
		return moveError(err)
	}
	// As above: committed, whatever this control plane manages to read back now.
	s.leaveRowsLocked()
	raw, revision, err := s.loadSharedLocked()
	if err != nil || isKeptAsRowsMarker(raw) {
		return nil
	}
	n, err := s.sharedCandidateLocked(raw)
	if err != nil {
		return nil
	}
	s.adoptLocked(n)
	s.sharedRevision = revision
	return nil
}
