package assetcatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// The rows of one store, beside the snapshot's row, as a database holds them.
type rowsForTest struct {
	snapshot *sharedRowForTest
	rows     bool // rows are the catalog
	version  int64
	floor    int64
	meta     []byte
	held     map[string]RowChange // kind/tenant/id -> row, removals included
	changed  map[string]int64
	fetched  int // rows transferred to a reader
	stored   int // rows written
}

func newRowsForTest() *rowsForTest {
	return &rowsForTest{snapshot: &sharedRowForTest{}, held: map[string]RowChange{}, changed: map[string]int64{}}
}

func rowKey(r RowChange) string { return r.Kind + "\x00" + r.TenantID + "\x00" + r.ID }

func (d *rowsForTest) read(since int64) ([]RowChange, []byte, bool, error) {
	whole := since == 0 || since < d.floor
	var out []RowChange
	for k, r := range d.held {
		if whole && r.Deleted {
			continue
		}
		if whole || d.changed[k] > since {
			out = append(out, r)
		}
	}
	sortRows(out)
	d.fetched += len(out)
	return out, append([]byte(nil), d.meta...), whole, nil
}

// A control plane of this release: the snapshot with its number, and the rows.
type bothForTest struct {
	*numberedForTest
	db *rowsForTest
	// the next write of rows lands and its answer is lost
	loseTheAnswer bool
	// the next move lands and its answer is lost
	moveAnswerLost bool
}

func onBoth(db *rowsForTest) *bothForTest {
	return &bothForTest{numberedForTest: &numberedForTest{row: db.snapshot}, db: db}
}

func (p *bothForTest) RecordsKeptAsRows(context.Context) (int, error) {
	p.db.snapshot.mu.Lock()
	defer p.db.snapshot.mu.Unlock()
	n := 0
	for _, r := range p.db.held {
		if !r.Deleted {
			n++
		}
	}
	return n, nil
}

func (p *bothForTest) RowsVersion(context.Context) (bool, int64, error) {
	p.db.snapshot.mu.Lock()
	defer p.db.snapshot.mu.Unlock()
	return p.db.rows, p.db.version, nil
}
func (p *bothForTest) ReadRows(_ context.Context, since int64) ([]RowChange, []byte, int64, bool, error) {
	p.db.snapshot.mu.Lock()
	defer p.db.snapshot.mu.Unlock()
	if !p.db.rows {
		return nil, nil, 0, false, ErrNotKeptAsRows
	}
	rows, meta, whole, err := p.db.read(since)
	return rows, meta, p.db.version, whole, err
}
func (p *bothForTest) UpdateRows(_ context.Context, edit func(int64, func(int64) ([]RowChange, []byte, bool, error)) ([]RowChange, []byte, error)) (int64, error) {
	p.db.snapshot.mu.Lock()
	defer p.db.snapshot.mu.Unlock()
	if !p.db.rows {
		return 0, ErrNotKeptAsRows
	}
	changes, meta, err := edit(p.db.version, p.db.read)
	if err != nil {
		return 0, err
	}
	if len(changes) > 0 || !bytes.Equal(meta, p.db.meta) {
		p.db.version++
		for _, r := range changes {
			if r.Erase {
				for k, held := range p.db.held {
					if held.TenantID == r.TenantID {
						delete(p.db.held, k)
						delete(p.db.changed, k)
					}
				}
				p.db.floor = p.db.version
				continue
			}
			p.db.held[rowKey(r)], p.db.changed[rowKey(r)] = r, p.db.version
		}
		p.db.stored += len(changes)
		p.db.meta = append([]byte(nil), meta...)
	}
	if p.loseTheAnswer {
		p.loseTheAnswer = false
		return 0, errors.New("the connection was lost after the commit")
	}
	return p.db.version, nil
}
func (p *bothForTest) MoveToRows(_ context.Context, convert func([]byte) ([]RowChange, []byte, error)) error {
	p.db.snapshot.mu.Lock()
	defer p.db.snapshot.mu.Unlock()
	if p.db.rows {
		return nil
	}
	var raw []byte
	if p.db.snapshot.present {
		raw = p.db.snapshot.raw
	}
	rows, meta, err := convert(raw)
	if err != nil {
		return err
	}
	p.db.version++
	p.db.floor = p.db.version
	p.db.held, p.db.changed = map[string]RowChange{}, map[string]int64{}
	for _, r := range rows {
		p.db.held[rowKey(r)], p.db.changed[rowKey(r)] = r, p.db.version
	}
	p.db.meta, p.db.rows = meta, true
	p.db.snapshot.store(keptAsRowsMarker)
	if p.moveAnswerLost {
		p.moveAnswerLost = false
		return errors.New("the connection was lost after the commit")
	}
	return nil
}
func (p *bothForTest) MoveToSnapshot(_ context.Context, convert func([]RowChange, []byte) ([]byte, error), usable func([]byte) error) error {
	p.db.snapshot.mu.Lock()
	defer p.db.snapshot.mu.Unlock()
	if !p.db.rows {
		if p.db.snapshot.present {
			if err := usable(p.db.snapshot.raw); err != nil {
				return fmt.Errorf("%w: %v", ErrSnapshotUnreadable, err)
			}
		}
		p.db.held, p.db.changed = map[string]RowChange{}, map[string]int64{}
		return nil
	}
	rows, meta, _, _ := p.db.read(0)
	raw, err := convert(rows, meta)
	if err != nil {
		return err
	}
	p.db.snapshot.store(raw)
	p.db.rows = false
	p.db.held, p.db.changed = map[string]RowChange{}, map[string]int64{}
	p.db.version++
	p.db.floor = p.db.version
	return nil
}

func (d *rowsForTest) asSnapshot(t *testing.T) []byte {
	t.Helper()
	rows, meta, _, _ := d.read(0)
	raw, err := rowsToSnapshot(rows, meta)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Measured 2026-11-18 with 18,000 destinations: adding one wrote all of them, 3.6 MB, and so did adding one to
// an organization that has five.
func TestAddingOneDestinationStoresOneDestination(t *testing.T) {
	db := newRowsForTest()
	leader := controlPlaneOn(t, onBoth(db))
	for i := 0; i < 300; i++ {
		addDestination(t, leader, fmt.Sprintf("d%03d", i), fmt.Sprintf("10.0.%d.%d", i/250, i%250+1))
	}
	if err := leader.KeepAsRows(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := leader.KeptAs(); got != "rows" {
		t.Fatalf("kept as %q after the move", got)
	}
	standby := controlPlaneOn(t, onBoth(db))
	if got := len(standby.ListEndpoints("tenant_x")); got < 300 {
		t.Fatalf("a control plane starting after the move reads %d destinations, want the 300 moved", got)
	}

	storedBefore, fetchedBefore := db.stored, db.fetched
	addDestination(t, leader, "one-more", "10.9.9.9")
	if got := db.stored - storedBefore; got != 2 {
		t.Errorf("adding one destination stored %d rows, want two: the destination and its name", got)
	}
	if db.fetched != fetchedBefore {
		t.Errorf("the only writer fetched %d rows to add one destination, want none", db.fetched-fetchedBefore)
	}
	if err := standby.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := db.fetched - fetchedBefore; got != 2 {
		t.Errorf("a control plane that does not lead fetched %d rows to learn of one destination, want two", got)
	}
	fetchedBefore = db.fetched
	for i := 0; i < 20; i++ {
		_ = standby.RefreshShared()
	}
	if db.fetched != fetchedBefore {
		t.Errorf("an unchanged catalog was fetched again")
	}
	if got := len(standby.ListEndpoints("tenant_x")); got < 301 {
		t.Fatalf("the control plane that does not lead holds %d destinations, want 301", got)
	}
}

func TestTwoControlPlanesWritingRowsLoseNothingAndShareNoName(t *testing.T) {
	db := newRowsForTest()
	one, two := controlPlaneOn(t, onBoth(db)), controlPlaneOn(t, onBoth(db))
	if err := one.KeepAsRows(context.Background()); err != nil {
		t.Fatal(err)
	}
	// two still believes the catalog is a snapshot; its write finds otherwise under the lock and is made in rows.
	addDestination(t, two, "from-two", "10.0.0.2")
	addDestination(t, one, "from-one", "10.0.0.1")
	e := addDestination(t, two, "from-one", "10.0.0.3")
	if e.Alias == "from-one" {
		t.Fatal("a second destination was stored under a name already taken")
	}
	if _, err := one.DeleteEndpointContext(context.Background(), "tenant_x", e.ID); err != nil {
		t.Fatal(err)
	}
	fresh := controlPlaneOn(t, onBoth(db))
	if got := names(fresh); got != "[from-one from-two]" {
		t.Fatalf("stored catalog holds %s", got)
	}
	if err := two.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := names(two); got != "[from-one from-two]" {
		t.Fatalf("the other control plane holds %s after a removal", got)
	}
}

// A release that only knows the snapshot must not serve or write the catalog as it was before the move.
func TestAReleaseThatOnlyKnowsTheSnapshotRefusesAfterTheMove(t *testing.T) {
	db := newRowsForTest()
	current := controlPlaneOn(t, onBoth(db))
	previous := controlPlaneOn(t, unnumberedForTest{db.snapshot})
	addDestination(t, previous, "before", "10.0.0.1")
	if err := current.KeepAsRows(context.Background()); err != nil {
		t.Fatal(err)
	}
	addDestination(t, current, "after", "10.0.0.2")

	if err := previous.RefreshShared(); !errors.Is(err, ErrPersistence) {
		t.Fatalf("the previous release read the moved catalog: %v", err)
	}
	if _, err := previous.UpsertEndpointContext(context.Background(), Endpoint{TenantID: "tenant_x", Alias: "stale", Kind: KindNetwork, Source: SourceManual, Address: "10.0.0.3"}); !errors.Is(err, ErrPersistence) {
		t.Fatalf("the previous release wrote over the moved catalog: %v", err)
	}
	if err := NewStore().SetPersister(unnumberedForTest{db.snapshot}); !errors.Is(err, ErrPersistence) {
		t.Fatalf("the previous release started on the moved catalog: %v", err)
	}

	// Moved back, it reads everything, including what was written while it could not.
	if err := current.KeepAsSnapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := current.KeptAs(); got != "snapshot" {
		t.Fatalf("kept as %q after moving back", got)
	}
	if err := previous.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := names(previous); got != "[after before]" {
		t.Fatalf("the previous release reads %s after the catalog was moved back", got)
	}
	addDestination(t, previous, "by-previous", "10.0.0.4")
	if err := current.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := names(current); got != "[after before by-previous]" {
		t.Fatalf("this release reads %s", got)
	}
}

// A control plane that was writing rows learns under the lock that the catalog went back to a snapshot.
func TestAWriterOfRowsFollowsTheCatalogBackToASnapshot(t *testing.T) {
	db := newRowsForTest()
	one, two := controlPlaneOn(t, onBoth(db)), controlPlaneOn(t, onBoth(db))
	if err := one.KeepAsRows(context.Background()); err != nil {
		t.Fatal(err)
	}
	addDestination(t, two, "in-rows", "10.0.0.1")
	if err := one.KeepAsSnapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	addDestination(t, two, "in-snapshot", "10.0.0.2")
	if two.KeptAs() != "snapshot" {
		t.Fatalf("the writer still believes rows are the catalog")
	}
	if got := names(controlPlaneOn(t, unnumberedForTest{db.snapshot})); got != "[in-rows in-snapshot]" {
		t.Fatalf("the snapshot holds %s", got)
	}
}

func TestARowWriteWhoseAnswerWasLostIsNotWrittenOver(t *testing.T) {
	db := newRowsForTest()
	p := onBoth(db)
	s := controlPlaneOn(t, p)
	if err := s.KeepAsRows(context.Background()); err != nil {
		t.Fatal(err)
	}
	addDestination(t, s, "kept", "10.0.0.1")
	p.loseTheAnswer = true
	if _, err := s.UpsertEndpointContext(context.Background(), Endpoint{TenantID: "tenant_x", Alias: "landed", Kind: KindNetwork, Source: SourceManual, Address: "10.0.0.2"}); !errors.Is(err, ErrPersistence) {
		t.Fatalf("reported as %v, want not confirmed", err)
	}
	e := addDestination(t, s, "landed", "10.0.0.3")
	if e.Alias == "landed" {
		t.Fatal("the name of the write that landed without an answer was given out again")
	}
	if got := len(controlPlaneOn(t, onBoth(db)).ListEndpoints("tenant_x")); got < 3 {
		t.Fatalf("stored catalog holds %d destinations, want three", got)
	}
}

// A snapshot can hold an organization with an empty list where rows hold nothing for it. They say the same.
func withoutEmptyLists(t *testing.T, raw []byte) []byte {
	t.Helper()
	c := emptyCatalog()
	if raw != nil {
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
	}
	drop := func(m any) {
		switch v := m.(type) {
		case map[string]map[string]Endpoint:
			for k, rows := range v {
				if len(rows) == 0 {
					delete(v, k)
				}
			}
		case map[string]map[string]Group:
			for k, rows := range v {
				if len(rows) == 0 {
					delete(v, k)
				}
			}
		case map[string]map[string]Service:
			for k, rows := range v {
				if len(rows) == 0 {
					delete(v, k)
				}
			}
		case map[string]map[string]string:
			for k, rows := range v {
				if len(rows) == 0 {
					delete(v, k)
				}
			}
		}
	}
	drop(c.Endpoints)
	drop(c.Groups)
	drop(c.Services)
	drop(c.Aliases)
	drop(c.EnrolledAliases)
	out, err := json.Marshal(storedForm(c))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// How it is kept changes nothing about what is kept. The same administrator's actions on a catalog kept as rows
// and on one kept as a snapshot leave the same catalog after every step — compared as the snapshot the rows
// would be written back as, byte for byte — and moving back and forth in the middle changes nothing either.
func TestRowsHoldExactlyWhatTheSnapshotHeld(t *testing.T) {
	for seed := int64(1); seed <= 20; seed++ {
		r := rand.New(rand.NewSource(seed))
		db := newRowsForTest()
		rowB := &sharedRowForTest{}
		a := controlPlaneOn(t, onBoth(db))
		a2 := controlPlaneOn(t, onBoth(db)) // a second control plane on the same rows
		b := controlPlaneOn(t, unnumberedForTest{rowB})
		ctx := context.Background()
		if err := a.KeepAsRows(ctx); err != nil {
			t.Fatal(err)
		}
		var ids, groups []string
		for step := 0; step < 150; step++ {
			pick := r.Intn(12)
			name := fmt.Sprintf("n%d", r.Intn(12))
			w := a
			if r.Intn(3) == 0 {
				w = a2
			}
			var ea, eb error
			switch {
			case pick <= 2:
				e := Endpoint{TenantID: "tenant_x", Alias: name, Kind: KindNetwork, Source: SourceManual, Address: fmt.Sprintf("10.0.%d.%d", r.Intn(4), r.Intn(250)), Tags: []string{"t" + name}}
				var sa, sb Endpoint
				sa, ea = w.UpsertEndpointContext(ctx, e)
				sb, eb = b.UpsertEndpointContext(ctx, e)
				if ea == nil && eb == nil {
					if sa.ID != sb.ID || sa.Alias != sb.Alias {
						t.Fatalf("seed %d step %d: stored as %q/%q and %q/%q", seed, step, sa.ID, sa.Alias, sb.ID, sb.Alias)
					}
					ids = append(ids, sa.ID)
				}
			case pick == 3 && len(ids) > 0:
				e := Endpoint{ID: ids[r.Intn(len(ids))], TenantID: "tenant_x", Alias: name, Kind: KindNetwork, Source: SourceManual, Address: "10.9.9.9"}
				_, ea = w.UpsertEndpointContext(ctx, e)
				_, eb = b.UpsertEndpointContext(ctx, e)
			case pick == 4 && len(ids) > 0:
				id := ids[r.Intn(len(ids))]
				_, ea = w.DeleteEndpointContext(ctx, "tenant_x", id)
				_, eb = b.DeleteEndpointContext(ctx, "tenant_x", id)
			case pick == 5:
				g := Group{TenantID: "tenant_x", Alias: "g" + name}
				if len(ids) > 0 {
					g.StaticMembers = []string{ids[r.Intn(len(ids))]}
				}
				var ga, gb Group
				ga, ea = w.UpsertGroupContext(ctx, g)
				gb, eb = b.UpsertGroupContext(ctx, g)
				if ea == nil && eb == nil && ga.ID == gb.ID {
					groups = append(groups, ga.ID)
				}
			case pick == 6 && len(groups) > 0:
				id := groups[r.Intn(len(groups))]
				_, ea = w.DeleteGroupContext(ctx, "tenant_x", id)
				_, eb = b.DeleteGroupContext(ctx, "tenant_x", id)
			case pick == 7:
				v := Service{TenantID: "tenant_x", Alias: "s" + name, Ports: []PortProto{{Protocol: "tcp", Port: 1000 + r.Intn(50)}}}
				_, ea = w.UpsertServiceContext(ctx, v)
				_, eb = b.UpsertServiceContext(ctx, v)
			case pick == 8:
				// An administrator of another organization.
				e := Endpoint{TenantID: "tenant_y", Alias: name, Kind: KindNetwork, Source: SourceManual, Address: "10.1.1.1"}
				_, ea = w.UpsertEndpointContext(ctx, e)
				_, eb = b.UpsertEndpointContext(ctx, e)
			case pick == 9 && r.Intn(4) == 0:
				_, ea = w.RemoveTenantContext(ctx, "tenant_y")
				_, eb = b.RemoveTenantContext(ctx, "tenant_y")
			case pick == 11:
				// A write that is refused after it began: an address no rule can match, for a record that exists.
				e := Endpoint{TenantID: "tenant_x", Alias: name, Kind: KindNetwork, Source: SourceManual, Address: "not an address"}
				if len(ids) > 0 && r.Intn(2) == 0 {
					e.ID = ids[r.Intn(len(ids))]
				}
				_, ea = w.UpsertEndpointContext(ctx, e)
				_, eb = b.UpsertEndpointContext(ctx, e)
				if ea == nil || eb == nil {
					t.Fatalf("seed %d step %d: a malformed address was accepted", seed, step)
				}
			case pick == 10 && r.Intn(3) == 0:
				// Moved back to a snapshot and to rows again, by either control plane.
				if ea = w.KeepAsSnapshot(ctx); ea == nil {
					ea = a.KeepAsRows(ctx)
				}
			default:
				ea, eb = w.RefreshShared(), b.RefreshShared()
			}
			if (ea == nil) != (eb == nil) {
				t.Fatalf("seed %d step %d (action %d): one refused and the other did not: %v / %v", seed, step, pick, ea, eb)
			}
			if !db.rows {
				t.Fatalf("seed %d step %d: the catalog is not kept as rows", seed, step)
			}
			if got := db.asSnapshot(t); !bytes.Equal(withoutEmptyLists(t, got), withoutEmptyLists(t, rowB.raw)) {
				t.Fatalf("seed %d step %d (action %d): the catalogs differ\nrows:     %s\nsnapshot: %s", seed, step, pick, got, rowB.raw)
			}
			if err := w.RefreshShared(); err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(w.ListEndpoints("tenant_x")) != fmt.Sprint(b.ListEndpoints("tenant_x")) {
				t.Fatalf("seed %d step %d (action %d): what the control planes hold differs", seed, step, pick)
			}
		}
	}
}

// What a device's administrator-given name is survives the move in both directions.
func TestANameGivenToADeviceSurvivesBothMoves(t *testing.T) {
	db := newRowsForTest()
	s := controlPlaneOn(t, onBoth(db))
	ctx := context.Background()
	got := s.SyncEnrolledEndpoints("tenant_x", []EnrolledDevice{{Identity: "device-1", Name: "LAPTOP-1", Platform: "windows"}}, time.Now())
	got[0].Alias = "front desk"
	if _, err := s.UpsertEndpointContext(ctx, got[0]); err != nil {
		t.Fatal(err)
	}
	for _, move := range []func(context.Context) error{s.KeepAsRows, s.KeepAsSnapshot, s.KeepAsRows} {
		if err := move(ctx); err != nil {
			t.Fatal(err)
		}
		fresh := controlPlaneOn(t, onBoth(db))
		synced := fresh.SyncEnrolledEndpoints("tenant_x", []EnrolledDevice{{Identity: "device-1", Name: "LAPTOP-1", Platform: "windows"}}, time.Now())
		if len(synced) != 1 || synced[0].Alias != "front desk" {
			t.Fatalf("after a move (kept as %s) the device is named %+v", s.KeptAs(), synced)
		}
	}
	var snap map[string]json.RawMessage
	if err := json.Unmarshal(db.asSnapshot(t), &snap); err != nil || snap["enrolled_aliases"] == nil {
		t.Fatalf("the name is not in what the rows hold: %v", err)
	}
}

// Measured as a gap by the erasure check: a removed record stays as a row that says so, and that row names the
// organization and the record. An erased organization leaves no row at all, and the control planes that held
// an earlier version still end up without it.
func TestAnErasedOrganizationLeavesNoRowBehind(t *testing.T) {
	db := newRowsForTest()
	one, two := controlPlaneOn(t, onBoth(db)), controlPlaneOn(t, onBoth(db))
	ctx := context.Background()
	if err := one.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	addDestination(t, one, "stays", "10.0.0.1")
	gone, err := one.UpsertEndpointContext(ctx, Endpoint{TenantID: "tenant_leaving", Alias: "their-database", Kind: KindNetwork, Source: SourceManual, Address: "10.7.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := one.UpsertEndpointContext(ctx, Endpoint{TenantID: "tenant_leaving", Alias: "their-other", Kind: KindNetwork, Source: SourceManual, Address: "10.7.0.2"}); err != nil {
		t.Fatal(err)
	}
	if err := two.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	// One of their records was removed earlier; the note of that removal names them too.
	if _, err := one.DeleteEndpointContext(ctx, "tenant_leaving", gone.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := one.RemoveTenantContext(ctx, "tenant_leaving"); err != nil {
		t.Fatal(err)
	}
	for k := range db.held {
		if strings.Contains(k, "tenant_leaving") {
			t.Fatalf("a row of the erased organization is still stored: %q", k)
		}
	}
	// Erasing again, with nothing left, is not refused and leaves nothing.
	if _, err := two.RemoveTenantContext(ctx, "tenant_leaving"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Store{one, two, controlPlaneOn(t, onBoth(db))} {
		if err := s.RefreshShared(); err != nil {
			t.Fatal(err)
		}
		if n, _ := s.CountTenantRecords("tenant_leaving"); n != 0 {
			t.Fatalf("a control plane still holds %d records of the erased organization", n)
		}
		if got := names(s); got != "[stays]" {
			t.Fatalf("after the erasure a control plane holds %s of the other organization", got)
		}
	}
}

// A move whose answer was lost may have happened. The administrator is not told the catalog is kept as it was;
// and this control plane, asked afterwards, says how it is really kept.
func TestAMoveWhoseAnswerWasLostIsNotReportedAsNotMade(t *testing.T) {
	db := newRowsForTest()
	p := onBoth(db)
	s := controlPlaneOn(t, p)
	addDestination(t, s, "kept", "10.0.0.1")
	p.moveAnswerLost = true
	err := s.KeepAsRows(context.Background())
	if !errors.Is(err, ErrMoveNotConfirmed) || errors.Is(err, ErrNotMoved) {
		t.Fatalf("a move whose answer was lost was reported as %v", err)
	}
	if err := s.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := s.KeptAs(); got != "rows" {
		t.Fatalf("after reading again this control plane says the catalog is kept as %q; it is kept as rows", got)
	}
	addDestination(t, s, "after", "10.0.0.2")
	if got := names(controlPlaneOn(t, onBoth(db))); got != "[after kept]" {
		t.Fatalf("the catalog holds %s", got)
	}
}

// Going back leaves no rows behind: a release that only reads the snapshot can neither see nor erase them.
func TestGoingBackToASnapshotLeavesNoRows(t *testing.T) {
	db := newRowsForTest()
	s := controlPlaneOn(t, onBoth(db))
	ctx := context.Background()
	if err := s.KeepAsRows(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertEndpointContext(ctx, Endpoint{TenantID: "tenant_leaving", Alias: "their-database", Kind: KindNetwork, Source: SourceManual, Address: "10.7.0.1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.KeepAsSnapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if len(db.held) != 0 {
		t.Fatalf("%d rows remain after the catalog went back to a snapshot", len(db.held))
	}
	previous := controlPlaneOn(t, unnumberedForTest{db.snapshot})
	if n, err := previous.RemoveTenantContext(ctx, "tenant_leaving"); err != nil || n == 0 {
		t.Fatalf("the earlier release erased %d records (%v)", n, err)
	}
	if strings.Contains(string(db.snapshot.raw), "their-database") {
		t.Fatal("the erased organization is still in the snapshot")
	}
}

// Found in the third review. Rows left beside a snapshot are removed because the snapshot holds everything; one
// that cannot be read holds nothing, and the rows may be the only readable copy. They stay, and the request says
// what is wrong.
func TestRowsAreNotRemovedBesideASnapshotThatCannotBeRead(t *testing.T) {
	db := newRowsForTest()
	s := controlPlaneOn(t, onBoth(db))
	addDestination(t, s, "kept", "10.0.0.1")
	left := RowChange{Kind: rowEndpoint, TenantID: "tenant_x", ID: "ep-9", Record: json.RawMessage(`{"id":"ep-9"}`)}
	db.held[rowKey(left)] = left
	db.snapshot.store([]byte(`{"endpoints":"this is not a catalog"}`))
	if err := s.KeepAsSnapshot(context.Background()); !errors.Is(err, ErrSnapshotUnreadable) {
		t.Fatalf("keeping an unreadable snapshot as the catalog answered %v", err)
	}
	if len(db.held) != 1 {
		t.Fatalf("the rows beside an unreadable snapshot were removed")
	}
}

// Found in the third review. The empty object an earlier build left is read as a catalog never written where
// the catalog is loaded — and has to be where a write reads it under its lock, or the first destination added
// to such a database is refused.
func TestTheFirstWriteAfterAnEmptyObjectWasLeftIsAccepted(t *testing.T) {
	for name, store := range map[string]func(*sharedRowForTest) blobstore.Persister{
		"a store that numbers its writes": func(r *sharedRowForTest) blobstore.Persister { return &numberedForTest{row: r} },
		"a store that does not":           func(r *sharedRowForTest) blobstore.Persister { return unnumberedForTest{r} },
		"a store that can also keep rows": func(r *sharedRowForTest) blobstore.Persister { d := newRowsForTest(); d.snapshot = r; return onBoth(d) },
	} {
		row := &sharedRowForTest{}
		s := controlPlaneOn(t, store(row))
		// Left by another control plane after this one started.
		row.store([]byte(`{}`))
		if _, err := s.UpsertEndpointContext(context.Background(), Endpoint{TenantID: "tenant_x", Alias: "first", Kind: KindNetwork, Source: SourceManual, Address: "10.0.0.1"}); err != nil {
			t.Fatalf("%s: the first write was refused: %v", name, err)
		}
		if got := names(controlPlaneOn(t, store(row))); got != "[first]" {
			t.Fatalf("%s: the catalog holds %s", name, got)
		}
	}
}

// Found in the fifth review. With the snapshot lost and records still held as rows, being told to keep the store
// as a snapshot was refused — and then a control plane restarted, opened the store as empty, and the first
// destination added became the whole catalog. A snapshot never written is not an empty catalog while the rows
// hold records: a control plane does not open on it.
func TestAControlPlaneDoesNotOpenALostSnapshotAsAnEmptyCatalog(t *testing.T) {
	for name, lost := range map[string][]byte{"no snapshot": nil, "an empty object": []byte(`{}`), "an empty object with space around it": []byte(" {}\n")} {
		db := newRowsForTest()
		left := RowChange{Kind: rowEndpoint, TenantID: "tenant_x", ID: "ep-9", Record: json.RawMessage(`{"id":"ep-9","tenant_id":"tenant_x","alias":"only-copy","kind":"network","source":"manual"}`)}
		db.held[rowKey(left)] = left
		if lost != nil {
			db.snapshot.store(lost)
		}
		if err := NewStore().SetPersister(onBoth(db)); !errors.Is(err, ErrPersistence) {
			t.Errorf("%s: a control plane opened the store beside rows that hold records: %v", name, err)
		}
		// With no records in the rows, the same snapshot is a catalog never written, and it opens.
		empty := newRowsForTest()
		if lost != nil {
			empty.snapshot.store(lost)
		}
		s := NewStore()
		if err := s.SetPersister(onBoth(empty)); err != nil {
			t.Errorf("%s: a store never written did not open: %v", name, err)
			continue
		}
		addDestination(t, s, "first", "10.0.0.1")
	}
}

// Decided 2026-11-18: a deployment installed with this release keeps its catalog as rows from the first record.
func TestACatalogNeverWrittenIsKeptAsRowsFromItsFirstWrite(t *testing.T) {
	db := newRowsForTest()
	first := NewStore()
	first.KeepNewCatalogsAsRows()
	if err := first.SetPersister(onBoth(db)); err != nil {
		t.Fatal(err)
	}
	if got := first.KeptAs(); got != "snapshot" {
		t.Fatalf("before anything is written the catalog is reported kept as %q", got)
	}
	addDestination(t, first, "db", "10.0.0.1")
	if !db.rows || first.KeptAs() != "rows" {
		t.Fatalf("after the first write the catalog is kept as %q (rows in force: %v)", first.KeptAs(), db.rows)
	}
	// Another control plane, starting now, finds it as rows and writes rows.
	second := NewStore()
	second.KeepNewCatalogsAsRows()
	if err := second.SetPersister(onBoth(db)); err != nil {
		t.Fatal(err)
	}
	stored := db.stored
	addDestination(t, second, "web", "10.0.0.2")
	if db.stored-stored != 2 || second.KeptAs() != "rows" {
		t.Fatalf("the second control plane stored %d rows, kept as %q", db.stored-stored, second.KeptAs())
	}
	if err := first.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := names(first); got != "[db web]" {
		t.Fatalf("the catalog holds %s", got)
	}
}

// A catalog that already holds records as a snapshot is left as it is; so is one where the choice was not made,
// and one on a store that has no rows.
func TestACatalogAlreadyKeptAsASnapshotStaysOne(t *testing.T) {
	db := newRowsForTest()
	earlier := controlPlaneOn(t, onBoth(db)) // without the choice
	addDestination(t, earlier, "before", "10.0.0.1")
	if db.rows {
		t.Fatal("a control plane that was not told to keep new catalogs as rows moved one")
	}
	now := NewStore()
	now.KeepNewCatalogsAsRows()
	if err := now.SetPersister(onBoth(db)); err != nil {
		t.Fatal(err)
	}
	addDestination(t, now, "after", "10.0.0.2")
	if db.rows || now.KeptAs() != "snapshot" {
		t.Fatalf("a catalog that held records as a snapshot was moved to rows by a write (kept as %q)", now.KeptAs())
	}
	// A store that cannot keep rows.
	row := &sharedRowForTest{}
	plain := NewStore()
	plain.KeepNewCatalogsAsRows()
	if err := plain.SetPersister(&numberedForTest{row: row}); err != nil {
		t.Fatal(err)
	}
	addDestination(t, plain, "only", "10.0.0.3")
	if got := names(controlPlaneOn(t, &numberedForTest{row: row})); got != "[only]" {
		t.Fatalf("on a store without rows the catalog holds %s", got)
	}
}

// Found in the review of 2026-11-19: this control plane opened the catalog never written; a control plane that
// keeps it as a snapshot then wrote first; this one's next write moved that catalog to rows, and the other
// could no longer open it. Read under the store's lock, the catalog is found written and stays a snapshot.
func TestACatalogWrittenAsASnapshotSinceThisPlaneStartedIsNotMoved(t *testing.T) {
	db := newRowsForTest()
	now := NewStore()
	now.KeepNewCatalogsAsRows()
	if err := now.SetPersister(onBoth(db)); err != nil {
		t.Fatal(err)
	}
	earlier := controlPlaneOn(t, onBoth(db)) // keeps the catalog as a snapshot
	addDestination(t, earlier, "first", "10.0.0.1")
	addDestination(t, now, "second", "10.0.0.2")
	if db.rows || now.KeptAs() != "snapshot" {
		t.Fatalf("a catalog another control plane had written as a snapshot was moved to rows (kept as %q)", now.KeptAs())
	}
	if err := earlier.RefreshShared(); err != nil {
		t.Fatalf("the control plane that reads the snapshot could not read the catalog: %v", err)
	}
	if got := names(earlier); got != "[first second]" {
		t.Fatalf("the catalog holds %s", got)
	}
}
