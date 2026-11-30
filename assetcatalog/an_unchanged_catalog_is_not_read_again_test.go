package assetcatalog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// One row of the shared table. Every write of it is stamped with the next number, whoever writes.
type sharedRowForTest struct {
	mu      sync.Mutex
	raw     []byte
	present bool
	number  int64
	last    int64
	fetched int // how many times the snapshot itself was transferred
}

func (r *sharedRowForTest) store(raw []byte) {
	r.last++
	r.raw, r.present, r.number = append([]byte(nil), raw...), true, r.last
}

// A control plane that knows the number.
type numberedForTest struct {
	row *sharedRowForTest
	// the store does not carry the column
	unavailable bool
	// the next write lands and its answer is lost
	loseTheAnswer bool
}

func (p *numberedForTest) Load() ([]byte, error) {
	p.row.mu.Lock()
	defer p.row.mu.Unlock()
	p.row.fetched++
	if !p.row.present {
		return nil, nil
	}
	return append([]byte(nil), p.row.raw...), nil
}
func (p *numberedForTest) Save(b []byte) error {
	p.row.mu.Lock()
	defer p.row.mu.Unlock()
	p.row.store(b)
	return nil
}
func (p *numberedForTest) UpdateContext(_ context.Context, f func([]byte) ([]byte, error)) error {
	p.row.mu.Lock()
	defer p.row.mu.Unlock()
	p.row.fetched++
	var raw []byte
	if p.row.present {
		raw = append([]byte(nil), p.row.raw...)
	}
	out, err := f(raw)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, out) {
		p.row.store(out)
	}
	return nil
}
func (p *numberedForTest) Revision(context.Context) (int64, error) {
	if p.unavailable {
		return 0, blobstore.ErrRevisionUnavailable
	}
	p.row.mu.Lock()
	defer p.row.mu.Unlock()
	return p.row.number, nil
}
func (p *numberedForTest) LoadWithRevision(context.Context) ([]byte, int64, error) {
	if p.unavailable {
		return nil, 0, blobstore.ErrRevisionUnavailable
	}
	p.row.mu.Lock()
	defer p.row.mu.Unlock()
	p.row.fetched++
	if !p.row.present {
		return nil, 0, nil
	}
	return append([]byte(nil), p.row.raw...), p.row.number, nil
}
func (p *numberedForTest) UpdateRevisionContext(_ context.Context, edit func(int64, func() ([]byte, error)) ([]byte, bool, error)) (int64, error) {
	if p.unavailable {
		return 0, blobstore.ErrRevisionUnavailable
	}
	p.row.mu.Lock()
	defer p.row.mu.Unlock()
	number := p.row.number
	if !p.row.present {
		number = 0
	}
	out, store, err := edit(number, func() ([]byte, error) {
		p.row.fetched++
		if !p.row.present {
			return nil, nil
		}
		return append([]byte(nil), p.row.raw...), nil
	})
	if err != nil {
		return 0, err
	}
	if store {
		p.row.store(out)
	}
	if p.loseTheAnswer {
		p.loseTheAnswer = false
		return 0, errors.New("the connection was lost after the commit")
	}
	return p.row.number, nil
}

// A control plane of a release that does not know the number. The database stamps its writes all the same.
type unnumberedForTest struct{ row *sharedRowForTest }

func (p unnumberedForTest) Load() ([]byte, error) { return (&numberedForTest{row: p.row}).Load() }
func (p unnumberedForTest) Save(b []byte) error   { return (&numberedForTest{row: p.row}).Save(b) }
func (p unnumberedForTest) UpdateContext(ctx context.Context, f func([]byte) ([]byte, error)) error {
	return (&numberedForTest{row: p.row}).UpdateContext(ctx, f)
}

func controlPlaneOn(t *testing.T, p blobstore.Persister) *Store {
	t.Helper()
	s := NewStore()
	if err := s.SetPersister(p); err != nil {
		t.Fatal(err)
	}
	return s
}

func addDestination(t *testing.T, s *Store, name, address string) Endpoint {
	t.Helper()
	e, err := s.UpsertEndpointContext(context.Background(), Endpoint{TenantID: "tenant_x", Alias: name, Kind: KindNetwork, Source: SourceManual, Address: address})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func names(s *Store) string {
	var out []string
	for _, e := range s.ListEndpoints("tenant_x") {
		if !e.BuiltIn {
			out = append(out, e.Alias)
		}
	}
	return fmt.Sprint(out)
}

// Measured 2026-11-18: a control plane that does not lead fetched and read through the whole catalog on every
// list, 2.6 MB with 17,000 destinations, whether or not anything had changed.
func TestACatalogThatHasNotChangedIsNotFetchedAgain(t *testing.T) {
	row := &sharedRowForTest{}
	leader := controlPlaneOn(t, &numberedForTest{row: row})
	addDestination(t, leader, "db", "10.0.0.10")
	standby := controlPlaneOn(t, &numberedForTest{row: row})

	before := row.fetched
	for i := 0; i < 50; i++ {
		if err := standby.RefreshShared(); err != nil {
			t.Fatal(err)
		}
		if err := leader.RefreshShared(); err != nil {
			t.Fatal(err)
		}
	}
	if row.fetched != before {
		t.Fatalf("an unchanged catalog was fetched %d more times in 100 refreshes, want none", row.fetched-before)
	}

	addDestination(t, leader, "web", "10.0.0.11")
	if err := standby.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := names(standby); got != "[db web]" {
		t.Fatalf("after the leader added a destination the standby holds %s", got)
	}
	if row.fetched != before+1 {
		t.Errorf("the changed catalog was fetched %d times, want once", row.fetched-before)
	}
}

func TestTheLeaderDoesNotFetchWhatItWroteItself(t *testing.T) {
	row := &sharedRowForTest{}
	leader := controlPlaneOn(t, &numberedForTest{row: row})
	addDestination(t, leader, "first", "10.0.0.1")
	before := row.fetched
	for i := 2; i <= 30; i++ {
		addDestination(t, leader, fmt.Sprintf("d%02d", i), fmt.Sprintf("10.0.0.%d", i))
	}
	if row.fetched != before {
		t.Fatalf("the catalog was fetched %d times for 29 writes by the only writer, want none", row.fetched-before)
	}
	if got := len(controlPlaneOn(t, &numberedForTest{row: row}).ListEndpoints("tenant_x")); got < 30 {
		t.Fatalf("a control plane starting now reads %d destinations, want the 30 written", got)
	}
}

// The number is only a reason not to fetch. When another control plane wrote, this one reads what is stored
// before it changes anything, and neither write is lost.
func TestAWriteByAnotherControlPlaneIsNeverWrittenOver(t *testing.T) {
	row := &sharedRowForTest{}
	one := controlPlaneOn(t, &numberedForTest{row: row})
	two := controlPlaneOn(t, &numberedForTest{row: row})
	addDestination(t, one, "from-one", "10.0.0.1")
	addDestination(t, two, "from-two", "10.0.0.2")
	addDestination(t, one, "from-one-again", "10.0.0.3")
	fresh := controlPlaneOn(t, &numberedForTest{row: row})
	if got := names(fresh); got != "[from-one from-one-again from-two]" {
		t.Fatalf("stored catalog holds %s", got)
	}
	// And a name another control plane took is refused or made distinct here as it always was, not duplicated.
	e := addDestination(t, two, "from-one", "10.0.0.9")
	if e.Alias == "from-one" {
		t.Fatalf("a second destination was stored under a name already taken")
	}
}

// A release that does not know the number writes the same row. The database stamps that write too.
func TestAWriteByAReleaseThatDoesNotKnowTheNumberIsSeen(t *testing.T) {
	row := &sharedRowForTest{}
	current := controlPlaneOn(t, &numberedForTest{row: row})
	addDestination(t, current, "new-release", "10.0.0.1")
	previous := controlPlaneOn(t, unnumberedForTest{row})
	addDestination(t, previous, "old-release", "10.0.0.2")

	if err := current.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := names(current); got != "[new-release old-release]" {
		t.Fatalf("after a write by the previous release this control plane holds %s", got)
	}
	addDestination(t, current, "new-again", "10.0.0.3")
	if err := previous.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if got := names(previous); got != "[new-again new-release old-release]" {
		t.Fatalf("the previous release reads %s", got)
	}
}

func TestAStoreThatCannotSayIsUsedAsItAlwaysWas(t *testing.T) {
	row := &sharedRowForTest{}
	s := controlPlaneOn(t, &numberedForTest{row: row, unavailable: true})
	addDestination(t, s, "a", "10.0.0.1")
	addDestination(t, s, "b", "10.0.0.2")
	before := row.fetched
	if err := s.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	if row.fetched != before+1 {
		t.Errorf("a store that cannot say which write it holds was fetched %d times on refresh, want once", row.fetched-before)
	}
	if got := names(controlPlaneOn(t, &numberedForTest{row: row, unavailable: true})); got != "[a b]" {
		t.Fatalf("stored catalog holds %s", got)
	}
}

// A write whose answer was lost may have landed. What is held is then not the stored snapshot, and the number
// says so: the next write reads before it changes anything.
func TestAWriteWhoseAnswerWasLostIsNotWrittenOver(t *testing.T) {
	row := &sharedRowForTest{}
	p := &numberedForTest{row: row}
	s := controlPlaneOn(t, p)
	addDestination(t, s, "kept", "10.0.0.1")
	p.loseTheAnswer = true
	if _, err := s.UpsertEndpointContext(context.Background(), Endpoint{TenantID: "tenant_x", Alias: "landed", Kind: KindNetwork, Source: SourceManual, Address: "10.0.0.2"}); !errors.Is(err, ErrPersistence) {
		t.Fatalf("a write whose answer was lost was reported as %v, want not confirmed", err)
	}
	addDestination(t, s, "after", "10.0.0.3")
	if got := names(controlPlaneOn(t, &numberedForTest{row: row})); got != "[after kept landed]" {
		t.Fatalf("stored catalog holds %s; the write that landed without an answer was written over", got)
	}
}

// Not fetching must change nothing that is stored. The same administrator's actions, made through a store that
// can say which write it holds and through one that cannot, leave byte-identical snapshots after every step.
func TestNotFetchingStoresExactlyWhatFetchingStored(t *testing.T) {
	for seed := int64(1); seed <= 20; seed++ {
		r := rand.New(rand.NewSource(seed))
		rowA, rowB := &sharedRowForTest{}, &sharedRowForTest{}
		a := controlPlaneOn(t, &numberedForTest{row: rowA})
		b := controlPlaneOn(t, unnumberedForTest{rowB})
		ctx := context.Background()
		var ids, groups, services []string
		for step := 0; step < 120; step++ {
			pick := r.Intn(10)
			name := fmt.Sprintf("n%d", r.Intn(12)) // few names, so they collide
			var ea, eb error
			switch {
			case pick <= 2:
				e := Endpoint{TenantID: "tenant_x", Alias: name, Kind: KindNetwork, Source: SourceManual, Address: fmt.Sprintf("10.0.%d.%d", r.Intn(4), r.Intn(250)), Tags: []string{"t" + name}}
				var sa, sb Endpoint
				sa, ea = a.UpsertEndpointContext(ctx, e)
				sb, eb = b.UpsertEndpointContext(ctx, e)
				if ea == nil && eb == nil {
					if sa.ID != sb.ID {
						t.Fatalf("seed %d step %d: ids differ %q %q", seed, step, sa.ID, sb.ID)
					}
					ids = append(ids, sa.ID)
				}
			case pick == 3 && len(ids) > 0:
				id := ids[r.Intn(len(ids))]
				e := Endpoint{ID: id, TenantID: "tenant_x", Alias: name, Kind: KindNetwork, Source: SourceManual, Address: "10.9.9.9"}
				_, ea = a.UpsertEndpointContext(ctx, e)
				_, eb = b.UpsertEndpointContext(ctx, e)
			case pick == 4 && len(ids) > 0:
				id := ids[r.Intn(len(ids))]
				_, ea = a.DeleteEndpointContext(ctx, "tenant_x", id)
				_, eb = b.DeleteEndpointContext(ctx, "tenant_x", id)
			case pick == 5:
				g := Group{TenantID: "tenant_x", Alias: "g" + name}
				if len(ids) > 0 {
					g.StaticMembers = []string{ids[r.Intn(len(ids))]}
				}
				var ga, gb Group
				ga, ea = a.UpsertGroupContext(ctx, g)
				gb, eb = b.UpsertGroupContext(ctx, g)
				if ea == nil && eb == nil && ga.ID == gb.ID {
					groups = append(groups, ga.ID)
				}
			case pick == 6 && len(groups) > 0:
				id := groups[r.Intn(len(groups))]
				_, ea = a.DeleteGroupContext(ctx, "tenant_x", id)
				_, eb = b.DeleteGroupContext(ctx, "tenant_x", id)
			case pick == 7:
				v := Service{TenantID: "tenant_x", Alias: "s" + name, Ports: []PortProto{{Protocol: "tcp", Port: 1000 + r.Intn(50)}}}
				var va, vb Service
				va, ea = a.UpsertServiceContext(ctx, v)
				vb, eb = b.UpsertServiceContext(ctx, v)
				if ea == nil && eb == nil && va.ID == vb.ID {
					services = append(services, va.ID)
				}
			case pick == 8:
				// A device is enrolled, and sometimes an administrator names it.
				d := []EnrolledDevice{{Identity: fmt.Sprintf("device-%d", r.Intn(6)), Name: name, Platform: "windows"}}
				ra := a.SyncEnrolledEndpoints("tenant_x", d, time.Now())
				rb := b.SyncEnrolledEndpoints("tenant_x", d, time.Now())
				if len(ra) == 1 && len(rb) == 1 && r.Intn(2) == 0 {
					ra[0].Alias, rb[0].Alias = "named-"+name, "named-"+name
					_, ea = a.UpsertEndpointContext(ctx, ra[0])
					_, eb = b.UpsertEndpointContext(ctx, rb[0])
				}
			default:
				// A list on a control plane: both re-read the shared catalog.
				ea, eb = a.RefreshShared(), b.RefreshShared()
			}
			if (ea == nil) != (eb == nil) {
				t.Fatalf("seed %d step %d: one refused and the other did not: %v / %v", seed, step, ea, eb)
			}
			if !bytes.Equal(rowA.raw, rowB.raw) {
				t.Fatalf("seed %d step %d (action %d): the stored snapshots differ\nnot fetching: %s\nfetching:     %s", seed, step, pick, rowA.raw, rowB.raw)
			}
			if fmt.Sprint(a.ListEndpoints("tenant_x")) != fmt.Sprint(b.ListEndpoints("tenant_x")) || a.ConfigGeneration() != b.ConfigGeneration() {
				t.Fatalf("seed %d step %d (action %d): what the two control planes hold differs", seed, step, pick)
			}
		}
		if rowA.fetched >= rowB.fetched/4 {
			t.Errorf("seed %d: fetched %d times against %d without the number; expected far fewer", seed, rowA.fetched, rowB.fetched)
		}
	}
}

// Measured in review: removing a destination that is already gone wrote the whole catalog again, moved its
// number, and made every other control plane fetch all of it. A repeated request changes nothing and stores
// nothing.
func TestAWriteThatChangesNothingStoresNothing(t *testing.T) {
	row := &sharedRowForTest{}
	leader := controlPlaneOn(t, &numberedForTest{row: row})
	standby := controlPlaneOn(t, &numberedForTest{row: row})
	e := addDestination(t, leader, "db", "10.0.0.10")
	if _, err := leader.DeleteEndpointContext(context.Background(), "tenant_x", e.ID); err != nil {
		t.Fatal(err)
	}
	if err := standby.RefreshShared(); err != nil {
		t.Fatal(err)
	}
	number, fetched := row.number, row.fetched
	for i := 0; i < 5; i++ {
		removed, err := leader.DeleteEndpointContext(context.Background(), "tenant_x", e.ID)
		if err != nil || removed {
			t.Fatalf("removing what is already gone answered %v %v", removed, err)
		}
		if err := standby.RefreshShared(); err != nil {
			t.Fatal(err)
		}
	}
	if row.number != number {
		t.Errorf("the snapshot was stored %d more times for writes that changed nothing", row.number-number)
	}
	if row.fetched != fetched {
		t.Errorf("the catalog was fetched %d more times after writes that changed nothing", row.fetched-fetched)
	}
}
