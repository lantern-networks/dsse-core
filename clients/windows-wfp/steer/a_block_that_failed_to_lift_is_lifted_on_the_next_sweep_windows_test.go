//go:build windows

package main

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

// familyBlocker is a blocker with one row per address family, like the real one (IPv4 and IPv6). An Unblock
// deletes each row it can; a family listed in failLift refuses its next deletions.
type familyBlocker struct {
	rows     map[string][2]bool // lower-case NT path -> IPv4 row, IPv6 row
	failLift [2]int             // deletions still to refuse, per family
	unblocks int
}

func newFamilyBlocker() *familyBlocker { return &familyBlocker{rows: map[string][2]bool{}} }

func (b *familyBlocker) Block(nt string) error {
	b.rows[strings.ToLower(nt)] = [2]bool{true, true}
	return nil
}

func (b *familyBlocker) Unblock(nt string) error {
	b.unblocks++
	k := strings.ToLower(nt)
	r := b.rows[k]
	var errs []error
	for i := range r {
		if !r[i] {
			continue
		}
		if b.failLift[i] > 0 {
			b.failLift[i]--
			errs = append(errs, errors.New("FwpmFilterDeleteByKey0: 0x80320017"))
			continue
		}
		r[i] = false
	}
	if r[0] || r[1] {
		b.rows[k] = r
	} else {
		delete(b.rows, k)
	}
	return errors.Join(errs...)
}

func (b *familyBlocker) Close() error { return nil }

// liftRig: the driver held tool.exe; a withdrawal's write failed, so tool.exe is blocked; the next write goes
// through, but lifting the block fails.
type liftRig struct {
	drv *fakeDriver
	bl  *familyBlocker
	pub *exactAppPublisher
}

func newLiftRig(t *testing.T, failLift [2]int) *liftRig {
	t.Helper()
	bl := newFamilyBlocker()
	table := &atomic.Pointer[[]string]{}
	start := []string{toolNT}
	table.Store(&start)
	drv := &fakeDriver{table: table, held: []string{toolNT}, failing: 1}
	pub := newExactAppPublisher(newVerifiedAppStore(), table, drv.write, bl, nil, true)
	if err := pub.publish(); err == nil { // the withdrawal: the store is empty, the write fails
		t.Fatal("rig: the failed withdrawal reported nothing")
	}
	if _, ok := bl.rows[strings.ToLower(toolNT)]; !ok {
		t.Fatal("rig: the path the driver may hold was not blocked")
	}
	bl.failLift = failLift
	if err := pub.publish(); err != nil { // the retry goes through; the lift fails
		t.Fatalf("rig: the retry: %v", err)
	}
	if drv.holds(toolNT) {
		t.Fatal("rig: the driver still holds the path")
	}
	return &liftRig{drv: drv, bl: bl, pub: pub}
}

// R5-4: the driver took the table without the path, but lifting the block failed once. The next sweep lifts it,
// without writing the table again; after that the same table writes and lifts nothing.
func TestABlockThatFailedToLiftIsLiftedOnTheNextSweep(t *testing.T) {
	r := newLiftRig(t, [2]int{1, 1})
	if _, ok := r.bl.rows[strings.ToLower(toolNT)]; !ok {
		t.Fatal("rig: the failed lift took the block away")
	}
	writes, unblocks := r.drv.writes, r.bl.unblocks
	out := captureStdouterr(t, func() {
		if err := r.pub.publish(); err != nil {
			t.Fatalf("the next sweep: %v", err)
		}
	})
	if len(r.bl.rows) != 0 {
		t.Fatalf("the block is still in place after the next sweep: %v", r.bl.rows)
	}
	if !strings.Contains(out, "lifted the block on "+toolNT) {
		t.Fatalf("the lift was not reported:\n%s", out)
	}
	if r.drv.writes != writes {
		t.Fatalf("the table was written again to lift a block: %d writes", r.drv.writes-writes)
	}
	if r.bl.unblocks != unblocks+1 {
		t.Fatalf("lifts tried on the next sweep: %d, want 1", r.bl.unblocks-unblocks)
	}
	for i := 0; i < 3; i++ {
		if err := r.pub.publish(); err != nil {
			t.Fatalf("sweep %d: %v", i, err)
		}
	}
	if r.drv.writes != writes || r.bl.unblocks != unblocks+1 {
		t.Fatalf("the same table with nothing to lift: %d writes, %d lifts", r.drv.writes-writes, r.bl.unblocks-unblocks-1)
	}
}

// One family's row fails to lift, the other's goes: in the end neither is left.
func TestWhenOnlyOneFamilyFailsToLiftBothGoInTheEnd(t *testing.T) {
	for _, fam := range []struct {
		name string
		fail [2]int
	}{{"IPv4", [2]int{1, 0}}, {"IPv6", [2]int{0, 1}}, {"IPv6 twice", [2]int{0, 2}}} {
		t.Run(fam.name, func(t *testing.T) {
			r := newLiftRig(t, fam.fail)
			left := r.bl.rows[strings.ToLower(toolNT)]
			if left[0] == (fam.fail[0] == 0) || left[1] == (fam.fail[1] == 0) {
				t.Fatalf("rig: after the failed lift the rows are %v", left)
			}
			for i := 0; i < 3; i++ {
				_ = r.pub.publish()
			}
			if len(r.bl.rows) != 0 {
				t.Fatalf("rows left: %v", r.bl.rows)
			}
		})
	}
}

// A write that fails, or that the capture does not apply, keeps the block: the lift-only retry never lifts a
// path the driver may still hold.
func TestAFailedOrUnappliedWriteKeepsTheBlock(t *testing.T) {
	for _, c := range []struct {
		name  string
		write func(d *fakeDriver) func() (bool, error)
	}{
		{"the write fails", func(d *fakeDriver) func() (bool, error) {
			return func() (bool, error) { d.writes++; return false, errors.New("DeviceIoControl: the device is not ready") }
		}},
		{"the write is not applied", func(d *fakeDriver) func() (bool, error) {
			return func() (bool, error) { d.writes++; return false, nil }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			bl := newFamilyBlocker()
			table := &atomic.Pointer[[]string]{}
			start := []string{toolNT}
			table.Store(&start)
			drv := &fakeDriver{table: table, held: []string{toolNT}}
			pub := newExactAppPublisher(newVerifiedAppStore(), table, c.write(drv), bl, nil, true)
			for i := 0; i < 4; i++ {
				_ = pub.publish()
				if _, ok := bl.rows[strings.ToLower(toolNT)]; !ok {
					t.Fatalf("sweep %d: the block went while the driver may still hold the path", i)
				}
			}
			if bl.unblocks != 0 {
				t.Fatalf("lifts tried while the driver may hold the path: %d", bl.unblocks)
			}
			if drv.writes != 4 {
				t.Fatalf("each sweep must write again: %d writes", drv.writes)
			}
		})
	}
}
