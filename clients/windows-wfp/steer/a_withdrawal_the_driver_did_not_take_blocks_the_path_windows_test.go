//go:build windows

package main

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// When a verified file is replaced and the write that takes its exclusion out of the driver fails, the driver
// keeps the old table and would still let that path's connections out without passing DSSE Edge. Nothing that
// runs from that path may connect until a later write goes through; a replacement that passes verification
// itself is not stopped; a write that goes through stops nothing.

// fakeDriver is the driver's exclusion table: a failed write leaves it as it was.
type fakeDriver struct {
	table   *atomic.Pointer[[]string]
	held    []string
	failing int // writes still to fail
	writes  int
}

func (d *fakeDriver) write() (bool, error) {
	d.writes++
	if d.failing > 0 {
		d.failing--
		return false, errors.New("DeviceIoControl: the device is not ready")
	}
	d.held = append([]string(nil), *d.table.Load()...)
	return true, nil
}

func (d *fakeDriver) holds(nt string) bool {
	for _, p := range d.held {
		if strings.EqualFold(p, nt) {
			return true
		}
	}
	return false
}

type fakeBlocker struct {
	blocked map[string]bool
	fail    bool
	closed  bool
	placed  int // blocks placed, ever
}

func newFakeBlocker() *fakeBlocker { return &fakeBlocker{blocked: map[string]bool{}} }

func (b *fakeBlocker) Block(nt string) error {
	if b.fail {
		return errors.New("FwpmFilterAdd0: 0x80320010")
	}
	b.blocked[strings.ToLower(nt)] = true
	b.placed++
	return nil
}
func (b *fakeBlocker) Unblock(nt string) error { delete(b.blocked, strings.ToLower(nt)); return nil }
func (b *fakeBlocker) Close() error            { b.closed = true; b.blocked = map[string]bool{}; return nil }

// connection is where a new connection from nt goes: refused by the block, out directly under the driver's
// exclusion, or to DSSE Edge.
func connection(d *fakeDriver, b *fakeBlocker, nt string) string {
	switch {
	case b.blocked[strings.ToLower(nt)]:
		return "refused"
	case d.holds(nt):
		return "direct"
	default:
		return "edge"
	}
}

type r31Rig struct {
	f   *fakeFiles
	b   *appBypass
	s   *verifiedAppStore
	drv *fakeDriver
	bl  *fakeBlocker
	pub *exactAppPublisher
}

func newR31Rig(t *testing.T) *r31Rig {
	r := &r31Rig{f: useFakeFiles(t), b: newMatcher(), s: newVerifiedAppStore(), bl: newFakeBlocker()}
	table := &atomic.Pointer[[]string]{}
	empty := []string{}
	table.Store(&empty)
	r.drv = &fakeDriver{table: table}
	r.pub = newExactAppPublisher(r.s, table, r.drv.write, r.bl, nil, true)
	return r
}

var r31Rules = []string{"signed:tool.exe"}

// r31Path is one of the three ways an image is decided, run through the real publisher. It returns whether the
// image was admitted and the withdrawal's result.
type r31Path struct {
	name   string
	decide func(r *r31Rig, pid uint32) (bool, error)
}

func r31Paths() []r31Path {
	now := time.Unix(1_800_000_000, 0)
	return []r31Path{
		{"periodic scan", func(r *r31Rig, _ uint32) (bool, error) {
			prev := runningImages
			runningImages = func() []runningImage { return []runningImage{{win32: toolWin32, nt: toolNT}} }
			defer func() { runningImages = prev }()
			e0, before := r.s.get(toolNT)
			err := scanRunningIntoStore(r.b, r31Rules, r.s, now, r.pub.publish)
			_ = r.pub.publish() // the sweep's own write after the scan
			e1, after := r.s.get(toolNT)
			return after && (!before || e1.stamp != e0.stamp), err
		}},
		{"learn-on-steer", func(r *r31Rig, _ uint32) (bool, error) {
			ok, err := learnFromSteeredFlow(r.b, r31Rules, r.s, steeredApp{win32: toolWin32, nt: toolNT}, now, r.pub.publish)
			if ok {
				_ = r.pub.publish()
			}
			return ok, err
		}},
		{"process creation", func(r *r31Rig, pid uint32) (bool, error) {
			return decideLaunch(r.b, r31Rules, r.s, r.pub, pid, toolWin32, toolNT), nil
		}},
	}
}

// startSigned admits the signed tool.exe and has the driver take it.
func startSigned(t *testing.T, r *r31Rig, p r31Path) {
	t.Helper()
	placeFile(r.f, r.b, stampN(1), true)
	if ok, _ := p.decide(r, 1); !ok || !r.drv.holds(toolNT) {
		t.Fatalf("the signed file was not admitted and written (driver holds %v)", r.drv.held)
	}
	if got := connection(r.drv, r.bl, toolNT); got != "direct" {
		t.Fatalf("the verified file's connection: %s, want direct (its exclusion)", got)
	}
}

func TestAReplacedFileCannotConnectWhileTheDriverKeepsItsExclusion(t *testing.T) {
	for _, p := range r31Paths() {
		t.Run(p.name, func(t *testing.T) {
			r := newR31Rig(t)
			startSigned(t, r, p)

			// The program ended; an unsigned file is put at the same path, and the withdrawal's write fails.
			placeFile(r.f, r.b, stampN(2), false)
			r.drv.failing = 1
			if p.name == "periodic scan" {
				r.drv.failing = 2 // the withdrawal, and the sweep's own write right after it
			}
			admitted, werr := p.decide(r, 2)
			if admitted {
				t.Fatal("the unsigned replacement was admitted")
			}
			if !r.drv.holds(toolNT) {
				t.Fatal("rig: the failed write must leave the driver's old table")
			}
			if werr == nil && p.name != "process creation" {
				t.Error("the failed withdrawal was not returned to the caller")
			}
			if got := connection(r.drv, r.bl, toolNT); got != "refused" {
				t.Fatalf("its first connection: %s, want refused (the driver still excludes the path)", got)
			}

			// Every later launch while the driver keeps the exclusion: still refused.
			for pid := uint32(3); pid <= 4; pid++ {
				decideLaunch(r.b, r31Rules, r.s, r.pub, pid, toolWin32, toolNT)
				if got := connection(r.drv, r.bl, toolNT); got != "refused" {
					t.Fatalf("launch %d: %s, want refused", pid, got)
				}
			}

			// The sweep's retry goes through: the block lifts and the next launch goes to DSSE Edge.
			if err := r.pub.publish(); err != nil {
				t.Fatalf("the retry: %v", err)
			}
			if r.drv.holds(toolNT) {
				t.Fatal("the retry did not take the exclusion out")
			}
			decideLaunch(r.b, r31Rules, r.s, r.pub, 5, toolWin32, toolNT)
			if got := connection(r.drv, r.bl, toolNT); got != "edge" {
				t.Fatalf("after the retry: %s, want edge", got)
			}
			if len(r.bl.blocked) != 0 {
				t.Fatalf("blocks left: %v", r.bl.blocked)
			}
		})
	}
}

// The write keeps failing across sweeps: the block stays, and each sweep writes again.
func TestTheBlockStaysWhileTheWriteKeepsFailing(t *testing.T) {
	r := newR31Rig(t)
	p := r31Paths()[2]
	startSigned(t, r, p)
	placeFile(r.f, r.b, stampN(2), false)
	r.drv.failing = 3
	p.decide(r, 2)
	before := r.drv.writes
	for i := 0; i < 2; i++ {
		if err := r.pub.publish(); err == nil {
			t.Fatal("a failed write reported success")
		}
		if got := connection(r.drv, r.bl, toolNT); got != "refused" {
			t.Fatalf("sweep %d: %s", i, got)
		}
	}
	if r.drv.writes-before != 2 {
		t.Fatalf("each sweep must write again: %d writes", r.drv.writes-before)
	}
	if err := r.pub.publish(); err != nil || connection(r.drv, r.bl, toolNT) != "edge" {
		t.Fatalf("after the write went through: %v %s", err, connection(r.drv, r.bl, toolNT))
	}
}

func TestAReplacementThatPassesIsNotStopped(t *testing.T) {
	for _, p := range r31Paths() {
		t.Run(p.name, func(t *testing.T) {
			r := newR31Rig(t)
			startSigned(t, r, p)
			placeFile(r.f, r.b, stampN(3), true) // a new version, signed
			r.drv.failing = 1                    // the withdrawal fails; the readmission's write goes through
			if ok, _ := p.decide(r, 2); !ok {
				t.Fatal("the signed replacement was not admitted again")
			}
			if got := connection(r.drv, r.bl, toolNT); got != "direct" {
				t.Fatalf("the signed replacement: %s", got)
			}
		})
	}
	// Even when every write fails, a file that passed is not blocked: it is wanted in the table.
	r := newR31Rig(t)
	p := r31Paths()[2]
	startSigned(t, r, p)
	placeFile(r.f, r.b, stampN(3), true)
	r.drv.failing = 10
	p.decide(r, 2)
	if len(r.bl.blocked) != 0 {
		t.Fatalf("a verified replacement was stopped: %v", r.bl.blocked)
	}
}

func TestAWithdrawalTheDriverTookStopsNothing(t *testing.T) {
	for _, p := range r31Paths() {
		t.Run(p.name, func(t *testing.T) {
			r := newR31Rig(t)
			startSigned(t, r, p)
			placeFile(r.f, r.b, stampN(2), false)
			if _, werr := p.decide(r, 2); werr != nil {
				t.Fatalf("a withdrawal the driver took returned %v", werr)
			}
			if got := connection(r.drv, r.bl, toolNT); got != "edge" || len(r.bl.blocked) != 0 {
				t.Fatalf("after a good withdrawal: %s, blocked %v", got, r.bl.blocked)
			}
		})
	}
}

func TestTheSameFileTwiceStopsNothing(t *testing.T) {
	for _, p := range r31Paths() {
		t.Run(p.name, func(t *testing.T) {
			r := newR31Rig(t)
			startSigned(t, r, p)
			writes := r.drv.writes
			r.drv.failing = 10 // would fail, were anything written
			p.decide(r, 2)
			if r.drv.writes != writes || len(r.bl.blocked) != 0 || r.bl.placed != 0 {
				t.Fatalf("the unchanged file: writes %d -> %d, blocked %v, placed %d", writes, r.drv.writes, r.bl.blocked, r.bl.placed)
			}
			if got := connection(r.drv, r.bl, toolNT); got != "direct" {
				t.Fatalf("the unchanged file: %s", got)
			}
		})
	}
}

// When the block itself cannot be placed, the launch is still let run (the callback holds only a process ID, and
// the driver's hold may already have run out), nothing is ended, and every sweep tries the block again.
func TestWhenTheBlockCannotBePlacedTheLaunchRunsAndTheSweepRetries(t *testing.T) {
	for _, p := range r31Paths() {
		t.Run(p.name, func(t *testing.T) {
			r := newR31Rig(t)
			startSigned(t, r, p)
			placeFile(r.f, r.b, stampN(2), false)
			r.drv.failing = 10
			r.bl.fail = true
			out := captureStdouterr(t, func() {
				p.decide(r, 2)
				decideLaunch(r.b, r31Rules, r.s, r.pub, 9, toolWin32, toolNT)
			})
			if !strings.Contains(out, "tool.exe (pid 9) is NOT protected") {
				t.Fatalf("the unprotected launch was not reported:\n%s", out)
			}
			if got := connection(r.drv, r.bl, toolNT); got != "direct" {
				t.Fatalf("rig: with no block and the old table the connection is %s", got)
			}
			r.bl.fail = false
			_ = r.pub.publish() // the next sweep: the write still fails, the block is placed now
			if got := connection(r.drv, r.bl, toolNT); got != "refused" {
				t.Fatalf("after the block could be placed: %s", got)
			}
		})
	}
}

// The driver may hold what the capture wrote when it started (a restarted capture): the guard starts from it.
func TestTheGuardStartsFromWhatTheCaptureWrote(t *testing.T) {
	bl := newFakeBlocker()
	table := &atomic.Pointer[[]string]{}
	start := []string{toolNT}
	table.Store(&start)
	drv := &fakeDriver{table: table, held: []string{toolNT}, failing: 1}
	pub := newExactAppPublisher(newVerifiedAppStore(), table, drv.write, bl, nil, true)
	if err := pub.publish(); err == nil {
		t.Fatal("a failed write with a path the driver may hold reported nothing")
	}
	if got := connection(drv, bl, toolNT); got != "refused" {
		t.Fatalf("a path from the capture's own table: %s", got)
	}
	pub.close()
	if !bl.closed {
		t.Fatal("closing the publisher must end the blocks")
	}
}

// A disarmed capture (not applied, no error) changes nothing the guard knows: a block stays until a write
// is applied.
func TestADisarmedCaptureKeepsTheBlock(t *testing.T) {
	r := newR31Rig(t)
	p := r31Paths()[2]
	startSigned(t, r, p)
	placeFile(r.f, r.b, stampN(2), false)
	r.drv.failing = 1
	p.decide(r, 2)
	disarmed := true
	write := r.pub.write
	r.pub.write = func() (bool, error) {
		if disarmed {
			return false, nil
		}
		return write()
	}
	if err := r.pub.publish(); err == nil || connection(r.drv, r.bl, toolNT) != "refused" {
		t.Fatalf("while disarmed: %v %s", err, connection(r.drv, r.bl, toolNT))
	}
	disarmed = false
	if err := r.pub.publish(); err != nil || connection(r.drv, r.bl, toolNT) != "edge" {
		t.Fatalf("after the rearm: %v %s", err, connection(r.drv, r.bl, toolNT))
	}
}
