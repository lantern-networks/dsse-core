package main

import (
	"context"
	"sync"
	"time"
)

// configuration_is_read_between_writes.go — the bundle every Edge pulls is assembled while no administrator's
// change is in flight, instead of being thrown away whenever one landed.
//
// ★★★ "REFUSE IF ANYTHING CHANGED" MADE DELIVERY DEPEND ON HOW BUSY THE ADMINISTRATORS WERE (measured
// 2026-11-17, three regions). The bundle is read section by section from stores that change independently, so
// the handler took the configuration's generation before and after and answered 503 "configuration changed
// while preparing the bundle; retry" when the two differed. With three administrative writes a second and a
// configuration of thirteen thousand destinations, assembling took longer than the gap between two writes:
// every pull of every Edge was refused for 33 minutes. Rules that had been saved were not enforced, and the
// Console — which lists what the Edge holds — showed none of them beside "saved".
//
// What the refusal protects is real: sections read at different moments can describe a configuration no
// administrator ever wrote (a rule from after a change beside a group from before it). So the two kinds of
// work take turns instead. Administrative writes run together with one another; assemblies run together with
// one another; neither kind starts while the other is running, and neither is let in ahead of the other kind
// once that one is waiting, so a stream of either cannot hold the other out.
//
// What does NOT pass through here are the facts the deployment records about itself — a device enrolled, a
// connector moved, a sign-in granted. Each is one fact in one section, they arrive at the fleet's own rate, and
// a bundle that carries one of them a poll early is the bundle the next poll would have carried. An assembly
// that ran between writes is therefore served even when the generation moved, under the generation taken
// BEFORE its first read: an Edge applies a bundle only when its number is newer, so a bundle that holds more
// than its number says is fetched again on the next poll, and one that held less could be kept forever.
type configurationTurns struct {
	mu sync.Mutex
	// active is whose turn it is while running > 0.
	active  configurationWork
	running int
	waiting [2]int
	// wake is closed and replaced whenever a turn may have become available.
	wake chan struct{}
	// uninvited counts the work that stopped waiting and went ahead. An assembly that sees it move cannot say
	// it ran between writes.
	uninvited uint64
	// writesOutOfTurn is how many administrative writes that went ahead without their turn are running now.
	writesOutOfTurn int
}

type configurationWork int

const (
	administrativeWrite configurationWork = iota
	bundleAssembly
)

// How long each kind waits for its turn before going ahead without one. Neither is a limit on the work: a write
// that goes ahead is carried out, and an assembly that goes ahead is judged the way every assembly used to be.
// They exist so that one stuck request of either kind degrades the other to its previous behaviour instead of
// stopping it.
var (
	administrativeWriteWaitsForAssembly = 10 * time.Second
	bundleAssemblyWaitsForWrites        = 5 * time.Second
)

var theConfigurationTurns = newConfigurationTurns()

func newConfigurationTurns() *configurationTurns {
	return &configurationTurns{wake: make(chan struct{})}
}

type configurationTurn struct {
	turns *configurationTurns
	// inTurn is false for work that went ahead without waiting any longer.
	inTurn bool
	// uninvitedAtStart is the count when this turn began.
	uninvitedAtStart uint64
	// writeOutOfTurn is set for an administrative write that went ahead without its turn: it is counted as
	// running until it ends.
	writeOutOfTurn bool
	// besideAWrite is set for a turn that began while such a write was running.
	besideAWrite bool
	done         bool
}

// begin waits for a turn of the given kind, for at most limit, and reports whether it got one.
func (t *configurationTurns) begin(ctx context.Context, work configurationWork, limit time.Duration) *configurationTurn {
	other := 1 - work
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	t.mu.Lock()
	t.waiting[work]++
	for {
		// In turn when nothing runs, or when the same kind runs and the other kind is not waiting behind it.
		if t.running == 0 || (t.active == work && t.waiting[other] == 0) {
			t.waiting[work]--
			t.active = work
			t.running++
			turn := &configurationTurn{turns: t, inTurn: true, uninvitedAtStart: t.uninvited, besideAWrite: t.writesOutOfTurn > 0}
			t.mu.Unlock()
			return turn
		}
		wake := t.wake
		t.mu.Unlock()
		select {
		case <-wake:
			t.mu.Lock()
		case <-deadline.C:
			return t.goAhead(work)
		case <-ctx.Done():
			return t.goAhead(work)
		}
	}
}

func (t *configurationTurns) goAhead(work configurationWork) *configurationTurn {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.waiting[work]--
	t.uninvited++
	t.signalLocked() // whoever waited behind this one looks again
	turn := &configurationTurn{turns: t, uninvitedAtStart: t.uninvited}
	if work == administrativeWrite {
		// ★ IT IS RUNNING UNTIL IT ENDS, NOT ONLY AT THE MOMENT IT BEGAN. Counting the start alone let the
		// next assembly begin while this write was still changing things, find the count where it had left
		// it, and conclude that no write could have run beside it.
		t.writesOutOfTurn++
		turn.writeOutOfTurn = true
	}
	return turn
}

func (t *configurationTurns) signalLocked() {
	close(t.wake)
	t.wake = make(chan struct{})
}

// end gives the turn back. It is safe to call more than once.
func (c *configurationTurn) end() {
	if c == nil || c.done {
		return
	}
	c.done = true
	t := c.turns
	if c.writeOutOfTurn {
		t.mu.Lock()
		t.writesOutOfTurn--
		t.mu.Unlock()
		return
	}
	if !c.inTurn {
		return
	}
	t.mu.Lock()
	t.running--
	t.signalLocked()
	t.mu.Unlock()
}

// ranBetweenWrites reports whether no administrative write can have run during this assembly: it had its turn,
// no write that went ahead out of turn was running when it began or is running now, and none went ahead since.
func (c *configurationTurn) ranBetweenWrites() bool {
	if c == nil || !c.inTurn || c.besideAWrite {
		return false
	}
	c.turns.mu.Lock()
	defer c.turns.mu.Unlock()
	return c.turns.uninvited == c.uninvitedAtStart && c.turns.writesOutOfTurn == 0
}

type insideAnAdministrativeWriteKey struct{}

// beginAdministrativeWrite takes a write's turn for the request, unless the request is already inside one: a
// handler that dispatches to another administrative route must not wait behind an assembly that is waiting for
// the handler itself.
func beginAdministrativeWrite(ctx context.Context) (context.Context, func()) {
	if ctx.Value(insideAnAdministrativeWriteKey{}) != nil {
		return ctx, func() {}
	}
	turn := theConfigurationTurns.begin(ctx, administrativeWrite, administrativeWriteWaitsForAssembly)
	return context.WithValue(ctx, insideAnAdministrativeWriteKey{}, true), turn.end
}
