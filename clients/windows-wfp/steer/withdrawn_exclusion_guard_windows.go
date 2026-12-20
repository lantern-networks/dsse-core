//go:build windows

package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/failclosedhold"
)

// The driver bypasses a signature-verified app by its path alone, and it keeps its previous table when a write
// does not reach it. So from the moment userspace decides a path must come out of the table until the driver has
// confirmed a table without it, the driver may still let that path's connections out without passing DSSE Edge.
// The driver is not changed (12-18): instead, nothing that runs from such a path may open a new connection in that
// time.
//
// withdrawnExclusionGuard tracks which paths the driver may still hold (every path of every table written since
// the last write it confirmed) and blocks each one that the next table leaves out, BEFORE that table is written
// (R4-1: a block placed only once a write had failed came too late for a launch the driver's hold had already
// let go). Whatever the reason a path leaves (its file changed, it failed the periodic re-verification, its place
// became changeable, its rule went, the table's cap), the block is there first.
//
// It only ever stops NEW connections of those paths: it ends no process and cuts no connection that is already
// open (see failclosedhold.AppBlocker). When a block cannot be placed, that is said, and it is tried again on
// every sweep; the process is let run.
//
// On a fail-closed endpoint the blocks outlive this agent (the driver keeps its table when the agent dies); the
// next agent starts from the blocks it finds and lifts each once the driver has taken a table without its path,
// including the first table it writes after the restart.

// pathBlocker is what places the blocks (failclosedhold.AppBlocker; a fake in tests).
type pathBlocker interface {
	Block(ntPath string) error
	Unblock(ntPath string) error
	Close() error
}

// newPathBlocker makes the blocker. outliveAgent: the endpoint is fail-closed.
var newPathBlocker = func(outliveAgent bool) pathBlocker { return failclosedhold.NewAppBlocker(outliveAgent) }

// pathBlocksLeftBehind lists the paths an earlier agent left blocked.
var pathBlocksLeftBehind = failclosedhold.AppBlocksInPlace

type withdrawnExclusionGuard struct {
	mu        sync.Mutex
	blocker   pathBlocker
	driverMay map[string]string // lower-case NT path -> NT path: paths the driver may hold now
	blocked   map[string]string // lower-case NT path -> NT path: paths blocked now
}

// newWithdrawnExclusionGuard starts from the table the capture last wrote (initial) and the blocks an earlier
// agent left (inherited). initialApplied: the driver confirmed that table, so it holds nothing else; otherwise it
// may still hold the inherited paths (it kept the dead agent's table), and their blocks stay.
func newWithdrawnExclusionGuard(b pathBlocker, initial, inherited []string, initialApplied bool) *withdrawnExclusionGuard {
	g := &withdrawnExclusionGuard{blocker: b, driverMay: map[string]string{}, blocked: map[string]string{}}
	for _, nt := range initial {
		g.driverMay[strings.ToLower(nt)] = nt
	}
	for _, nt := range inherited {
		k := strings.ToLower(nt)
		g.blocked[k] = nt
		if !initialApplied {
			g.driverMay[k] = nt
		}
	}
	g.mu.Lock()
	g.liftLocked(setOf(initial), "the first table this agent wrote")
	g.mu.Unlock()
	return g
}

func setOf(paths []string) map[string]bool {
	m := map[string]bool{}
	for _, nt := range paths {
		m[strings.ToLower(nt)] = true
	}
	return m
}

// withdrawalPendingError says which withdrawn paths the driver may still bypass, and which of them are not
// blocked either.
type withdrawalPendingError struct {
	paths, unblocked []string
}

func (e *withdrawalPendingError) Error() string {
	s := fmt.Sprintf("the driver has not confirmed the withdrawal of %d signature exclusion(s) (%s); new connections from them are blocked until it does",
		len(e.paths), baseNames(e.paths))
	if len(e.unblocked) > 0 {
		s += fmt.Sprintf(", except %s, which could not be blocked and is NOT protected", baseNames(e.unblocked))
	}
	return s
}

func baseNames(paths []string) string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, baseName(p))
	}
	return strings.Join(out, ", ")
}

// leavingLocked lists the paths the driver may hold that wanted leaves out. Caller holds g.mu.
func (g *withdrawnExclusionGuard) leavingLocked(wanted map[string]bool) map[string]string {
	out := map[string]string{}
	for k, nt := range g.driverMay {
		if !wanted[k] {
			out[k] = nt
		}
	}
	return out
}

// beforeWrite blocks every path the driver may hold that next leaves out. It is called before next is written.
func (g *withdrawnExclusionGuard) beforeWrite(next []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, nt := range g.leavingLocked(setOf(next)) {
		_ = g.blockLocked(k, nt, "before the table without it is written")
	}
}

// afterWrite records how a write of the table next went and brings the blocks in line: every path the driver
// may hold that next leaves out stays blocked (placed now if it could not be before); a block whose path the
// driver no longer holds, or that is wanted in the table again (a file that passed verification), is lifted. It
// reports the withdrawals still pending.
//
// writeErr != nil: the driver may have kept its old table or taken next, so it may hold either.
// applied: the driver took next. Neither (the capture is disarmed or closed): nothing is known to have changed.
func (g *withdrawnExclusionGuard) afterWrite(next []string, applied bool, writeErr error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case writeErr != nil:
		for _, nt := range next {
			g.driverMay[strings.ToLower(nt)] = nt
		}
	case applied:
		g.driverMay = map[string]string{}
		for _, nt := range next {
			g.driverMay[strings.ToLower(nt)] = nt
		}
	}
	wanted := setOf(next)
	var pending, unblocked []string
	why := "the table write was not confirmed"
	if writeErr != nil {
		why = "the table write failed: " + writeErr.Error()
	}
	for k, nt := range g.leavingLocked(wanted) {
		pending = append(pending, nt)
		if err := g.blockLocked(k, nt, why); err != nil {
			unblocked = append(unblocked, nt)
		}
	}
	g.liftLocked(wanted, "")
	if len(pending) == 0 {
		return nil
	}
	sort.Strings(pending)
	sort.Strings(unblocked)
	return &withdrawalPendingError{paths: pending, unblocked: unblocked}
}

// retryLifts tries again to lift the blocks a write the driver took made unnecessary, when lifting them failed.
// table is the table the driver took. A block whose path the driver may still hold is not touched.
func (g *withdrawnExclusionGuard) retryLifts(table []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.blocked) == 0 {
		return
	}
	g.liftLocked(setOf(table), "")
}

// liftLocked lifts every block whose path the driver no longer holds or that is wanted again. first names the
// write, when the blocks were left by an earlier agent. Caller holds g.mu.
func (g *withdrawnExclusionGuard) liftLocked(wanted map[string]bool, first string) {
	for k, nt := range g.blocked {
		if _, may := g.driverMay[k]; may && !wanted[k] {
			continue
		}
		if err := g.blocker.Unblock(nt); err != nil {
			fmt.Fprintf(os.Stderr, "steer_capture: could not lift the block on %s (%v); its new connections stay refused, tried again on the next table write\n", nt, err)
			continue
		}
		delete(g.blocked, k)
		switch {
		case wanted[k]:
			fmt.Printf("steer_capture: lifted the block on %s: the file there passed verification and is in the exclusion table\n", nt)
		case first != "":
			fmt.Printf("steer_capture: lifted the block an earlier agent left on %s: the driver took %s, which does not hold its exclusion; its connections are steered to DSSE Edge\n", nt, first)
		default:
			fmt.Printf("steer_capture: lifted the block on %s: the driver took a table without its exclusion; its connections are steered to DSSE Edge again\n", nt)
		}
	}
}

// blockLocked places the block for one path if it is not there yet. Caller holds g.mu.
func (g *withdrawnExclusionGuard) blockLocked(k, nt, why string) error {
	if _, ok := g.blocked[k]; ok {
		return nil
	}
	if err := g.blocker.Block(nt); err != nil {
		fmt.Fprintf(os.Stderr, "steer_capture: ★ could NOT block %s (%v): it is NOT protected — the driver may still exclude it from steering, so a process from it may connect without passing DSSE Edge; the block is tried again on every sweep (%v)\n", nt, err, exactAppResolveEvery)
		return err
	}
	g.blocked[k] = nt
	fmt.Printf("steer_capture: ★ blocking new connections from %s: its signature exclusion is being withdrawn and the driver has not yet confirmed a table without it (%s), so its connections could leave without passing DSSE Edge; the table is written again on every sweep (%v) and the block lifts when the driver takes it\n",
		nt, why, exactAppResolveEvery)
	return nil
}

// guardLaunch is the process-creation check, made after the image was decided and before the process is let run:
// if the driver may still exclude this path and the table does not want it, the block must be in place (it is
// placed now if an earlier attempt failed). It reports whether the path is such a path, and whether it is blocked.
// wanted is called only for such a path, so an ordinary launch costs one map lookup.
func (g *withdrawnExclusionGuard) guardLaunch(nt string, wanted func() []string) (stale, blocked bool) {
	k := strings.ToLower(nt)
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, may := g.driverMay[k]; !may {
		return false, false
	}
	for _, w := range wanted() {
		if strings.ToLower(w) == k {
			return false, false
		}
	}
	return true, g.blockLocked(k, g.driverMay[k], "an earlier write was not confirmed") == nil
}

// hasBlocks reports whether any block is in place.
func (g *withdrawnExclusionGuard) hasBlocks() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.blocked) > 0
}

// pendingSummary is for the write-failure log line.
func (g *withdrawnExclusionGuard) pendingSummary() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.blocked) == 0 {
		return ""
	}
	var b []string
	for _, nt := range g.blocked {
		b = append(b, nt)
	}
	sort.Strings(b)
	return fmt.Sprintf(" — %d withdrawn path(s) stay blocked until a write succeeds: %s", len(b), baseNames(b))
}

// close ends this agent's hold on the blocks. Fail-open, that removes them; fail-closed, they stay for the next
// agent (an administrator's stop lifts them: see releaseWithdrawnExclusionBlocks).
func (g *withdrawnExclusionGuard) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.blocker.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "steer_capture: closing the withdrawn-exclusion blocks: %v\n", err)
	}
	g.blocked = map[string]string{}
}

// releaseAppBlocks lifts every withdrawn-exclusion block on the machine. A variable so the tests can watch it.
var releaseAppBlocks = failclosedhold.ReleaseAppBlocks

// releaseWithdrawnExclusionBlocks lifts every withdrawn-exclusion block on the machine. For an administrator's
// stop of the agent (pass-through by design) and dsse-steer --mode recover: after either, the driver holds no
// table an agent wrote.
func releaseWithdrawnExclusionBlocks(when string) error {
	paths, err := releaseAppBlocks()
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "steer_capture: ★ could not lift every withdrawn-exclusion block %s: %v (found: %s)\n", when, err, baseNames(paths))
		return err
	case len(paths) > 0:
		fmt.Printf("steer_capture: lifted %d withdrawn-exclusion block(s) %s: %s\n", len(paths), when, baseNames(paths))
	}
	return nil
}
