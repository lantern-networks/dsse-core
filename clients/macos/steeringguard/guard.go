// Package steeringguard keeps a Mac that fails closed closed while its network extension is gone.
//
// The macOS transparent proxy that steers this Mac's traffic lives in a system extension. When that process
// stops unexpectedly, macOS goes on diverting new connections to it for a few seconds and then lets them leave
// the Mac directly — not steered, not inspected — until the agent app has started the tunnel again. About 6 s
// were measured on a real Mac (2026-11-25), on a device set to fail closed. Nothing macOS offers a transparent
// proxy closes that window: includeAllNetworks stopped all traffic, connected or not.
//
// So the extension keeps a connection open to this guard, a root daemon, and says what it is doing. The
// connection closes when the extension's process ends, whatever ends it. When it closes and the extension had
// not said it was told to stop, the extension is gone: the guard puts packet-filter rules in place that refuse
// what the extension carries — new TCP connections and UDP 443 — from every socket not owned by root, and takes
// them out when an extension says it is carrying this Mac's traffic again.
//
// A connection the rules refuse must never be left able to leave later. One whose first packet the filter merely
// drops goes on retrying it, and macOS decides whether to divert a connection to the extension when the
// connection starts, not when it retries: once the rules come out, the retried packet leaves the Mac directly,
// around the extension that has just come back. Measured on a Mac (2026-12-02): an IPv4 connection started while
// closed connected directly 0.5 s after the rules came out, and the filter's own refusal (a reset, or ICMP) never
// reached the application.
//
// So nothing the rules refuse is dropped without a trace. Its first packet — a new TCP connection, or UDP 443 —
// is routed to the loopback interface and the filter keeps state for it, and the state goes on sending the
// connection's later packets there after the rules are out: the rules come out, the states stay, and the guard
// keeps the filter on until the filter holds no state at all (Release). Where the guard holds a port on the
// family's loopback address, a TCP connection is redirected to it there and answered with a reset, reading
// nothing: refused at once. Where it holds none — it could not have one yet, or it is leaving and has taken its
// redirects out (Rules(local, RefusalPorts{})) — the connection goes to the loopback interface and no further,
// until a retry meets a redirect again or it gives up. UDP 443 always does: nothing refuses it, and the
// application waits (as it does for the QUIC the extension drops while it carries traffic).
//
// The guard holds its ports for as long as it runs, so no other program can be handed what was refused: a
// program listening on the wildcard address of the same port loses to the guard's listener on the exact address
// (measured on a Mac, 2026-12-02), and a port merely left closed could be taken by any program listening on the
// wildcard address, which macOS lets any user do even below 1024. So the rules redirect a family only while the
// guard holds its port, it asks for a port it lacks again every second, and when it starts it points the rules an
// earlier run left at its own ports before anything else.
//
// What it does not guard (decided 2026-12-01):
//   - a device installed to let traffic out when no Edge can be reached (fail-open, a laboratory setting);
//   - a stop an administrator caused: turning steering off, uninstalling, turning the extension off in System
//     Settings. Each needs an administrator, and the extension is told to stop;
//   - root's own traffic and name lookups. Root can remove the product anyway, and the extension, coming back,
//     may need both to reach its Edge.
//
// AN UPGRADE IS GUARDED (decided 2026-12-05: a device that fails closed lets nothing out uninspected during an
// upgrade either).
// Installing another version replaces the extension, and macOS stops the old one with a reason it also gives an
// administrator turning the extension off in System Settings (5, measured on a Mac 2026-12-05; 16 is documented
// for it too), so the reason cannot tell the two apart; and the package stops this guard before it replaces it,
// so the old extension may end while no guard hears it. Measured: two connections left uninspected during one
// version replacement. So the package says "upgrading to=<version>" before it stops this guard. If an extension
// that fails closed is carrying traffic, the guard closes then — what the extension carries is diverted before
// the filter and goes on — and writes the version down (HoldStore); the guard that starts next reads it, and
// only an extension of that version saying it carries traffic opens the Mac again. An extension of another
// version, the old one coming back to say it still steers, does not. `dsse-steering off` still opens it.
//
// It holds the rules until an extension is carrying traffic again, an administrator turns steering off, the
// product is removed, or the Mac restarts (the rules live in the kernel's memory only).
package steeringguard

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Where things are. The extension's side names the same socket (DsseSteeringGuardClient.swift); a test holds the
// two together.
const (
	// SocketDirectory only root can enter; the socket in it is the guard's only input.
	SocketDirectory = "/var/run/dsse-steering-guard"
	SocketPath      = SocketDirectory + "/guard.sock"
	// TokenPath holds the reference `pfctl -E` handed back while the rules are in place. /var/run is emptied at
	// a restart, as the packet filter is.
	TokenPath = SocketDirectory + "/pf-token"
	// Anchor is where the rules live: under com.apple, which macOS's own /etc/pf.conf evaluates, so the main
	// ruleset is never rewritten.
	Anchor = "com.apple/dsse.steering-guard"
	// UnexpectedStopsPath counts the extension's unexpected stops; the extension reads it for its report.
	UnexpectedStopsPath = "/Library/Application Support/Dsse/steering-guard/unexpected_stops.json"
	// UpgradeHoldPath names the version an upgrade is installing while the guard holds the Mac closed for it.
	// Beside the token, so a restart forgets both together with the rules.
	UpgradeHoldPath = SocketDirectory + "/upgrade-hold"
)

// What the extension says, one line each.
const (
	lineSteering      = "steering"
	lineStandingAside = "standing_aside"
	lineStopping      = "stopping"
	// The package says this, as root, before it stops the guard to install another version.
	lineUpgrading = "upgrading"
	// lineCannotCarry takes the fields of lineSteering.
	lineCannotCarry = "cannot_carry"
)

// MaxLine bounds one line from the extension. The longest it sends is a few dozen bytes.
const MaxLine = 256

// Kind is what the extension is doing.
type Kind int

const (
	// Steering: it carries this Mac's traffic now.
	Steering Kind = iota + 1
	// StandingAside: it started and, on purpose, carries nothing (this device is not enrolled, its key cannot be
	// used). Only the device's own files decide that, and only root writes them.
	StandingAside
	// Stopping: macOS told it to stop.
	Stopping
	// Upgrading: the package is about to install another version (not the extension: the installer, as root).
	Upgrading
	// CannotCarry: this device has enrolled and the extension could not take its traffic; it is about to end so
	// that it is started again. Said INSTEAD of Steering by an extension that would otherwise have had to claim
	// it carries — and acted on when it is said, not when the connection closes (see said).
	CannotCarry
)

// Message is one thing the extension says.
type Message struct {
	Kind Kind
	// FailOpen (Steering): this device was installed to let traffic out when no Edge can be reached.
	FailOpen bool
	// Version (Steering): the extension's version, "<short>+<build>"; empty from an extension that does not say it.
	// Version (Upgrading): the version the package installs, in the same form.
	Version string
	// Reason (Stopping): the NEProviderStopReason macOS gave.
	Reason int
	// Since (Steering, StandingAside): when this extension BEGAN what it says, in seconds since 1970; 0 from an
	// extension that does not say. An extension repeats its line on every new connection to the guard, with the
	// same Since — which is how a line from before an upgrade's hold is told from one after it (see said).
	Since int64
}

// Line is the message as the extension sends it, without its newline.
func (m Message) Line() string {
	switch m.Kind {
	case Steering, CannotCarry:
		word := lineSteering
		if m.Kind == CannotCarry {
			word = lineCannotCarry
		}
		line := word + " fail_open=" + strconv.FormatBool(m.FailOpen)
		if m.Version != "" {
			line += " version=" + m.Version
		}
		return line + sinceField(m.Since)
	case StandingAside:
		return lineStandingAside + sinceField(m.Since)
	case Stopping:
		return lineStopping + " reason=" + strconv.Itoa(m.Reason)
	case Upgrading:
		return lineUpgrading + " to=" + m.Version
	}
	return ""
}

func sinceField(since int64) string {
	if since <= 0 {
		return ""
	}
	return " since=" + strconv.FormatInt(since, 10)
}

// aVersion says whether v can be a version as the package and the extension write it: "<short>+<build>",
// digits, letters, dots, plus, minus and underscore, at most 64 of them.
func aVersion(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || strings.ContainsRune(".+-_", r)) {
			return false
		}
	}
	return true
}

// ParseLine reads one line. Anything else is an error: a line this guard does not understand is never taken
// for one it does.
func ParseLine(line string) (Message, error) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return Message{}, errors.New("an empty line")
	}
	value := func(key string) (string, bool) {
		if len(fields) != 2 || !strings.HasPrefix(fields[1], key+"=") {
			return "", false
		}
		return strings.TrimPrefix(fields[1], key+"="), true
	}
	// since=<seconds>, last, on the two lines that carry it; digits only, and not zero.
	var since int64
	if n := len(fields); n >= 2 && (fields[0] == lineSteering || fields[0] == lineStandingAside || fields[0] == lineCannotCarry) {
		if v, found := strings.CutPrefix(fields[n-1], "since="); found {
			parsed, err := strconv.ParseInt(v, 10, 64)
			if err != nil || parsed <= 0 || len(v) > 12 || strings.TrimLeft(v, "0123456789") != "" {
				return Message{}, fmt.Errorf("a line this guard does not read: %q", line)
			}
			since = parsed
			fields = fields[:n-1]
		}
	}
	switch fields[0] {
	case lineSteering, lineCannotCarry:
		kind := Steering
		if fields[0] == lineCannotCarry {
			kind = CannotCarry
		}
		// fail_open, then the version where the extension says it (an earlier extension does not).
		version := ""
		if len(fields) == 3 {
			v, found := strings.CutPrefix(fields[2], "version=")
			if !found || !aVersion(v) {
				break
			}
			version = v
			fields = fields[:2]
		}
		v, ok := value("fail_open")
		if !ok {
			break
		}
		failOpen, err := strconv.ParseBool(v)
		if err != nil || (v != "true" && v != "false") {
			break
		}
		return Message{Kind: kind, FailOpen: failOpen, Version: version, Since: since}, nil
	case lineStandingAside:
		if len(fields) == 1 {
			return Message{Kind: StandingAside, Since: since}, nil
		}
	case lineStopping:
		v, ok := value("reason")
		if !ok {
			break
		}
		reason, err := strconv.Atoi(v)
		if err != nil || reason < 0 {
			break
		}
		return Message{Kind: Stopping, Reason: reason}, nil
	case lineUpgrading:
		v, ok := value("to")
		if !ok || !aVersion(v) {
			break
		}
		return Message{Kind: Upgrading, Version: v}, nil
	}
	return Message{}, fmt.Errorf("a line this guard does not read: %q", line)
}

// stopsAnAdministratorCauses are the NEProviderStopReason values only an administrator's action leads to,
// among those macOS gives on its own: 5 provider disabled, 9 configuration disabled, 10 configuration removed
// (macOS removes it when the extension is turned off in System Settings), 11 superseded and 16 app update
// (another version). Every other stop is guarded like a crash: a network change, sleep or a failure is not an
// administrator turning steering off.
//
// 1 (user initiated) is not among them: it is what the agent app's own stop gives, and the app stops the tunnel
// only for `dsse-steering off` and `dsse-uninstall`, which leave root's approval while they run. A reason is not
// proof of who stopped the extension, so for that one the guard asks for the approval itself (Guard.closed).
var stopsAnAdministratorCauses = map[int]bool{5: true, 9: true, 10: true, 11: true, 16: true}

// StopAnAdministratorCaused says whether a stop with this reason was an administrator's doing.
func StopAnAdministratorCaused(reason int) bool { return stopsAnAdministratorCauses[reason] }

// Ending is what a connection leaves behind when it closes: the last thing the extension said about carrying
// traffic, and whether it said it was stopping after that. The two are kept apart because a stop says nothing
// about whether the extension was carrying traffic, or whether its device fails open.
type Ending struct {
	// Carrying is the last Steering or StandingAside said on the connection; nil if it said neither.
	Carrying *Message
	// Stopping is a Stopping said after Carrying; nil if none.
	Stopping *Message
}

// Unguarded says whether a connection ending so leaves this Mac unsteered on a device that fails closed:
// its extension was carrying traffic, fails closed, and ended without a stop only an administrator leads to.
func Unguarded(e Ending) bool {
	if e.Carrying == nil || e.Carrying.Kind != Steering || e.Carrying.FailOpen {
		return false
	}
	return e.Stopping == nil || !StopAnAdministratorCaused(e.Stopping.Reason)
}

// PacketFilter is what the guard asks of the kernel's packet filter.
type PacketFilter interface {
	// Close puts the rules in place and makes sure the filter is on.
	Close() error
	// Open takes the rules out — and nothing else: the state the filter keeps for what they refused stays, and
	// so does the filter's being on.
	Open() error
	// Release gives back what Close took to keep the filter on, once the rules are out and the filter holds no
	// state that could still be carrying a connection they refused. Until then, and when there is nothing to
	// give back, it does nothing. Asked every second while open.
	Release() error
	// Closed says whether the rules are in place now — left by an earlier run of the guard, say.
	Closed() (bool, error)
	// Refresh keeps rules that are in place current with this Mac's own addresses, which they let through, and
	// with the refusal ports this run holds, which they send refused connections to.
	Refresh() error
}

// HoldStore keeps the version an upgrade is installing while the guard holds the Mac closed for it, so the guard
// that starts after the upgrade holds it too. Load gives "" when no upgrade is held.
type HoldStore interface {
	Load() (string, error)
	Save(version string) error
	Clear() error
}

// A HoldStore that also knows WHEN the hold it keeps was written says so; the guard that finds a hold at start
// takes that as when the hold began.
type holdSince interface{ Since() (time.Time, error) }

type noHoldStore struct{}

func (noHoldStore) Load() (string, error) { return "", nil }
func (noHoldStore) Save(string) error     { return nil }
func (noHoldStore) Clear() error          { return nil }

// Guard is the decision and the state; the daemon around it supplies the connections and the clock.
type Guard struct {
	mu   sync.Mutex
	pf   PacketFilter
	logf func(format string, args ...any)
	// approval says whether an administrator is turning steering off or uninstalling right now.
	approval func() bool
	// stopped records an unexpected stop, for the device's report.
	stopped func(at time.Time)
	now     func() time.Time

	// want is what the guard has decided; applied is what the filter holds as far as the guard knows. They
	// differ only while the filter refuses, and every tick tries again.
	want    bool
	applied bool
	live    map[*conversation]struct{}
	// releaseFailure is the last reason Release gave, said once until it changes.
	releaseFailure string
	// holdFor is the version an upgrade is installing while the Mac is held closed for it; "" when none is.
	holdFor string
	// holdBegan is when that hold began. Only an extension that began what it says AFTER it ends the hold.
	holdBegan time.Time
	hold      HoldStore
}

// Options builds a Guard.
type Options struct {
	PF       PacketFilter
	Logf     func(format string, args ...any)
	Approval func() bool
	Stopped  func(at time.Time)
	Now      func() time.Time
	// Hold keeps an upgrade's hold across this guard being replaced; nil keeps it in memory only.
	Hold HoldStore
}

// New makes a guard and adopts what the filter holds: rules an earlier run put in place stay until an
// extension says it is carrying traffic again.
func New(o Options) *Guard {
	g := &Guard{pf: o.PF, logf: o.Logf, approval: o.Approval, stopped: o.Stopped, now: o.Now,
		live: map[*conversation]struct{}{}}
	if g.logf == nil {
		g.logf = func(string, ...any) {}
	}
	if g.approval == nil {
		g.approval = func() bool { return false }
	}
	if g.stopped == nil {
		g.stopped = func(time.Time) {}
	}
	if g.now == nil {
		g.now = time.Now
	}
	g.hold = o.Hold
	if g.hold == nil {
		g.hold = noHoldStore{}
	}
	closed, err := g.pf.Closed()
	switch {
	case err != nil:
		g.logf("could not read whether the packet filter holds this guard's rules (%v); treating it as holding none", err)
	case closed:
		g.want, g.applied = true, true
		g.logf("the packet filter holds this guard's rules from an earlier run; they stay until an extension carries this Mac's traffic again")
		// They may send refused connections to the earlier run's refusal ports, which nothing holds now that it is
		// gone: point them at this run's before anything else. Tick tries again if the filter refuses.
		if err := g.pf.Refresh(); err != nil {
			g.logf("could not point the rules an earlier run left at this run's refusal ports: %v", err)
		}
	}
	// An upgrade the guard before this one held the Mac for: held here too, until that version carries traffic.
	switch held, err := g.hold.Load(); {
	case err != nil:
		g.logf("could not read whether an upgrade holds this Mac (%v); holding none", err)
	case held != "":
		g.holdFor = held
		g.holdBegan = g.now()
		if dated, ok := g.hold.(holdSince); ok {
			if at, err := dated.Since(); err == nil && !at.IsZero() && at.Before(g.holdBegan) {
				g.holdBegan = at
			}
		}
		g.logf("an upgrade to %s holds this Mac closed until that version carries its traffic", held)
		if !g.want {
			g.want = true
			g.applyLocked()
		}
	}
	return g
}

// conversation is one connection from an extension.
type conversation struct {
	ending Ending
}

// carrying says whether the extension on this connection says it is carrying traffic and has not said it is
// stopping.
func (c *conversation) carrying() bool {
	return c.ending.Carrying != nil && c.ending.Carrying.Kind == Steering && c.ending.Stopping == nil
}

func (g *Guard) open(c *conversation) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.live[c] = struct{}{}
}

// said takes a line into the guard's decision, and reports whether it may be answered (Heard). Every line is
// answered once taken, except CannotCarry on a device that fails closed: that one is answered only when the
// rules are in the packet filter.
func (g *Guard) said(c *conversation, m Message) (answer string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	answer = Heard
	switch m.Kind {
	case CannotCarry:
		// ★★ CLOSED WHEN IT IS SAID, AND ANSWERED WHEN IT IS CLOSED (2026-12-07, eighth review). An extension that
		// enrolled and cannot take the Mac's traffic used to say it was steering and end, relying on the guard to
		// close when the connection dropped. The guard's answer came before that — so a guard restarted between
		// its answer and the drop had answered, closed nothing, and kept nothing to close on. Here the Mac is
		// closed first; the rules stay in the kernel through a restart of the guard (New adopts them) until an
		// extension carries the traffic; and only then is the extension answered and free to end. If the packet
		// filter refuses, nothing is answered: the extension asks again and Tick tries again.
		c.ending = Ending{}
		//
		// ★ AND THE ANSWER IS ABOUT THIS LINE AND ABOUT A MAC THAT IS REALLY CLOSED (ninth review). It names the
		// line it answers (its `since`), so an answer to something said earlier on the connection is not taken
		// for it. And it is given only when the rules are consulted for what leaves the Mac (Effective): the
		// packet filter takes rules into an anchor nothing evaluates without complaint, and "loaded" was being
		// answered as "closed".
		if m.FailOpen {
			g.logf("an extension says %q on a device installed to fail open: not closed", m.Line())
			return LeftOpen + sinceField(m.Since)
		}
		g.logf("an extension says %q: closing until an extension carries this Mac's traffic", m.Line())
		if !g.want || !g.applied {
			g.want = true
			g.applyLocked()
		}
		if !g.want || !g.applied {
			return ""
		}
		if sure, ok := g.pf.(interface{ Effective() error }); ok {
			if err := sure.Effective(); err != nil {
				// The rules may have been taken out of the anchor under the guard (tenth review): load them again,
				// and answer only if the Mac is then closed.
				if cerr := g.pf.Close(); cerr == nil {
					err = sure.Effective()
				}
				if err != nil {
					g.logf("★ the rules are loaded and this Mac is NOT closed (%v): the extension is not told it is", err)
					return ""
				}
				g.logf("the rules were not where they belong; loaded again, and this Mac is closed")
			}
		}
		return Closed + sinceField(m.Since)
	case Steering, StandingAside:
		c.ending = Ending{Carrying: &m}
		if g.holdFor != "" {
			// Only the version the upgrade installs ends the hold: the old extension, still running and finding the
			// new guard, says it steers too, and is about to be replaced. An extension that stands aside on
			// purpose is the new one (the old one was carrying traffic when the hold began).
			if m.Kind == Steering && m.Version != g.holdFor {
				g.logf("an extension says %q while this Mac is held for the upgrade to %s: staying closed", m.Line(), g.holdFor)
				return
			}
			// ★★ AND ONLY ONE THAT BEGAN AFTER THE HOLD (2026-12-07, seventh review). Installing the same build
			// again — a profile issued again, placed beside the same package — holds for a version the extension
			// ALREADY RUNNING has. It reconnects to this guard and repeats its line, the version matches, and the
			// hold ended while that instance was about to be stopped and started: the moment the hold exists for.
			// A line says when what it says began; one from before the hold, or that does not say, is the
			// instance being replaced.
			if m.Since <= g.holdBegan.Unix() {
				g.logf("an extension says %q, which began before this Mac was held for the upgrade to %s (or does "+
					"not say when): it is the one being replaced — staying closed", m.Line(), g.holdFor)
				return
			}
			g.logf("the upgrade to %s is done (an extension says %q)", g.holdFor, m.Line())
			g.endHoldLocked()
		}
		if g.want {
			g.logf("an extension says %q: opening", m.Line())
			g.want = false
			g.applyLocked()
		}
	case Stopping:
		c.ending.Stopping = &m
		g.logf("an extension says %q", m.Line())
	case Upgrading:
		failsClosed := false
		for other := range g.live {
			if other.carrying() && !other.ending.Carrying.FailOpen {
				failsClosed = true
			}
		}
		if !failsClosed && g.holdFor == "" {
			g.logf("an upgrade to %s begins and no extension that fails closed carries this Mac's traffic: nothing to hold", m.Version)
			return
		}
		g.holdFor = m.Version
		g.holdBegan = g.now()
		if err := g.hold.Save(m.Version); err != nil {
			g.logf("could not write down the upgrade to %s (%v); the guard that starts next will not hold for it", m.Version, err)
		}
		g.logf("an upgrade to %s begins while an extension that fails closed carries this Mac's traffic: "+
			"closing until that version carries it (what the extension carries goes on)", m.Version)
		if !g.want {
			g.want = true
			g.applyLocked()
		}
	}
	return answer
}

// endHoldLocked forgets an upgrade's hold, here and in the store.
func (g *Guard) endHoldLocked() {
	g.holdFor = ""
	if err := g.hold.Clear(); err != nil {
		g.logf("could not clear the upgrade's hold (%v); the guard that starts next would hold this Mac again", err)
	}
}

func (g *Guard) closed(c *conversation) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.live, c)
	if g.holdFor != "" {
		// Held for an upgrade: closed already, and the old extension ending is what the upgrade does.
		return
	}
	if !Unguarded(c.ending) {
		return
	}
	for other := range g.live {
		if other.carrying() {
			// Another extension still carries traffic: this one alone ending is not the Mac going unsteered.
			return
		}
	}
	if g.approval() {
		g.logf("the extension is gone while an administrator is turning steering off; not closing")
		return
	}
	if c.ending.Stopping == nil {
		// Ended without being told to stop: what the device reports as an unexpected stop. A stop macOS asked
		// for (sleep, a network change) is guarded the same way but is not one.
		g.stopped(g.now())
	}
	if g.want {
		return
	}
	last := c.ending.Carrying
	if c.ending.Stopping != nil {
		last = c.ending.Stopping
	}
	g.logf("the extension that carried this Mac's traffic is gone (last said %q): closing", last.Line())
	g.want = true
	g.applyLocked()
}

// Tick is called every second. It retries what the filter refused, keeps closed rules current, gives the filter
// back once open and nothing refused can be left in it, and opens while an administrator is turning steering off (decided 2026-12-01: `dsse-steering off` is how an administrator lets a Mac whose
// extension does not come back reach the network again).
func (g *Guard) Tick() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.want && g.approval() {
		g.logf("an administrator is turning steering off: opening")
		g.want = false
		if g.holdFor != "" {
			g.endHoldLocked()
		}
	}
	if g.want != g.applied {
		g.applyLocked()
	}
	if g.want && g.applied {
		// A Mac's addresses change under it (a new network, IPv6's temporary addresses); connections to the
		// Mac itself must go on reaching it while it is closed.
		if err := g.pf.Refresh(); err != nil {
			g.logf("could not bring the rules up to date with this Mac's addresses: %v", err)
		}
	}
	if !g.want && !g.applied {
		// Open: the filter stays on while it may hold a connection the rules refused (Release decides), across a
		// restart of the guard too.
		err := g.pf.Release()
		failure := ""
		if err != nil {
			failure = err.Error()
		}
		if failure != "" && failure != g.releaseFailure {
			g.logf("could not give back the packet filter: %v", err)
		}
		g.releaseFailure = failure
	}
}

// Closing says whether the guard has decided to hold the rules.
func (g *Guard) Closing() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.want
}

func (g *Guard) applyLocked() {
	if g.want == g.applied {
		return
	}
	var err error
	if g.want {
		err = g.pf.Close()
	} else {
		err = g.pf.Open()
	}
	if err != nil {
		g.logf("the packet filter refused (%v); trying again in a second", err)
		return
	}
	g.applied = g.want
	if g.applied {
		g.logf("closed: new TCP connections and UDP 443 from sockets not owned by root are refused")
	} else {
		g.logf("open")
	}
}

// Serve answers extensions on l until it closes. peerIsRoot is asked about every connection; one that is not
// root's is closed unread.
func (g *Guard) Serve(l net.Listener, peerIsRoot func(net.Conn) bool) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go g.converse(conn, peerIsRoot)
	}
}

func (g *Guard) converse(conn net.Conn, peerIsRoot func(net.Conn) bool) {
	defer conn.Close()
	if peerIsRoot == nil || !peerIsRoot(conn) {
		g.logf("refused a connection that is not root's")
		return
	}
	c := &conversation{}
	g.open(c)
	defer g.closed(c)
	// Answers are written beside the reading, never in its way: an extension that does not read them (every one
	// before this, and any that is stuck) must not hold up, or end, the conversation its lines arrive on.
	answers := make(chan string, 4)
	defer close(answers)
	go func() {
		for answer := range answers {
			if _, err := conn.Write([]byte(answer + "\n")); err != nil {
				for range answers {
				}
				return
			}
		}
	}()
	r := bufio.NewReaderSize(conn, MaxLine)
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				g.logf("an extension sent a line longer than %d bytes; closing its connection", MaxLine)
			}
			return
		}
		m, perr := ParseLine(strings.TrimSuffix(string(line), "\n"))
		if perr != nil {
			g.logf("%v; closing its connection", perr)
			return
		}
		answer := g.said(c, m)
		if answer == "" {
			continue
		}
		// The line has been taken into the guard's decision: say so. An extension about to end itself waits for
		// this before it goes (a line merely written to the socket may never be read by a guard that is going
		// away), and one that does not wait leaves it unread. Never waited on here.
		select {
		case answers <- answer:
		default: // an extension that is not reading its answers is not waiting for one
		}
	}
}

// Heard is what the guard answers each line it has taken. A line saying the extension cannot carry is answered
// instead with Closed or LeftOpen (a device installed to fail open), followed by that line's `since=`.
const (
	Heard    = "heard"
	Closed   = "closed"
	LeftOpen = "left_open"
)

// LocalTable names the table of this Mac's own addresses in the guard's anchor.
const LocalTable = "dsse_local"

// RefusalPorts are the ports on 127.0.0.1 and ::1 the guard listens on to refuse what the rules send there. 0 is
// a family the guard holds no port for: the rules send it nowhere (Rules).
type RefusalPorts struct {
	IPv4, IPv6 int
}

// Refusers are the guard's refusal ports, held for as long as it runs: a listener on 127.0.0.1 and one on ::1, at
// ports the kernel picks, each answering every connection with a reset (RefuseConnections). Holding the port is
// what makes the redirect safe: macOS lets any user listen on any port of the wildcard address, and only an
// exact-address listener that already holds the port keeps everyone else off it.
type Refusers struct {
	mu     sync.Mutex
	listen func(network, address string) (net.Listener, error)
	logf   func(format string, args ...any)
	held   RefusalPorts
	failed [2]string
}

// NewRefusers holds nothing yet; Hold takes the ports.
func NewRefusers(listen func(network, address string) (net.Listener, error), logf func(format string, args ...any)) *Refusers {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Refusers{listen: listen, logf: logf}
}

// Hold listens on each family it does not hold a port for yet, and says the ports it holds. It is asked every
// time the rules are made, so a port that could not be had is tried again until it is.
func (r *Refusers) Hold() RefusalPorts {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, at := range []struct {
		network, address string
		port             *int
	}{{"tcp4", "127.0.0.1:0", &r.held.IPv4}, {"tcp6", "[::1]:0", &r.held.IPv6}} {
		if *at.port != 0 {
			continue
		}
		l, err := r.listen(at.network, at.address)
		if err == nil {
			if tcp, ok := l.Addr().(*net.TCPAddr); ok && tcp.Port != 0 {
				*at.port = tcp.Port
				r.failed[i] = ""
				go RefuseConnections(l)
				r.logf("refusing on %s", l.Addr())
				continue
			}
			l.Close()
			err = fmt.Errorf("the listener has no port")
		}
		if r.failed[i] != err.Error() {
			r.failed[i] = err.Error()
			r.logf("★ cannot hold a refusal port on %s (%v): new TCP connections of that family go to the loopback "+
				"interface and no further, and wait instead of failing at once, until one is held", at.address, err)
		}
	}
	return r.held
}

// Rules are what the guard puts in place, given this Mac's own addresses (LocalAddresses) and the ports the guard
// refuses on (RefuseConnections). Only what the extension carries is refused: new outbound TCP connections and
// UDP 443 (the extension claims both, and drops QUIC). Connections already open, replies to connections into
// this Mac, and the other UDP the extension never carries go on as before.
//
// Root's sockets pass, stateless so its connections that were open before go on too: the extension coming back
// is root's, and so are the daemons a Mac needs to stay a Mac. So do name lookups through mDNSResponder, which
// the extension coming back needs to find its Edge.
//
// Every refusal routes the first packet to the loopback interface and keeps state, which goes on sending the
// connection's later packets there once the rules are out (see the package comment: a packet merely dropped
// leaves a connection that leaves directly later). A TCP connection is redirected there to the guard's refusal
// port, only a port the guard holds — one it does not hold is one another program can listen on — so a family it
// holds no port for, and every family once it is leaving, gets no redirect: its connections go to the loopback
// interface and no further. UDP 443 is never redirected. Connections meant for this Mac — loopback, or one of its
// own addresses — go out on the loopback interface too, so the redirect leaves alone anything addressed to the
// table of this Mac's own addresses. A negated list would not do: pf expands "! { a, b }" into one rule per
// address, and every address is "not a" or "not b".
func Rules(local []netip.Addr, refuse RefusalPorts) string {
	table := []string{"127.0.0.0/8", "::1"}
	for _, a := range local {
		table = append(table, a.String())
	}
	rules := []string{"table <" + LocalTable + "> const { " + strings.Join(table, ", ") + " }"}
	families := []struct {
		family, loopback string
		port             int
	}{{"inet", "127.0.0.1", refuse.IPv4}, {"inet6", "::1", refuse.IPv6}}
	for _, f := range families {
		if f.port > 0 {
			rules = append(rules, "rdr pass on lo0 "+f.family+" proto tcp from any to ! <"+LocalTable+"> -> "+f.loopback+" port "+strconv.Itoa(f.port))
		}
	}
	rules = append(rules,
		"pass out quick on lo0 all no state",
		"pass out quick proto { tcp, udp } all user root no state",
		"pass out quick proto tcp to any port 53 user _mdnsresponder no state",
	)
	for _, f := range families {
		rules = append(rules,
			"pass out quick route-to (lo0 "+f.loopback+") "+f.family+" proto tcp all flags S/SA keep state",
			"pass out quick route-to (lo0 "+f.loopback+") "+f.family+" proto udp to any port 443 keep state")
	}
	return strings.Join(rules, "\n") + "\n"
}

// RefuseConnections answers every connection on l with a reset, reading nothing, until l is closed. The guard runs
// it on its refusal ports for as long as it runs.
func RefuseConnections(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0) // a reset, not an orderly close
		}
		_ = c.Close()
	}
}

// LocalAddresses are this Mac's own addresses, from its interfaces, for the table Rules lets through. IPv6
// link-local addresses are left out: they need a zone the table cannot hold, and a connection to one's own
// link-local address while the Mac is closed is refused like any other.
func LocalAddresses(addrs []net.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsUnspecified() || ip.IsLoopback() || (ip.Is6() && ip.IsLinkLocalUnicast()) {
			continue
		}
		if !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// EnableToken reads the reference `pfctl -E` hands back ("Token : 1234…"), which `pfctl -X` returns.
func EnableToken(output string) (string, error) {
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "Token" {
			continue
		}
		token := strings.TrimSpace(value)
		if _, err := strconv.ParseUint(token, 10, 64); err != nil {
			return "", fmt.Errorf("pfctl -E handed back a token that is not a number: %q", token)
		}
		return token, nil
	}
	return "", errors.New("pfctl -E handed back no token")
}

// StateCount reads how many states the filter holds from `pfctl -s info` ("current entries"). The guard gives the
// filter back only at none: any state may be one carrying a connection its rules refused.
func StateCount(info string) (int, error) {
	for _, line := range strings.Split(info, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "current" && fields[1] == "entries" {
			n, err := strconv.Atoi(fields[2])
			if err != nil || n < 0 {
				return 0, fmt.Errorf("pfctl -s info gave the state table as %q", line)
			}
			return n, nil
		}
	}
	return 0, errors.New("pfctl -s info did not say how many states the filter holds")
}

// FilterEnabled reads whether the filter is on from `pfctl -s info` ("Status: Enabled …").
func FilterEnabled(info string) bool {
	for _, line := range strings.Split(info, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "Status:" {
			return fields[1] == "Enabled"
		}
	}
	return false
}

// MainRulesetEvaluatesTheAnchor says whether the main ruleset (`pfctl -s rules`) evaluates the anchors under
// com.apple, where the guard's rules live. macOS's own /etc/pf.conf does; one an administrator replaced may
// not, and then the guard's rules are loaded and never consulted — said in the log, not taken on trust.
func MainRulesetEvaluatesTheAnchor(rules string) bool {
	return hasLine(rules, `anchor "com.apple/*"`)
}

// MainRulesetSendsEveryPacketToTheAnchor says whether the main ruleset (`pfctl -s rules`) is one this guard can
// vouch for: its FIRST filter rule is `anchor "com.apple/*" all`, as on a Mac whose /etc/pf.conf was not changed.
//
// ★★ THE NAME OF THE ANCHOR IS NOT ENOUGH (2026-12-07, seventh review). The packet filter evaluates an anchor only
// for packets that match the rule that calls it, and stops at the first `quick` rule a packet matches. So a
// main ruleset that calls the anchor for inbound packets only (`anchor "com.apple/*" in all`), or on one
// interface, or after a rule that passes outbound traffic `quick`, names the anchor and sends none of what the
// guard refuses through it. The guard's own rules are `quick`, so nothing AFTER the call can undo them; what
// comes BEFORE it, and how it is called, decides everything. Rather than judge every ruleset an administrator
// can write, this accepts the one form it knows — the call first, for every packet — and answers false for the
// rest: an upgrade then keeps the extension that is carrying the Mac's traffic and tells the administrator why.
// Lines that are not filter rules (normalisation: scrub-anchor, scrub; queueing: dummynet-anchor, dummynet) may
// precede it.
func MainRulesetSendsEveryPacketToTheAnchor(rules string) bool {
	for _, line := range strings.Split(rules, "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if line == "" {
			continue
		}
		switch strings.Fields(line)[0] {
		case "scrub-anchor", "scrub", "dummynet-anchor", "dummynet":
			continue
		}
		return line == `anchor "com.apple/*" all`
	}
	return false
}

// InterfacesThePacketFilterSkips lists, from `pfctl -s Interfaces -v`, the interfaces `set skip on` names other
// than the loopback: on those the packet filter evaluates nothing — not the main ruleset, not the guard's
// rules — so a Mac that sends on one of them is not closed by rules that are loaded and consulted everywhere
// else (eighth review, 2026-12-07). The loopback is skipped by many configurations and carries nothing off the
// Mac. An upgrade does not begin while this is not empty.
func InterfacesThePacketFilterSkips(interfaces string) []string {
	var skipped []string
	for _, line := range strings.Split(interfaces, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !slices.Contains(fields[1:], "(skip)") {
			continue
		}
		if name := fields[0]; name != "lo0" && name != "lo" {
			skipped = append(skipped, name)
		}
	}
	return skipped
}

// AnchorRefusesNewConnections says whether the guard's anchor, as `pfctl -a <Anchor> -s rules` shows it, holds
// every rule that closes the Mac: new TCP connections and UDP 443 from sockets not owned by root routed to the
// loopback interface, for IPv4 and for IPv6. It reads the rules as pfctl prints them and as Rules writes them.
//
// ★ TENTH REVIEW (2026-12-07). The guard remembered the rules it had loaded and checked the main ruleset, the
// interfaces and the filter's being on — but not the anchor itself. A packet filter reconfigured under it (an
// anchor flushed, the com.apple anchors loaded again) left the anchor empty while everything else still matched,
// the guard answered an extension that cannot carry "closed", and the extension ended over a Mac that was open.
func AnchorRefusesNewConnections(shown string) error {
	var missing []string
	for _, f := range []struct{ family, loopback string }{{"inet", "127.0.0.1"}, {"inet6", "::1"}} {
		for _, proto := range []string{"tcp", "udp"} {
			found := false
			for _, line := range strings.Split(shown, "\n") {
				line = " " + strings.TrimSpace(line) + " "
				if !strings.Contains(line, " pass out quick route-to (lo0 "+f.loopback+") "+f.family+" proto "+proto+" ") {
					continue
				}
				if proto == "udp" && !strings.Contains(line, " 443 ") {
					continue
				}
				found = true
				break
			}
			if !found {
				missing = append(missing, f.family+" "+proto)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("the guard's anchor does not refuse new %s connections", strings.Join(missing, ", "))
	}
	return nil
}

// MainRulesetRedirectsThroughTheAnchor says the same of the main ruleset's translation rules (`pfctl -s nat`):
// without `rdr-anchor "com.apple/*"`, a refused connection is routed to the loopback interface and never
// refused, so it waits and retries.
func MainRulesetRedirectsThroughTheAnchor(nat string) bool {
	return hasLine(nat, `rdr-anchor "com.apple/*"`)
}

func hasLine(text, prefix string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return true
		}
	}
	return false
}
