package steeringguard

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestLinesReadBackAsTheyWereSent(t *testing.T) {
	for _, m := range []Message{
		{Kind: Steering, FailOpen: false},
		{Kind: Steering, FailOpen: true},
		{Kind: Steering, FailOpen: false, Version: "0.5.1+20261205035942"},
		{Kind: Upgrading, Version: "0.5.1+20261205035942"},
		{Kind: StandingAside},
		{Kind: Stopping, Reason: 0},
		{Kind: Stopping, Reason: 9},
		{Kind: Steering, FailOpen: false, Version: "0.5.1+20261205035942", Since: 1796620000},
		{Kind: Steering, FailOpen: true, Since: 1796620000},
		{Kind: StandingAside, Since: 1796620000},
		{Kind: CannotCarry, FailOpen: false, Version: "0.5.1+20261205035942", Since: 1796620000},
		{Kind: CannotCarry, FailOpen: true},
	} {
		got, err := ParseLine(m.Line())
		if err != nil || got != m {
			t.Fatalf("%q read back as %+v, %v; want %+v", m.Line(), got, err, m)
		}
	}
}

func TestALineThisGuardDoesNotReadIsNeverTakenForOneItDoes(t *testing.T) {
	for _, line := range []string{
		"", "steering", "steering fail_open=1", "steering fail_open=TRUE", "steering fail_open=false extra",
		"steering failopen=false", "standing_aside now", "stopping", "stopping reason=-1", "stopping reason=x",
		"stopping reason=9 more", "STEERING fail_open=false", "hello",
		"steering fail_open=false version=", "steering fail_open=false version=0.5;1", "steering version=0.5.1 fail_open=false",
		"steering fail_open=false version=0.5.1 more", "steering fail_open=maybe version=0.5.1",
		"upgrading", "upgrading to=", "upgrading 0.5.1", "upgrading to=0.5.1 more", "upgrading to=$(reboot)",
		"upgrading to=" + strings.Repeat("9", 65),
		"steering fail_open=false since=", "steering fail_open=false since=0", "steering fail_open=false since=-5",
		"steering fail_open=false since=12x", "steering fail_open=false since=1 version=0.5.1",
		"steering since=1796620000", "cannot_carry", "cannot_carry version=0.5.1", "cannot_carry fail_open=no",
		"cannot_carry fail_open=false reason=9", "standing_aside since=soon", "standing_aside since=1 since=2",
		"stopping reason=9 since=1796620000", "upgrading to=0.5.1 since=1796620000",
		"steering fail_open=false since=" + strings.Repeat("9", 13),
	} {
		if m, err := ParseLine(line); err == nil {
			t.Fatalf("%q read as %+v", line, m)
		}
	}
}

func TestWhatAClosedConnectionLeavesUnguarded(t *testing.T) {
	steering := &Message{Kind: Steering}
	failOpen := &Message{Kind: Steering, FailOpen: true}
	aside := &Message{Kind: StandingAside}
	stop := func(reason int) *Message { return &Message{Kind: Stopping, Reason: reason} }
	cases := []struct {
		name string
		e    Ending
		want bool
	}{
		{"never said anything", Ending{}, false},
		{"steering, fails closed", Ending{Carrying: steering}, true},
		{"steering, installed to fail open", Ending{Carrying: failOpen}, false},
		{"standing aside on purpose", Ending{Carrying: aside}, false},
		// The app's own stop is an administrator's only with root's approval, which the guard checks itself.
		{"stopped by the app", Ending{Carrying: steering, Stopping: stop(1)}, true},
		{"provider disabled", Ending{Carrying: steering, Stopping: stop(5)}, false},
		{"configuration disabled", Ending{Carrying: steering, Stopping: stop(9)}, false},
		{"configuration removed (extension turned off)", Ending{Carrying: steering, Stopping: stop(10)}, false},
		{"superseded", Ending{Carrying: steering, Stopping: stop(11)}, false},
		{"app update", Ending{Carrying: steering, Stopping: stop(16)}, false},
		{"provider failed", Ending{Carrying: steering, Stopping: stop(2)}, true},
		{"no network", Ending{Carrying: steering, Stopping: stop(3)}, true},
		{"sleep", Ending{Carrying: steering, Stopping: stop(15)}, true},
		{"internal error", Ending{Carrying: steering, Stopping: stop(17)}, true},
		// A stop says nothing about the device: one installed to fail open, or not carrying, stays open.
		{"fail open, then asleep", Ending{Carrying: failOpen, Stopping: stop(15)}, false},
		{"fail open, then failed", Ending{Carrying: failOpen, Stopping: stop(2)}, false},
		{"standing aside, then asleep", Ending{Carrying: aside, Stopping: stop(15)}, false},
		{"a stop with nothing carried before", Ending{Stopping: stop(2)}, false},
	}
	for _, c := range cases {
		if got := Unguarded(c.e); got != c.want {
			t.Errorf("%s: Unguarded = %v, want %v", c.name, got, c.want)
		}
	}
}

// Through the guard itself: what the extension says is remembered apart, so a stop on a device installed to fail
// open leaves it open, and the app's own stop closes the Mac unless root's approval is there.
func TestAStopIsReadWithWhatTheExtensionSaidBeforeIt(t *testing.T) {
	end := func(approved bool, said ...Message) (closed bool, stops int) {
		pf := &fakeFilter{}
		counted := 0
		g := New(Options{PF: pf, Approval: func() bool { return approved }, Stopped: func(time.Time) { counted++ }})
		c := &conversation{}
		g.open(c)
		for _, m := range said {
			g.said(c, m)
		}
		g.closed(c)
		closed, _, _ = pf.state()
		return closed, counted
	}
	if closed, _ := end(false, Message{Kind: Steering, FailOpen: true}, Message{Kind: Stopping, Reason: 15}); closed {
		t.Fatal("a device installed to fail open was closed by its extension going to sleep")
	}
	if closed, stops := end(false, Message{Kind: Steering}, Message{Kind: Stopping, Reason: 15}); !closed || stops != 0 {
		t.Fatalf("asleep: closed %v, counted %d; want closed, not counted as unexpected", closed, stops)
	}
	if closed, _ := end(false, Message{Kind: Steering}, Message{Kind: Stopping, Reason: 1}); !closed {
		t.Fatal("the app's own stop without root's approval left the Mac open")
	}
	if closed, _ := end(true, Message{Kind: Steering}, Message{Kind: Stopping, Reason: 1}); closed {
		t.Fatal("the app's own stop with root's approval closed the Mac")
	}
	if closed, stops := end(false, Message{Kind: Steering}); !closed || stops != 1 {
		t.Fatalf("gone without a word: closed %v, counted %d", closed, stops)
	}
	if closed, _ := end(false, Message{Kind: Steering}, Message{Kind: Stopping, Reason: 9}); closed {
		t.Fatal("an administrator turning the configuration off closed the Mac")
	}
}

type fakeFilter struct {
	mu        sync.Mutex
	closed    bool
	closes    int
	opens     int
	refreshes int
	releases  int
	refuse    int // refuse this many calls
	initially bool
	// ineffective, when set, is why the rules are loaded and not consulted.
	ineffective error
	// emptied stands for an anchor emptied under the guard (the packet filter reconfigured): the rules are not
	// consulted until they are loaded again.
	emptied bool
}

func (f *fakeFilter) Release() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.releases++
	return nil
}

func (f *fakeFilter) Refresh() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshes++
	return nil
}

func (f *fakeFilter) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse > 0 {
		f.refuse--
		return errors.New("refused")
	}
	f.closes++
	f.closed = true
	f.emptied = false
	return nil
}

func (f *fakeFilter) Open() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse > 0 {
		f.refuse--
		return errors.New("refused")
	}
	f.opens++
	f.closed = false
	return nil
}

func (f *fakeFilter) Closed() (bool, error) { return f.initially, nil }

func (f *fakeFilter) state() (closed bool, closes, opens int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed, f.closes, f.opens
}

type rig struct {
	t        *testing.T
	pf       *fakeFilter
	g        *Guard
	path     string
	mu       sync.Mutex
	approval bool
	stops    int
	root     bool
}

func newRig(t *testing.T, pf *fakeFilter) *rig {
	t.Helper()
	return newRigHolding(t, pf, nil)
}

// newRigHolding is a guard whose upgrade hold lives in store, which outlives the guard as the file does.
func newRigHolding(t *testing.T, pf *fakeFilter, store HoldStore) *rig {
	t.Helper()
	// A short directory: a socket path is limited to about a hundred bytes.
	dir, err := os.MkdirTemp("", "sg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &rig{t: t, pf: pf, path: filepath.Join(dir, "g.sock"), root: true}
	r.g = New(Options{
		PF:       pf,
		Logf:     t.Logf,
		Approval: func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.approval },
		Stopped:  func(time.Time) { r.mu.Lock(); r.stops++; r.mu.Unlock() },
		Hold:     store,
	})
	l, err := net.Listen("unix", r.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go r.g.Serve(l, func(net.Conn) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.root })
	return r
}

func (r *rig) dial() net.Conn {
	r.t.Helper()
	c, err := net.Dial("unix", r.path)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	return c
}

func (r *rig) say(c net.Conn, m Message) {
	r.t.Helper()
	if _, err := fmt.Fprintf(c, "%s\n", m.Line()); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) set(f func()) { r.mu.Lock(); f(); r.mu.Unlock() }

func (r *rig) stopsSeen() int { r.mu.Lock(); defer r.mu.Unlock(); return r.stops }

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// settle gives the guard time to act on something it must NOT act on; the positive cases use eventually.
func settle() { time.Sleep(100 * time.Millisecond) }

func TestTheExtensionGoingAwayClosesAndItsReturnOpens(t *testing.T) {
	r := newRig(t, &fakeFilter{})
	c := r.dial()
	r.say(c, Message{Kind: Steering})
	settle()
	if closed, _, _ := r.pf.state(); closed {
		t.Fatal("closed while the extension was carrying traffic")
	}
	c.Close()
	eventually(t, "closed after the extension went away", func() bool { closed, _, _ := r.pf.state(); return closed })
	if r.stopsSeen() != 1 || !r.g.Closing() {
		t.Fatalf("stops recorded %d, closing %v", r.stopsSeen(), r.g.Closing())
	}

	back := r.dial()
	r.say(back, Message{Kind: Steering})
	eventually(t, "opened when an extension carried traffic again", func() bool { closed, _, _ := r.pf.state(); return !closed })
	if _, closes, opens := r.pf.state(); closes != 1 || opens != 1 {
		t.Fatalf("closes %d opens %d", closes, opens)
	}
}

func TestAnExtensionStandingAsideOnPurposeOpens(t *testing.T) {
	r := newRig(t, &fakeFilter{initially: true})
	if !r.g.Closing() {
		t.Fatal("rules an earlier run left were not adopted")
	}
	c := r.dial()
	r.say(c, Message{Kind: StandingAside})
	eventually(t, "opened", func() bool { return !r.g.Closing() })
	c.Close()
	settle()
	if r.g.Closing() || r.stopsSeen() != 0 {
		t.Fatal("an extension that stood aside closed the Mac when it ended")
	}
}

func TestAStopAnAdministratorCausedIsNotGuarded(t *testing.T) {
	for _, reason := range []int{5, 9, 10, 11, 16} {
		r := newRig(t, &fakeFilter{})
		c := r.dial()
		r.say(c, Message{Kind: Steering})
		r.say(c, Message{Kind: Stopping, Reason: reason})
		c.Close()
		settle()
		if closed, _, _ := r.pf.state(); closed || r.stopsSeen() != 0 {
			t.Fatalf("reason %d: closed %v, stops %d", reason, closed, r.stopsSeen())
		}
	}
}

// The app's own stop (reason 1) is an administrator's only while root's approval is there: `dsse-steering off`
// and `dsse-uninstall` leave it; nothing else makes the app stop the tunnel.
func TestTheAppsOwnStopIsAnAdministratorsOnlyWithRootsApproval(t *testing.T) {
	for _, approved := range []bool{false, true} {
		r := newRig(t, &fakeFilter{})
		r.mu.Lock()
		r.approval = approved
		r.mu.Unlock()
		c := r.dial()
		r.say(c, Message{Kind: Steering})
		r.say(c, Message{Kind: Stopping, Reason: 1})
		c.Close()
		settle()
		if closed, _, _ := r.pf.state(); closed == approved || r.stopsSeen() != 0 {
			t.Fatalf("approved %v: closed %v, stops %d", approved, closed, r.stopsSeen())
		}
	}
}

func TestAStopMacOSAskedForIsGuardedButNotCountedAsACrash(t *testing.T) {
	r := newRig(t, &fakeFilter{})
	c := r.dial()
	r.say(c, Message{Kind: Steering})
	r.say(c, Message{Kind: Stopping, Reason: 15})
	c.Close()
	eventually(t, "closed", func() bool { closed, _, _ := r.pf.state(); return closed })
	if r.stopsSeen() != 0 {
		t.Fatalf("a stop macOS asked for was counted as unexpected (%d)", r.stopsSeen())
	}
}

func TestADeviceInstalledToFailOpenIsNeverClosed(t *testing.T) {
	r := newRig(t, &fakeFilter{})
	c := r.dial()
	r.say(c, Message{Kind: Steering, FailOpen: true})
	c.Close()
	settle()
	if closed, _, _ := r.pf.state(); closed {
		t.Fatal("closed a device installed to fail open")
	}
}

func TestAnAdministratorTurningSteeringOffIsNotClosedAndOpensAClosedMac(t *testing.T) {
	r := newRig(t, &fakeFilter{})
	c := r.dial()
	r.say(c, Message{Kind: Steering})
	r.set(func() { r.approval = true })
	c.Close()
	settle()
	if closed, _, _ := r.pf.state(); closed || r.stopsSeen() != 0 {
		t.Fatal("closed while an administrator was turning steering off")
	}

	// A Mac already closed because its extension does not come back: `dsse-steering off` opens it.
	r.set(func() { r.approval = false })
	c2 := r.dial()
	r.say(c2, Message{Kind: Steering})
	c2.Close()
	eventually(t, "closed", func() bool { closed, _, _ := r.pf.state(); return closed })
	r.g.Tick()
	if closed, _, _ := r.pf.state(); !closed {
		t.Fatal("a tick with no approval opened")
	}
	r.set(func() { r.approval = true })
	r.g.Tick()
	if closed, _, _ := r.pf.state(); closed || r.g.Closing() {
		t.Fatal("an administrator turning steering off did not open")
	}
	// And it stays open once the approval is gone: nothing is carrying traffic to come back from.
	r.set(func() { r.approval = false })
	r.g.Tick()
	if closed, _, _ := r.pf.state(); closed {
		t.Fatal("closed again after the administrator's approval was gone")
	}
}

func TestWhatTheFilterRefusesIsTriedAgain(t *testing.T) {
	pf := &fakeFilter{refuse: 2}
	r := newRig(t, pf)
	c := r.dial()
	r.say(c, Message{Kind: Steering})
	c.Close()
	eventually(t, "decided to close", r.g.Closing)
	if closed, _, _ := pf.state(); closed {
		t.Fatal("the filter refused and yet holds the rules")
	}
	r.g.Tick()
	r.g.Tick()
	if closed, _, _ := pf.state(); !closed {
		t.Fatal("not closed after the filter stopped refusing")
	}
}

func TestOneExtensionOfTwoEndingIsNotTheMacGoingUnsteered(t *testing.T) {
	r := newRig(t, &fakeFilter{})
	a, b := r.dial(), r.dial()
	r.say(a, Message{Kind: Steering})
	r.say(b, Message{Kind: Steering})
	settle()
	a.Close()
	settle()
	if closed, _, _ := r.pf.state(); closed {
		t.Fatal("closed while another extension still carried traffic")
	}
	b.Close()
	eventually(t, "closed after the last one ended", func() bool { closed, _, _ := r.pf.state(); return closed })
}

func TestAConnectionThatIsNotRootsIsNotHeard(t *testing.T) {
	r := newRig(t, &fakeFilter{initially: true})
	r.set(func() { r.root = false })
	c := r.dial()
	// The guard may close the connection before this is written; a write that fails is the same answer.
	_, _ = fmt.Fprintf(c, "%s\n", Message{Kind: Steering}.Line())
	settle()
	if !r.g.Closing() {
		t.Fatal("a connection that is not root's opened the Mac")
	}
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection was not closed")
	}
}

func TestAnExtensionThatSaysWhatTheGuardCannotReadIsTakenAsGone(t *testing.T) {
	for _, junk := range []string{"steering fail_open=maybe\n", strings.Repeat("x", MaxLine+10) + "\n"} {
		r := newRig(t, &fakeFilter{})
		c := r.dial()
		r.say(c, Message{Kind: Steering})
		if _, err := c.Write([]byte(junk)); err != nil {
			t.Fatal(err)
		}
		eventually(t, "closed", func() bool { closed, _, _ := r.pf.state(); return closed })
	}
}

var (
	someAddresses    = []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}
	someRefusalPorts = RefusalPorts{IPv4: 50123, IPv6: 50124}
)

func TestRulesRefuseOnlyWhatTheExtensionCarriesAndPassRootFirst(t *testing.T) {
	text := Rules(someAddresses, someRefusalPorts)
	rules := strings.Split(strings.TrimSpace(text), "\n")
	firstRefusal := len(rules)
	for i, rule := range rules {
		if strings.HasPrefix(rule, "table ") || strings.HasPrefix(rule, "rdr ") {
			continue
		}
		if !strings.Contains(rule, " quick ") || !strings.Contains(rule, " out ") {
			t.Fatalf("%q: every filter rule is outbound and final", rule)
		}
		if strings.Contains(rule, "route-to") && i < firstRefusal {
			firstRefusal = i
		}
	}
	for _, pass := range []string{
		"pass out quick on lo0 all no state",
		"pass out quick proto { tcp, udp } all user root no state",
		"pass out quick proto tcp to any port 53 user _mdnsresponder no state",
	} {
		i := slices.Index(rules, pass)
		if i < 0 {
			t.Fatalf("rules lack %q", pass)
		}
		if i > firstRefusal {
			t.Fatalf("%q comes after a refusal", pass)
		}
	}
	for _, want := range []string{
		// A new TCP connection, on either family, is sent to the guard's own refusal port here: refused at once,
		// nothing left retrying.
		"pass out quick route-to (lo0 127.0.0.1) inet proto tcp all flags S/SA keep state",
		"pass out quick route-to (lo0 ::1) inet6 proto tcp all flags S/SA keep state",
		"rdr pass on lo0 inet proto tcp from any to ! <dsse_local> -> 127.0.0.1 port 50123",
		"rdr pass on lo0 inet6 proto tcp from any to ! <dsse_local> -> ::1 port 50124",
		// UDP 443 goes to the loopback interface and no further, with state, on either family.
		"pass out quick route-to (lo0 127.0.0.1) inet proto udp to any port 443 keep state",
		"pass out quick route-to (lo0 ::1) inet6 proto udp to any port 443 keep state",
		// This Mac's own addresses are not redirected: connections to the Mac itself go on.
		"table <dsse_local> const { 127.0.0.0/8, ::1, 192.0.2.10, 2001:db8::10 }",
	} {
		if !slices.Contains(rules, want) {
			t.Fatalf("rules lack %q:\n%s", want, text)
		}
	}
	for _, rule := range rules {
		if strings.Contains(rule, "! {") {
			t.Fatalf("%q: pf expands a negated list into one rule per address, each matching the others", rule)
		}
	}
}

// Nothing the rules refuse is dropped without state, held port or not: a dropped first packet leaves a connection
// that retries, and the retry leaves directly once the rules are out (2026-12-02); a packet routed with state goes
// on to the loopback interface by its state after they are out. A family the guard holds no refusal port for is
// never redirected: a port the guard does not hold is one any program may listen on — and so is every family,
// once the guard leaves.
func TestARefusalIsNeverADropAndRedirectsOnlyToAHeldPort(t *testing.T) {
	for _, tc := range []struct {
		name          string
		ports         RefusalPorts
		redirected    []string
		notRedirected []string
	}{
		{"both held", someRefusalPorts, []string{"inet", "inet6"}, nil},
		{"IPv6 not held", RefusalPorts{IPv4: 50123}, []string{"inet"}, []string{"inet6"}},
		{"IPv4 not held", RefusalPorts{IPv6: 50124}, []string{"inet6"}, []string{"inet"}},
		{"the guard leaving", RefusalPorts{}, nil, []string{"inet", "inet6"}},
	} {
		rules := strings.Split(strings.TrimSpace(Rules(someAddresses, tc.ports)), "\n")
		root := slices.Index(rules, "pass out quick proto { tcp, udp } all user root no state")
		for _, rule := range rules {
			if strings.HasPrefix(rule, "block") {
				t.Errorf("%s: %q refuses without keeping state", tc.name, rule)
			}
		}
		for _, f := range []struct{ family, loopback string }{{"inet", "127.0.0.1"}, {"inet6", "::1"}} {
			for _, want := range []string{
				"pass out quick route-to (lo0 " + f.loopback + ") " + f.family + " proto tcp all flags S/SA keep state",
				"pass out quick route-to (lo0 " + f.loopback + ") " + f.family + " proto udp to any port 443 keep state",
			} {
				i := slices.Index(rules, want)
				if i < 0 {
					t.Errorf("%s: rules lack %q", tc.name, want)
				} else if root < 0 || root > i {
					t.Errorf("%s: root's traffic is refused too", tc.name)
				}
			}
		}
		for _, family := range tc.notRedirected {
			for _, rule := range rules {
				if strings.HasPrefix(rule, "rdr ") && strings.Contains(rule, " "+family+" ") {
					t.Errorf("%s: %q redirects %s to a port the guard does not hold", tc.name, rule, family)
				}
			}
		}
		for _, family := range tc.redirected {
			if !slices.ContainsFunc(rules, func(rule string) bool {
				return strings.HasPrefix(rule, "rdr pass on lo0 "+family+" proto tcp")
			}) {
				t.Errorf("%s: %s is no longer redirected to the port the guard holds", tc.name, family)
			}
		}
		for _, rule := range rules {
			if strings.HasPrefix(rule, "rdr ") && strings.Contains(rule, "udp") {
				t.Errorf("%s: %q redirects UDP, which no port of the guard answers", tc.name, rule)
			}
		}
	}
}

type fakeListener struct {
	net.Listener
	addr net.Addr
}

func (l fakeListener) Addr() net.Addr { return l.addr }
func (l fakeListener) Accept() (net.Conn, error) {
	return nil, net.ErrClosed
}
func (l fakeListener) Close() error { return nil }

// A port that could not be had is asked for again each time the rules are made, and said once until it changes.
func TestARefusalPortThatCouldNotBeHadIsTriedAgain(t *testing.T) {
	var mu sync.Mutex
	var logged []string
	failing := 2
	listen := func(network, address string) (net.Listener, error) {
		if network == "tcp6" && failing > 0 {
			failing--
			return nil, errors.New("can't assign requested address")
		}
		port := map[string]int{"tcp4": 50123, "tcp6": 50124}[network]
		return fakeListener{addr: &net.TCPAddr{Port: port}}, nil
	}
	r := NewRefusers(listen, func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, fmt.Sprintf(format, args...))
	})
	if got := r.Hold(); got != (RefusalPorts{IPv4: 50123}) {
		t.Fatalf("first: %+v", got)
	}
	if got := r.Hold(); got != (RefusalPorts{IPv4: 50123}) {
		t.Fatalf("second: %+v", got)
	}
	if got := r.Hold(); got != (RefusalPorts{IPv4: 50123, IPv6: 50124}) {
		t.Fatalf("once IPv6 can be had: %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	warnings := 0
	for _, line := range logged {
		if strings.Contains(line, "cannot hold a refusal port on [::1]:0") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("the same failure was said %d times:\n%s", warnings, strings.Join(logged, "\n"))
	}
}

// Rules an earlier run left send refused connections to its refusal ports, which nothing holds once it is gone.
// The guard points them at its own as it starts, before a tick and before any extension speaks.
func TestRulesAnEarlierRunLeftArePointedAtThisRunsPortsAtOnce(t *testing.T) {
	pf := &fakeFilter{initially: true}
	g := New(Options{PF: pf})
	if pf.refreshes != 1 {
		t.Fatalf("refreshed %d times on adopting an earlier run's rules", pf.refreshes)
	}
	if !g.Closing() {
		t.Fatal("an earlier run's rules were not kept")
	}
	if New(Options{PF: &fakeFilter{}}); pf.refreshes != 1 {
		t.Fatal("rules that are not in place were refreshed")
	}
}

func TestLocalAddressesAreTheMacsOwnThatATableCanHold(t *testing.T) {
	ipnet := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	got := LocalAddresses([]net.Addr{
		ipnet("127.0.0.1/8"), ipnet("::1/128"), ipnet("fe80::1/64"), ipnet("fe80::c53:b491:7c43:cde9/64"),
		ipnet("192.168.1.120/24"), ipnet("240d:1a:a6a:5200::65ba/64"), ipnet("192.168.1.120/24"),
		ipnet("100.72.135.18/32"), ipnet("fd7a:115c:a1e0::2c01:8790/128"), &net.IPAddr{IP: net.ParseIP("10.0.0.1")},
	})
	want := []netip.Addr{
		netip.MustParseAddr("100.72.135.18"), netip.MustParseAddr("192.168.1.120"),
		netip.MustParseAddr("240d:1a:a6a:5200::65ba"), netip.MustParseAddr("fd7a:115c:a1e0::2c01:8790"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The anchor is read as closed only when every rule that closes the Mac is in it: as Rules writes them, and as
// this Mac's pfctl prints them back (`-vn` parses without loading, in the form `-s rules` shows). An empty
// anchor, or one that lost a family or a protocol, is not closed (tenth review).
func TestTheAnchorIsClosedOnlyWithEveryRuleThatClosesTheMac(t *testing.T) {
	written := Rules(someAddresses, someRefusalPorts)
	forms := map[string]string{"as written": written}
	if runtime.GOOS == "darwin" {
		cmd := exec.Command("/sbin/pfctl", "-vnf", "-")
		cmd.Stdin = strings.NewReader(written)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("pfctl: %v", err)
		}
		forms["as pfctl prints them"] = string(out)
	}
	for name, shown := range forms {
		if err := AnchorRefusesNewConnections(shown); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, shown)
		}
		for _, drop := range []string{"inet proto tcp", "inet proto udp", "inet6 proto tcp", "inet6 proto udp"} {
			var kept []string
			for _, line := range strings.Split(shown, "\n") {
				if !strings.Contains(line, "route-to") || !strings.Contains(line, ") "+drop+" ") {
					kept = append(kept, line)
				}
			}
			if err := AnchorRefusesNewConnections(strings.Join(kept, "\n")); err == nil {
				t.Errorf("%s, without %s: read as closed", name, drop)
			}
		}
		// UDP routed for another port leaves QUIC (UDP 443) going out.
		if err := AnchorRefusesNewConnections(strings.ReplaceAll(shown, "443", "53")); err == nil {
			t.Errorf("%s, with UDP routed for port 53 instead of 443: read as closed", name)
		}
	}
	for _, shown := range []string{"", "No ALTQ support in kernel\n", "block drop out quick all\n"} {
		if err := AnchorRefusesNewConnections(shown); err == nil {
			t.Errorf("%q: read as closed", shown)
		}
	}
}

// The rules are read by the real pfctl without being loaded (no root needed): a rule pfctl rejects would make
// the guard's every attempt fail.
func TestRulesAreReadByThisMacsPacketFilter(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("pfctl is the Mac's")
	}
	for _, ports := range []RefusalPorts{{IPv4: 50123}, {}} {
		cmd := exec.Command("/sbin/pfctl", "-vnf", "-")
		cmd.Stdin = strings.NewReader(Rules(someAddresses, ports))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("pfctl rejects the rules for %+v: %v\n%s", ports, err, out)
		} else if !strings.Contains(string(out), "pass out quick route-to (lo0 ::1) inet6 proto tcp all flags S/SA keep state") ||
			strings.Contains(string(out), "block") {
			t.Fatalf("pfctl read the rules for %+v as\n%s", ports, out)
		}
	}
	for _, local := range [][]netip.Addr{nil, someAddresses} {
		cmd := exec.Command("/sbin/pfctl", "-vnf", "-")
		cmd.Stdin = strings.NewReader(Rules(local, someRefusalPorts))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pfctl rejects the rules: %v\n%s", err, out)
		}
		for _, want := range []string{
			"user = 0", "user = 65",
			"pass out quick route-to (lo0 127.0.0.1) inet proto tcp all flags S/SA keep state",
			"pass out quick route-to (lo0 ::1) inet6 proto tcp all flags S/SA keep state",
			"pass out quick route-to (lo0 127.0.0.1) inet proto udp from any to any port = 443 keep state",
			"pass out quick route-to (lo0 ::1) inet6 proto udp from any to any port = 443 keep state",
			"rdr pass on lo0 inet proto tcp from any to ! <dsse_local> -> 127.0.0.1 port 50123",
			"rdr pass on lo0 inet6 proto tcp from any to ! <dsse_local> -> ::1 port 50124",
		} {
			if !strings.Contains(string(out), want) {
				t.Fatalf("pfctl read the rules as\n%s\nwithout %q", out, want)
			}
		}
	}
}

// What the rules send to the refusal port is answered with a reset and read by no one: not by the guard, and
// not by another program listening on the same port's wildcard address (which macOS lets any user do, even below
// 1024). A port merely left closed would hand it to that program.
func TestARefusedConnectionReachesNoOtherProgram(t *testing.T) {
	for _, at := range []struct{ network, exact, wildcard string }{
		{"tcp4", "127.0.0.1:0", "0.0.0.0"}, {"tcp6", "[::1]:0", "::"},
	} {
		guard, err := net.Listen(at.network, at.exact)
		if err != nil {
			t.Skipf("%s: %v", at.network, err)
		}
		go RefuseConnections(guard)
		port := guard.Addr().(*net.TCPAddr).Port
		got := make(chan []byte, 1)
		if other, err := net.Listen(at.network, net.JoinHostPort(at.wildcard, strconv.Itoa(port))); err == nil {
			go func() {
				c, err := other.Accept()
				if err != nil {
					return
				}
				b := make([]byte, 64)
				n, _ := c.Read(b)
				got <- b[:n]
			}()
			defer other.Close()
		}
		// The reset may reach the connection before or after it counts as connected; either is refused at once.
		c, err := net.DialTimeout(at.network, guard.Addr().String(), 2*time.Second)
		if err != nil {
			if !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("%s: the refusal port did not refuse at once: %v", at.network, err)
			}
		} else {
			// The system reports the reset once, to the write if it is already in, and the read then finds only
			// the end of the connection.
			_, wrote := c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
			told := errors.Is(wrote, syscall.ECONNRESET) || errors.Is(wrote, syscall.EPIPE)
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if n, err := c.Read(make([]byte, 8)); n > 0 || (!told && !errors.Is(err, syscall.ECONNRESET)) {
				t.Fatalf("%s: the refusal port answered %d bytes, %v (write: %v); want a reset", at.network, n, err, wrote)
			}
			c.Close()
		}
		select {
		case b := <-got:
			t.Fatalf("%s: another program read %q from a refused connection", at.network, b)
		case <-time.After(300 * time.Millisecond):
		}
		guard.Close()
	}
}

func TestTheRulesFollowTheMacsAddressesOnlyWhileClosed(t *testing.T) {
	pf := &fakeFilter{}
	g := New(Options{PF: pf})
	g.Tick()
	if pf.refreshes != 0 {
		t.Fatal("refreshed rules that are not in place")
	}
	c := &conversation{}
	g.open(c)
	g.said(c, Message{Kind: Steering})
	g.closed(c)
	g.Tick()
	g.Tick()
	if pf.refreshes != 2 {
		t.Fatalf("refreshed %d times in two ticks while closed", pf.refreshes)
	}
	c = &conversation{}
	g.open(c)
	g.said(c, Message{Kind: Steering})
	g.Tick()
	if pf.refreshes != 2 {
		t.Fatal("refreshed after opening")
	}
}

func TestEnableTokenIsReadFromWhatPfctlSays(t *testing.T) {
	got, err := EnableToken("No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 18446744073709551615\n")
	if err != nil || got != "18446744073709551615" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, out := range []string{"pf enabled\n", "Token : abc\n", "Token :\n"} {
		if tok, err := EnableToken(out); err == nil {
			t.Fatalf("%q gave token %q", out, tok)
		}
	}
}

func TestTheMainRulesetMustRedirectThroughTheAnchor(t *testing.T) {
	macOSDefault := "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n"
	if !MainRulesetRedirectsThroughTheAnchor(macOSDefault) {
		t.Fatal("macOS's own translation rules read as not redirecting through the anchor")
	}
	if MainRulesetRedirectsThroughTheAnchor("nat-anchor \"com.apple/*\" all\n") {
		t.Fatal("translation rules without the rdr anchor read as redirecting through it")
	}
}

func TestTheMainRulesetMustEvaluateTheAnchor(t *testing.T) {
	macOSDefault := "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
	if !MainRulesetEvaluatesTheAnchor(macOSDefault) {
		t.Fatal("macOS's own ruleset read as not evaluating the anchor")
	}
	if MainRulesetEvaluatesTheAnchor("scrub-anchor \"com.apple/*\" all fragment reassemble\npass all\n") {
		t.Fatal("a ruleset without the anchor read as evaluating it")
	}
}

// Open, the guard asks the filter every second to be given back — the filter decides whether anything it refused
// can still be in it — and never while closed. A guard that starts open (after a restart) asks too: the
// reference an earlier run kept is given back by this one.
func TestTheFilterIsGivenBackOnlyWhileOpen(t *testing.T) {
	pf := &fakeFilter{}
	g := New(Options{PF: pf})
	g.Tick()
	if pf.releases != 1 {
		t.Fatalf("a guard that started open asked %d times", pf.releases)
	}
	c := &conversation{}
	g.open(c)
	g.said(c, Message{Kind: Steering})
	g.closed(c)
	g.Tick()
	g.Tick()
	if pf.releases != 1 {
		t.Fatalf("asked to give the filter back while closed (%d)", pf.releases)
	}
	c = &conversation{}
	g.open(c)
	g.said(c, Message{Kind: Steering})
	g.Tick()
	g.Tick()
	if pf.releases != 3 {
		t.Fatalf("asked %d times in two ticks open", pf.releases)
	}
	// Open refused: still closed as far as the filter knows, so not asked until it opens.
	pf2 := &fakeFilter{}
	g2 := New(Options{PF: pf2})
	c = &conversation{}
	g2.open(c)
	g2.said(c, Message{Kind: Steering})
	g2.closed(c)
	pf2.refuse = 1
	c = &conversation{}
	g2.open(c)
	g2.said(c, Message{Kind: Steering})
	if pf2.releases != 0 {
		t.Fatal("asked while the rules the filter refused to take out are in place")
	}
	g2.Tick()
	if pf2.releases != 1 {
		t.Fatalf("not asked once the rules were out (%d)", pf2.releases)
	}
}

func TestTheFiltersStatesAndStatusAreReadFromWhatPfctlSays(t *testing.T) {
	info := "No ALTQ support in kernel\nALTQ related functions disabled\n" +
		"Status: Enabled for 0 days 00:01:12           Debug: Urgent\n\n" +
		"State Table                          Total             Rate\n" +
		"  current entries                        3               \n" +
		"  searches                            1234          102.8/s\n"
	if n, err := StateCount(info); err != nil || n != 3 {
		t.Fatalf("got %d, %v", n, err)
	}
	if !FilterEnabled(info) {
		t.Fatal("an enabled filter read as off")
	}
	off := strings.Replace(strings.Replace(info, "Enabled for 0 days 00:01:12", "Disabled", 1), "3   ", "0   ", 1)
	if n, err := StateCount(off); err != nil || n != 0 || FilterEnabled(off) {
		t.Fatalf("a filter off with no states read as %d, %v, on=%v", n, err, FilterEnabled(off))
	}
	for _, bad := range []string{"Status: Enabled\n", "  current entries x\n", "  current entries -1\n"} {
		if n, err := StateCount(bad); err == nil {
			t.Fatalf("%q read as %d states", bad, n)
		}
	}
}

// memHold is the upgrade hold's file, outliving the guard that wrote it.
type memHold struct {
	mu      sync.Mutex
	version string
}

func (h *memHold) Load() (string, error) { h.mu.Lock(); defer h.mu.Unlock(); return h.version, nil }
func (h *memHold) Save(v string) error   { h.mu.Lock(); defer h.mu.Unlock(); h.version = v; return nil }
func (h *memHold) Clear() error          { h.mu.Lock(); defer h.mu.Unlock(); h.version = ""; return nil }
func (h *memHold) held() string          { v, _ := h.Load(); return v }
func (r *rig) closedNow() bool           { closed, _, _ := r.pf.state(); return closed }

// An upgrade holds a Mac that fails closed closed from the moment the package says it begins until the version it
// installs carries the traffic — across the guard being replaced, the old extension coming back to the new guard
// to say it still steers, and the old extension ending with the reason an administrator's stop also gives
// (measured 2026-12-05: two connections left uninspected during a version replacement before this).
func TestAnUpgradeHoldsAMacThatFailsClosedUntilTheNewVersionCarriesItsTraffic(t *testing.T) {
	const oldVersion, newVersion = "0.5.1+20261205022748", "0.5.1+20261205035942"
	store := &memHold{}
	r := newRigHolding(t, &fakeFilter{}, store)
	old := r.dial()
	r.say(old, Message{Kind: Steering, Version: oldVersion})
	settle()
	if r.closedNow() {
		t.Fatal("closed while the extension carries traffic")
	}
	installer := r.dial()
	r.say(installer, Message{Kind: Upgrading, Version: newVersion})
	installer.Close()
	eventually(t, "closed when the upgrade begins", r.closedNow)
	if store.held() != newVersion {
		t.Fatalf("the hold written down is %q", store.held())
	}
	// The package stops this guard: the rules stay in the kernel, the hold in its file.
	r.say(old, Message{Kind: Stopping, Reason: 5})
	old.Close()
	settle()
	if !r.closedNow() || r.stopsSeen() != 0 {
		t.Fatalf("the old extension's stop for the upgrade: closed %v, stops %d", r.closedNow(), r.stopsSeen())
	}

	// The guard the package starts: the rules an earlier run left, and the hold.
	next := newRigHolding(t, &fakeFilter{initially: true, closed: true}, store)
	if !next.g.Closing() {
		t.Fatal("the next guard did not hold the Mac for the upgrade")
	}
	back := next.dial()
	next.say(back, Message{Kind: Steering, Version: oldVersion})
	settle()
	if !next.closedNow() {
		t.Fatal("the old extension, finding the new guard, opened the Mac in the middle of the upgrade")
	}
	next.say(back, Message{Kind: Stopping, Reason: 5})
	back.Close()
	gone := next.dial()
	next.say(gone, Message{Kind: Steering, Version: oldVersion})
	gone.Close() // ended without a word, as a replaced process may
	settle()
	if !next.closedNow() || next.stopsSeen() != 0 {
		t.Fatalf("the old extension ending in the upgrade: closed %v, unexpected stops %d", next.closedNow(), next.stopsSeen())
	}
	// An extension that does not say its version is not the one the upgrade installs.
	silent := next.dial()
	next.say(silent, Message{Kind: Steering})
	settle()
	if !next.closedNow() {
		t.Fatal("an extension that did not say its version opened a Mac held for an upgrade")
	}
	silent.Close()

	// 2026-12-07 (seventh review): the same build installed again. The instance already running has the version the
	// hold waits for; it repeats its line — which began before the hold — and is about to be stopped and
	// started. It does not end the hold, with its version or by standing aside.
	before := time.Now().Add(-time.Hour).Unix()
	same := next.dial()
	next.say(same, Message{Kind: Steering, Version: newVersion, Since: before})
	settle()
	if !next.closedNow() {
		t.Fatal("an extension of the held version that was already running before the hold opened the Mac")
	}
	next.say(same, Message{Kind: Steering, Version: newVersion}) // and one that does not say when
	settle()
	if !next.closedNow() {
		t.Fatal("an extension that does not say when it began opened a Mac held for an upgrade")
	}
	same.Close()
	aside := next.dial()
	next.say(aside, Message{Kind: StandingAside, Since: before})
	settle()
	if !next.closedNow() {
		t.Fatal("an extension standing aside since before the hold opened the Mac")
	}
	aside.Close()

	fresh := next.dial()
	next.say(fresh, Message{Kind: Steering, Version: newVersion, Since: time.Now().Add(time.Minute).Unix()})
	eventually(t, "open once the new version carries the traffic", func() bool { return !next.closedNow() })
	if store.held() != "" {
		t.Fatalf("the hold stayed written down after the upgrade: %q", store.held())
	}
}

// Nothing is held where nothing that fails closed carries traffic: a device installed to fail open, or one whose
// steering an administrator has turned off (no extension carries anything), is not shut by an upgrade.
func TestAnUpgradeHoldsNothingWhereNothingThatFailsClosedCarriesTraffic(t *testing.T) {
	for _, carrying := range []*Message{nil, {Kind: Steering, FailOpen: true, Version: "0.5.1+1"}, {Kind: StandingAside}} {
		store := &memHold{}
		r := newRigHolding(t, &fakeFilter{}, store)
		if carrying != nil {
			r.say(r.dial(), *carrying)
			settle()
		}
		installer := r.dial()
		r.say(installer, Message{Kind: Upgrading, Version: "0.5.1+2"})
		installer.Close()
		settle()
		if r.closedNow() || store.held() != "" {
			t.Fatalf("carrying %+v: closed %v, hold %q", carrying, r.closedNow(), store.held())
		}
	}
}

// `dsse-steering off` opens a Mac held for an upgrade whose version never comes, and the hold goes with it.
func TestAnAdministratorOpensAMacHeldForAnUpgrade(t *testing.T) {
	store := &memHold{}
	r := newRigHolding(t, &fakeFilter{}, store)
	r.say(r.dial(), Message{Kind: Steering, Version: "0.5.1+1"})
	settle() // the extension's line is read before the installer's, which arrives on another connection
	installer := r.dial()
	r.say(installer, Message{Kind: Upgrading, Version: "0.5.1+2"})
	installer.Close()
	eventually(t, "closed", r.closedNow)
	r.set(func() { r.approval = true })
	r.g.Tick()
	if r.closedNow() || store.held() != "" {
		t.Fatalf("an administrator turning steering off: closed %v, hold %q", r.closedNow(), store.held())
	}
}

// A guard that finds a hold written down closes, even if no rules were left for it to adopt.
func TestAGuardThatFindsAHeldUpgradeClosesTheMac(t *testing.T) {
	store := &memHold{version: "0.5.1+2"}
	r := newRigHolding(t, &fakeFilter{}, store)
	if !r.closedNow() {
		t.Fatal("a guard that found an upgrade held left the Mac open")
	}
}

// Only the main ruleset macOS ships is vouched for: the anchor's call first, for every packet.
func TestTheMainRulesetIsVouchedForOnlyInTheFormThatSendsEveryPacketToTheAnchor(t *testing.T) {
	stock := "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
	for name, c := range map[string]struct {
		rules string
		want  bool
	}{
		"as macOS ships it":                       {stock, true},
		"with other rules after the call":         {stock + "pass out quick all\nanchor \"vendor/*\" all\n", true},
		"with queueing lines before the call":     {"dummynet-anchor \"com.apple/*\" all\n" + stock, true},
		"extra spacing":                           {"  anchor   \"com.apple/*\"   all  \n", true},
		"called for inbound packets only":         {"scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" in all\n", false},
		"called on one interface":                 {"anchor \"com.apple/*\" on en0 all\n", false},
		"called for one protocol":                 {"anchor \"com.apple/*\" proto udp all\n", false},
		"a quick pass before the call":            {"pass out quick all\nanchor \"com.apple/*\" all\n", false},
		"another product's anchor before it":      {"anchor \"vendor/*\" all\nanchor \"com.apple/*\" all\n", false},
		"another anchor only":                     {"anchor \"other/*\" all\n", false},
		"only normalisation, no call":             {"scrub-anchor \"com.apple/*\" all fragment reassemble\n", false},
		"nothing":                                 {"", false},
		"a name that only begins like the anchor": {"anchor \"com.apple/*x\" all\n", false},
	} {
		if got := MainRulesetSendsEveryPacketToTheAnchor(c.rules); got != c.want {
			t.Errorf("%s: vouched=%v, want %v", name, got, c.want)
		}
	}
	// The form the earlier check accepted and this one must not.
	if !MainRulesetEvaluatesTheAnchor("anchor \"com.apple/*\" in all\n") {
		t.Fatal("the control changed: the prefix check no longer accepts the inbound-only call this test is about")
	}
}

// The guard answers a line once it has taken it, and an extension that never reads the answers is still heard.
func TestTheGuardAnswersEachLineItHasTaken(t *testing.T) {
	r := newRig(t, &fakeFilter{})
	c := r.dial()
	r.say(c, Message{Kind: Steering})
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	answer := make([]byte, len(Heard)+1)
	if _, err := io.ReadFull(c, answer); err != nil || string(answer) != Heard+"\n" {
		t.Fatalf("the guard answered %q, %v", answer, err)
	}
	// It had taken the line by then: the extension ending now closes the Mac.
	c.Close()
	eventually(t, "closed for an extension that said it carried and went", r.closedNow)

	// One that reads nothing: three lines, all taken.
	deaf := r.dial()
	r.say(deaf, Message{Kind: Steering})
	r.say(deaf, Message{Kind: Steering})
	r.say(deaf, Message{Kind: Stopping, Reason: 5})
	deaf.Close()
	eventually(t, "open again once an extension carries", func() bool { return !r.closedNow() })
}

func TestOnlyTheLoopbackMayBeSkippedByThePacketFilter(t *testing.T) {
	for name, c := range map[string]struct {
		out  string
		want []string
	}{
		"nothing skipped":           {"all\nen0\nlo0\n", nil},
		"the loopback skipped":      {"all\nen0\nlo0 (skip)\n", nil},
		"the Wi-Fi skipped":         {"all\nen0 (skip)\nlo0 (skip)\n", []string{"en0"}},
		"a tunnel and a group":      {"utun3 (skip)\negress (skip)\nlo0\n", []string{"utun3", "egress"}},
		"with statistics under it":  {"en1 (skip)\n\tCleared:     Mon Dec  7 10:00:00 2026\n\tReferences:  [ States:  0  Rules: 0 ]\n", []string{"en1"}},
		"a name that contains skip": {"skip0\nen0\n", nil},
	} {
		if got := InterfacesThePacketFilterSkips(c.out); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// An extension that enrolled and cannot take the Mac's traffic says so. The Mac is closed when it says it — not
// when its connection drops — and it is answered only once the rules are in the packet filter.
func TestAnExtensionThatCannotCarryIsAnsweredOnlyOnceTheMacIsClosed(t *testing.T) {
	answer := func(c net.Conn, within time.Duration) string {
		_ = c.SetReadDeadline(time.Now().Add(within))
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSuffix(line, "\n")
	}
	pf := &fakeFilter{}
	r := newRig(t, pf)
	c := r.dial()
	// Something said earlier on the connection is answered as heard; the line that cannot carry is answered by
	// name, so the first answer is not taken for the second.
	r.say(c, Message{Kind: StandingAside})
	if got := answer(c, 2*time.Second); got != Heard {
		t.Fatalf("standing aside was answered %q", got)
	}
	r.say(c, Message{Kind: CannotCarry, Version: "0.5.1+1", Since: 1796620000})
	if got := answer(c, 2*time.Second); got != "closed since=1796620000" {
		t.Fatalf("answered %q", got)
	}
	if !r.closedNow() {
		t.Fatal("answered before the Mac was closed: a guard restarted now would have closed nothing")
	}
	// Its connection dropping afterwards is not a second, unexpected stop.
	c.Close()
	settle()
	if !r.closedNow() || r.stopsSeen() != 0 {
		t.Fatalf("after it went: closed %v, unexpected stops %d", r.closedNow(), r.stopsSeen())
	}
	// The extension, started again, carries the traffic: open.
	back := r.dial()
	r.say(back, Message{Kind: Steering, Version: "0.5.1+1", Since: 1796620100})
	eventually(t, "open once an extension carries", func() bool { return !r.closedNow() })

	// The packet filter refuses: no answer, so the extension does not end believing the Mac is held.
	refusing := &fakeFilter{refuse: 1}
	r2 := newRig(t, refusing)
	c2 := r2.dial()
	r2.say(c2, Message{Kind: CannotCarry})
	if got := answer(c2, 400*time.Millisecond); got != "" {
		t.Fatalf("answered %q although the packet filter refused the rules", got)
	}
	// It asks again once the filter takes them, and is answered then.
	r2.say(c2, Message{Kind: CannotCarry})
	if got := answer(c2, 2*time.Second); got != Closed || !r2.closedNow() {
		t.Fatalf("answered %q once the Mac could be closed", got)
	}

	// The rules load and nothing consults them (a main ruleset that does not call the anchor, an interface the
	// filter skips): loaded is not closed, and the extension is not told it is.
	r4 := newRig(t, &fakeFilter{ineffective: errors.New("the main ruleset does not call the anchor")})
	c4 := r4.dial()
	r4.say(c4, Message{Kind: CannotCarry, Since: 5})
	if got := answer(c4, 400*time.Millisecond); got != "" {
		t.Fatalf("answered %q for rules nothing consults", got)
	}

	// A device installed to fail open is answered, by name, and not closed.
	r3 := newRig(t, &fakeFilter{})
	c3 := r3.dial()
	r3.say(c3, Message{Kind: CannotCarry, FailOpen: true, Since: 7})
	if got := answer(c3, 2*time.Second); got != "left_open since=7" || r3.closedNow() {
		t.Fatalf("fail-open: answered %q, closed %v", got, r3.closedNow())
	}
}

// Effective is the fake's answer to whether its rules are consulted.
func (f *fakeFilter) Effective() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.emptied {
		return errors.New("the guard's anchor does not refuse new inet tcp connections")
	}
	return f.ineffective
}

func (f *fakeFilter) empty() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.emptied = true
}

// The guard closed the Mac once, and the anchor was emptied under it afterwards (the packet filter reconfigured):
// an extension that cannot carry is not told "closed" on the strength of what the guard loaded before. The rules
// are loaded again, and the extension is answered once they are there (tenth review).
func TestAnAnchorEmptiedUnderTheGuardIsLoadedAgainBeforeClosedIsSaid(t *testing.T) {
	answer := func(c net.Conn, within time.Duration) string {
		_ = c.SetReadDeadline(time.Now().Add(within))
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSuffix(line, "\n")
	}
	pf := &fakeFilter{}
	r := newRig(t, pf)
	c := r.dial()
	r.say(c, Message{Kind: CannotCarry, Version: "0.5.1+1", Since: 1796620000})
	if got := answer(c, 2*time.Second); got != "closed since=1796620000" {
		t.Fatalf("answered %q", got)
	}
	_, closes, _ := pf.state()
	pf.empty()
	r.say(c, Message{Kind: CannotCarry, Version: "0.5.1+1", Since: 1796620009})
	if got := answer(c, 2*time.Second); got != "closed since=1796620009" {
		t.Fatalf("with the anchor emptied: answered %q", got)
	}
	if _, again, _ := pf.state(); again != closes+1 {
		t.Fatalf("closed %d times, then %d: the rules were not loaded again before \"closed\" was said", closes, again)
	}
	if err := pf.Effective(); err != nil {
		t.Fatalf("answered closed over an anchor that is still empty: %v", err)
	}
}
