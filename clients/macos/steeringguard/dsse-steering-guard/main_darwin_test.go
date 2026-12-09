//go:build darwin

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/lantern-networks/dsse-core/clients/macos/steeringguard"
)

// fakePfctl stands in for pfctl: it records every call and answers from what the test set.
type fakePfctl struct {
	mu        sync.Mutex
	calls     []string
	anchor    string // what `-a <anchor> -s rules` says
	states    int
	enabled   bool
	nextToken string
}

func (p *fakePfctl) run(stdin string, args ...string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	call := strings.Join(args, " ")
	p.calls = append(p.calls, call)
	switch call {
	case "-a " + steeringguard.Anchor + " -s rules":
		return p.anchor, nil
	case "-s Interfaces -v":
		return "all\nen0\nlo0 (skip)\nutun3\n", nil // the loopback skipped, as many configurations have it
	case "-s rules":
		return "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n", nil
	case "-s info":
		status := "Disabled"
		if p.enabled {
			status = "Enabled for 0 days 00:00:09"
		}
		return "Status: " + status + "           Debug: Urgent\n\nState Table                          Total             Rate\n" +
			"  current entries                        " + strconv.Itoa(p.states) + "               \n", nil
	case "-E":
		p.enabled = true
		return "pf enabled\nToken : " + p.nextToken + "\n", nil
	case "-a " + steeringguard.Anchor + " -F rules":
		p.anchor = ""
	}
	if strings.HasPrefix(call, "-a "+steeringguard.Anchor+" -f -") {
		p.anchor = stdin
	}
	return "", nil
}

func (p *fakePfctl) took() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.calls
	p.calls = nil
	return out
}

func withFakePfctl(t *testing.T) (*fakePfctl, *filter) {
	t.Helper()
	fake := &fakePfctl{nextToken: "4242"}
	saved, savedShow := pf, pfShow
	pf = fake.run
	// Through pf as it is at the moment of the call, so a test that replaces pf replaces what is shown too.
	pfShow = func(args ...string) (string, error) { return pf("", args...) }
	t.Cleanup(func() { pf, pfShow = saved, savedShow })
	f := newFilter(nil)
	f.token = filepath.Join(t.TempDir(), "pf-token")
	return fake, f
}

// Opening takes out the anchor's filter rules, its redirects and its table, and nothing else: not the filter's
// state table, whose states keep what the rules refused on the loopback interface, and not the reference that
// keeps the filter on, without which no state is consulted.
func TestOpeningTakesOutTheRulesAndKeepsTheStatesAndTheFilterOn(t *testing.T) {
	fake, f := withFakePfctl(t)
	if err := os.WriteFile(f.token, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake.anchor = "pass out quick route-to (lo0 127.0.0.1) inet proto tcp all flags S/SA keep state\n"
	if err := f.Open(); err != nil {
		t.Fatal(err)
	}
	calls := fake.took()
	for _, want := range []string{"rules", "nat", "Tables"} {
		if !slices.Contains(calls, "-a "+steeringguard.Anchor+" -F "+want) {
			t.Fatalf("opening left the anchor's %s in place: %q", want, calls)
		}
	}
	for _, call := range calls {
		if strings.Contains(call, "-F all") || strings.Contains(call, "-F states") || strings.HasPrefix(call, "-k") ||
			strings.HasPrefix(call, "-X") || strings.HasPrefix(call, "-d") {
			t.Fatalf("opening ran pfctl %s, which takes the states or the filter with it", call)
		}
	}
	if _, err := os.Stat(f.token); err != nil {
		t.Fatalf("opening gave the filter back: %v", err)
	}
}

// The reference is given back only once the rules are out and the filter holds no state at all; the uninstaller
// gives it back at once.
func TestTheFilterIsGivenBackOnceItHoldsNoState(t *testing.T) {
	fake, f := withFakePfctl(t)
	// Nothing held: nothing asked.
	if err := f.Release(); err != nil || len(fake.took()) != 0 {
		t.Fatal("asked pfctl with no reference held")
	}
	if err := os.WriteFile(f.token, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake.enabled = true
	// Rules in place: kept.
	fake.anchor = "pass out quick route-to (lo0 127.0.0.1) inet proto tcp all flags S/SA keep state\n"
	fake.states = 0
	if err := f.Release(); err != nil {
		t.Fatal(err)
	}
	if calls := fake.took(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "-X") }) {
		t.Fatalf("gave the filter back with the rules in place: %q", calls)
	}
	// Out, with states: kept, however many ticks.
	fake.anchor = ""
	fake.states = 2
	for range 3 {
		if err := f.Release(); err != nil {
			t.Fatal(err)
		}
	}
	if calls := fake.took(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "-X") }) {
		t.Fatalf("gave the filter back while it holds states: %q", calls)
	}
	if _, err := os.Stat(f.token); err != nil {
		t.Fatal("the reference was dropped while states remain")
	}
	// No state left: given back, once.
	fake.states = 0
	if err := f.Release(); err != nil {
		t.Fatal(err)
	}
	if calls := fake.took(); !slices.Contains(calls, "-X 4242") {
		t.Fatalf("did not give the filter back with no state left: %q", calls)
	}
	if _, err := os.Stat(f.token); !os.IsNotExist(err) {
		t.Fatal("the reference stayed written down after it was given back")
	}

	// The uninstaller: out and given back, states or not.
	if err := os.WriteFile(f.token, []byte("4243\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake.states = 5
	if err := f.releaseNow(); err != nil {
		t.Fatal(err)
	}
	calls := fake.took()
	if !slices.Contains(calls, "-X 4243") || !slices.Contains(calls, "-a "+steeringguard.Anchor+" -F rules") {
		t.Fatalf("the uninstaller's release: %q", calls)
	}
}

// Closing takes a reference unless the guard holds one and the filter is on: one kept from before that the filter
// was switched off under is taken again.
func TestClosingMakesSureTheFilterIsOn(t *testing.T) {
	fake, f := withFakePfctl(t)
	f.refusers = steeringguard.NewRefusers(func(string, string) (net.Listener, error) { return nil, errors.New("no port here") }, nil)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(fake.took(), "-E") {
		t.Fatal("closing without a reference did not take one")
	}
	if raw, _ := os.ReadFile(f.token); strings.TrimSpace(string(raw)) != "4242" {
		t.Fatalf("the reference written down is %q", raw)
	}
	// Held and on: not taken again.
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(fake.took(), "-E") {
		t.Fatal("took a second reference while holding one and the filter on")
	}
	// Held, but the filter was switched off: taken again.
	fake.enabled = false
	fake.nextToken = "5151"
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(fake.took(), "-E") {
		t.Fatal("left the filter off under a reference kept from before")
	}
	if raw, _ := os.ReadFile(f.token); strings.TrimSpace(string(raw)) != "5151" {
		t.Fatalf("the reference written down is %q", raw)
	}
}

// The package build reads the guard's identity back and refuses a guard that does not say the version and source it
// was stamped with, in the updater's form (build_macos_ne_pkg.sh: "$version+$DSSE_SOURCE_CONTENT_ID").
func TestTheGuardSaysItsBuildAsThePackageBuildReadsIt(t *testing.T) {
	savedVersion, savedCommit := buildVersion, buildCommit
	t.Cleanup(func() { buildVersion, buildCommit = savedVersion, savedCommit })
	buildVersion, buildCommit = "0.5.1", "source-e2717fbf"
	if got := versionLine(); !strings.Contains(got, "0.5.1+source-e2717fbf") || !strings.HasPrefix(got, "dsse-steering-guard ") {
		t.Fatalf("the guard says %q", got)
	}
	script, err := os.ReadFile("../../../macos-network-extension/packaging/build_macos_ne_pkg.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `[ -z "${DSSE_SOURCE_CONTENT_ID:-}" ] || expected_updater="$version+$DSSE_SOURCE_CONTENT_ID"`) ||
		!strings.Contains(string(script), `steering guard build identity does not match $expected_updater`) {
		t.Fatal("the package build no longer reads the guard's identity in the updater's form; this test names the wrong form")
	}
}

// The package's preinstall runs the guard it carries to close the Mac for the upgrade. It answers nil only when
// the rules are in the filter, the filter is on, and the hold reads back; anything else leaves no hold behind
// and is an error the preinstall refuses on.
func TestHoldingForAnUpgradeSucceedsOnlyWithTheRulesInAndTheHoldWritten(t *testing.T) {
	fake, f := withFakePfctl(t)
	hold := upgradeHold{path: filepath.Join(t.TempDir(), "run", "upgrade-hold")}
	if err := holdForUpgrade(f, hold, "0.5.1+abc"); err != nil {
		t.Fatalf("hold: %v", err)
	}
	if held, _ := hold.Load(); held != "0.5.1+abc" {
		t.Fatalf("the hold reads %q", held)
	}
	if closed, _ := f.Closed(); !closed || !fake.enabled {
		t.Fatalf("closed=%v filter on=%v after a hold that said it succeeded", closed, fake.enabled)
	}
	if strings.Contains(fake.anchor, "rdr ") && !strings.Contains(fake.anchor, "port 1") {
		t.Fatalf("the rules send refused connections to a refusal port no process of this run will hold:\n%s", fake.anchor)
	}

	// The filter takes nothing: no hold is left for the next guard to keep the Mac closed on rules that are not there.
	saved := pf
	t.Cleanup(func() { pf = saved })
	fake.anchor, fake.enabled = "", false // a Mac nothing has closed yet
	for name, broken := range map[string]func(stdin string, args ...string) (string, error){
		"the rules do not load": func(stdin string, args ...string) (string, error) {
			if slices.Contains(args, "-f") {
				return "", errors.New("pfctl: syntax error")
			}
			return fake.run(stdin, args...)
		},
		"the rules are not there after loading": func(stdin string, args ...string) (string, error) {
			if strings.Join(args, " ") == "-a "+steeringguard.Anchor+" -s rules" {
				return "", nil
			}
			return fake.run(stdin, args...)
		},
		"the main ruleset does not read the anchor": func(stdin string, args ...string) (string, error) {
			if strings.Join(args, " ") == "-s rules" {
				return "scrub-anchor \"other/*\" all fragment reassemble\nanchor \"other/*\" all\n", nil
			}
			return fake.run(stdin, args...)
		},
		"the main ruleset calls the anchor for inbound packets only": func(stdin string, args ...string) (string, error) {
			if strings.Join(args, " ") == "-s rules" {
				return "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" in all\n", nil
			}
			return fake.run(stdin, args...)
		},
		"the packet filter skips the interface this Mac sends on": func(stdin string, args ...string) (string, error) {
			if strings.Join(args, " ") == "-s Interfaces -v" {
				return "all\nen0 (skip)\nlo0 (skip)\nutun3\n", nil
			}
			return fake.run(stdin, args...)
		},
		"the skipped interfaces cannot be read": func(stdin string, args ...string) (string, error) {
			if strings.Join(args, " ") == "-s Interfaces -v" {
				return "", errors.New("pfctl: DIOCIGETIFACES: Operation not permitted")
			}
			return fake.run(stdin, args...)
		},
		"the main ruleset cannot be read": func(stdin string, args ...string) (string, error) {
			if strings.Join(args, " ") == "-s rules" {
				return "", errors.New("pfctl: Operation not permitted")
			}
			return fake.run(stdin, args...)
		},
		"the filter does not come on": func(stdin string, args ...string) (string, error) {
			if strings.Join(args, " ") == "-s info" {
				return "Status: Disabled\n", nil
			}
			return fake.run(stdin, args...)
		},
	} {
		pf = broken
		fresh := newFilter(nil)
		fresh.token = filepath.Join(t.TempDir(), "pf-token")
		h := upgradeHold{path: filepath.Join(t.TempDir(), "upgrade-hold")}
		if err := holdForUpgrade(fresh, h, "0.5.1+abc"); err == nil {
			t.Fatalf("%s, and the hold said it succeeded", name)
		}
		if held, _ := h.Load(); held != "" {
			t.Fatalf("%s, and a hold for %q was left behind", name, held)
		}
		// Nothing this run changed is left: no rules it loaded, no reference keeping the packet filter on.
		if closed, _ := fresh.Closed(); closed && name != "the rules are not there after loading" {
			t.Fatalf("%s, and the rules this run loaded were left in the packet filter", name)
		}
		if _, err := os.Stat(fresh.token); err == nil {
			t.Fatalf("%s, and the reference this run took to keep the packet filter on was not given back", name)
		}
		fake.anchor, fake.enabled = "", false
	}
	// A failure on a Mac an earlier guard already holds closed gives back nothing of that guard's.
	pf = func(stdin string, args ...string) (string, error) {
		if strings.Join(args, " ") == "-s info" {
			return "Status: Disabled\n", nil
		}
		return fake.run(stdin, args...)
	}
	earlier := newFilter(nil)
	earlier.token = filepath.Join(t.TempDir(), "pf-token")
	if err := os.WriteFile(earlier.token, []byte("777\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake.anchor = "block return out all\n"
	fake.took()
	if err := holdForUpgrade(earlier, upgradeHold{path: filepath.Join(t.TempDir(), "upgrade-hold")}, "0.5.1+abc"); err == nil {
		t.Fatal("the filter did not come on, and the hold said it succeeded")
	}
	if _, err := os.Stat(earlier.token); err != nil {
		t.Fatal("a failed hold gave back the reference an earlier guard holds")
	}
	if slices.Contains(fake.took(), "-a "+steeringguard.Anchor+" -F rules") {
		t.Fatal("a failed hold took out rules that were in place before it")
	}
	pf = fake.run
	if err := holdForUpgrade(f, upgradeHold{path: "/dev/null/nowhere/upgrade-hold"}, "0.5.1+abc"); err == nil {
		t.Fatal("the hold could not be written, and the hold said it succeeded")
	}
	if err := holdForUpgrade(f, hold, " "); err == nil {
		t.Fatal("held for no version")
	}
}

// pfctl prints diagnostics beside its answer every time it runs on macOS. They are not the answer: the first
// rule of a ruleset that is exactly right is still its first rule.
func TestWhatPfctlShowsIsReadWithoutWhatItSaysBesideIt(t *testing.T) {
	script := filepath.Join(t.TempDir(), "pfctl")
	body := "#!/bin/sh\n" +
		"echo 'No ALTQ support in kernel' >&2\necho 'ALTQ related functions disabled' >&2\n" +
		"if [ \"$1\" = fail ]; then echo 'pfctl: /dev/pf: Permission denied' >&2; exit 1; fi\n" +
		"printf 'scrub-anchor \"com.apple/*\" all fragment reassemble\\nanchor \"com.apple/*\" all\\n'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	out, said, err := runPfctl(script, "", "-s", "rules")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said, "ALTQ") || strings.Contains(out, "ALTQ") {
		t.Fatalf("the two were not kept apart: out=%q said=%q", out, said)
	}
	if !steeringguard.MainRulesetSendsEveryPacketToTheAnchor(out) {
		t.Fatalf("a ruleset that is exactly right was not vouched for:\n%s", out)
	}
	// The control: read as one, the diagnostic is taken for the first rule — the refusal this test is about.
	if steeringguard.MainRulesetSendsEveryPacketToTheAnchor(said + out) {
		t.Fatal("the control changed: with the diagnostics first the check no longer fails")
	}
	// And what the checks are handed is what was shown, alone; a failure names what pfctl said about it.
	shown, err := showWith(script, "-s", "rules")
	if err != nil || strings.Contains(shown, "ALTQ") || !steeringguard.MainRulesetSendsEveryPacketToTheAnchor(shown) {
		t.Fatalf("the checks are handed %q, %v", shown, err)
	}
	if _, err := showWith(script, "fail"); err == nil || !strings.Contains(err.Error(), "Permission denied") {
		t.Fatalf("a failed show does not say why: %v", err)
	}
	if _, said, err := runPfctl(script, "", "fail"); err == nil || !strings.Contains(said, "Permission denied") {
		t.Fatalf("a failure lost what pfctl said about it: %q %v", said, err)
	}
}

// The checks that read a ruleset ask for what pfctl SHOWS, not for everything it printed.
func TestTheRulesetChecksReadOnlyWhatPfctlShows(t *testing.T) {
	src, err := os.ReadFile("main_darwin.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(src), "\n") {
		code, _, _ := strings.Cut(line, "//")
		if strings.Contains(code, `pf("", `) && strings.Contains(code, `"-s"`) {
			t.Errorf("a show command is read with pfctl's diagnostics mixed in: %s", strings.TrimSpace(line))
		}
	}
}

func TestTheRunningGuardCanSayWhetherItsRulesAreConsulted(t *testing.T) {
	fake, f := withFakePfctl(t)
	if err := f.Effective(); err == nil {
		t.Fatal("rules never loaded were said to be consulted")
	}
	f.refusers = noRefusalPorts()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Effective(); err != nil {
		t.Fatalf("a stock Mac: %v", err)
	}
	saved := pf
	t.Cleanup(func() { pf = saved })
	for name, answer := range map[string][2]string{
		"an inbound-only call": {"-s rules", "anchor \"com.apple/*\" in all\n"},
		"a skipped interface":  {"-s Interfaces -v", "en0 (skip)\nlo0 (skip)\n"},
		"the filter off":       {"-s info", "Status: Disabled\n"},
		"the anchor emptied":   {"-a " + steeringguard.Anchor + " -s rules", ""},
		"IPv6 gone":            {"-a " + steeringguard.Anchor + " -s rules", keepOnly(fake.anchor, " inet ")},
	} {
		pf = func(stdin string, args ...string) (string, error) {
			if strings.Join(args, " ") == answer[0] {
				return answer[1], nil
			}
			return fake.run(stdin, args...)
		}
		if err := f.Effective(); err == nil {
			t.Errorf("%s: the guard said its rules are consulted", name)
		}
	}
}

func keepOnly(rules, family string) string {
	var kept []string
	for _, line := range strings.Split(rules, "\n") {
		if !strings.Contains(line, "route-to") || strings.Contains(line, family) {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// The packet filter reconfigured under a guard that holds the Mac closed empties its anchor while its addresses
// and refusal ports stay the same: the round that keeps the rules current loads them again, and keeps the filter
// on, instead of trusting its memory of what it loaded (tenth review).
func TestTheRulesAreLoadedAgainWhenTheAnchorWasEmptiedUnderTheGuard(t *testing.T) {
	fake, f := withFakePfctl(t)
	f.refusers = noRefusalPorts()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	loaded := fake.anchor
	fake.took()
	if err := f.Refresh(); err != nil {
		t.Fatal(err)
	}
	for _, call := range fake.took() {
		if strings.HasPrefix(call, "-a "+steeringguard.Anchor+" -f -") {
			t.Fatalf("rules in place and unchanged were loaded again: %q", call)
		}
	}
	fake.mu.Lock()
	fake.anchor, fake.enabled = "", false
	fake.mu.Unlock()
	if err := f.Refresh(); err != nil {
		t.Fatal(err)
	}
	if fake.anchor != loaded || !fake.enabled {
		t.Fatalf("after the anchor was emptied: anchor %q, filter on %v", fake.anchor, fake.enabled)
	}
	if err := f.Effective(); err != nil {
		t.Fatalf("loaded again and not closed: %v", err)
	}
}

// The package's hold reads every rule back from the anchor: a packet filter that kept only some of them (IPv4
// only, say) is not a Mac held closed, and the upgrade is refused (tenth review).
func TestHoldingForAnUpgradeNeedsEveryRuleInTheAnchor(t *testing.T) {
	fake, f := withFakePfctl(t)
	saved := pf
	t.Cleanup(func() { pf = saved })
	pf = func(stdin string, args ...string) (string, error) {
		out, err := fake.run(stdin, args...)
		if strings.Join(args, " ") == "-a "+steeringguard.Anchor+" -s rules" {
			return keepOnly(out, " inet "), err
		}
		return out, err
	}
	hold := upgradeHold{path: filepath.Join(t.TempDir(), "upgrade-hold")}
	if err := holdForUpgrade(f, hold, "0.5.1+20261207"); err == nil {
		t.Fatal("held for an upgrade with the IPv6 rules missing from the anchor")
	}
	if held, _ := hold.Load(); held != "" {
		t.Fatalf("the refused hold was left written: %q", held)
	}
}

func noRefusalPorts() *steeringguard.Refusers {
	return steeringguard.NewRefusers(func(string, string) (net.Listener, error) { return nil, errors.New("no port here") }, nil)
}

// The filter switched off under rules that are still in place (a packet filter reconfigured, `pfctl -d`): the
// round that keeps the rules current takes it on again, and says so once (eleventh review).
func TestTheRoundTakesTheFilterOnAgainWhenItWasSwitchedOff(t *testing.T) {
	fake, f := withFakePfctl(t)
	f.refusers = noRefusalPorts()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	fake.took()
	if err := f.Refresh(); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(fake.took(), "-E") {
		t.Fatal("took the filter on again while it was on")
	}
	fake.mu.Lock()
	fake.enabled = false
	fake.mu.Unlock()
	if err := f.Refresh(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(fake.took(), "-E") || !fake.enabled {
		t.Fatal("the round left the filter off under rules in place")
	}
	if err := f.Effective(); err != nil {
		t.Fatalf("on again and not closed: %v", err)
	}
}
