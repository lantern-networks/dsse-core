//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
)

// Review R1-2 (0.5.2): an Incoming exception whose source is a network range produced no Windows Firewall rule
// (the range went to the name resolver and failed), and a deny whose host name did not resolve was dropped
// from the group, so the administrator's deny stopped nothing.

func ruleFor(t *testing.T, src, action string) fwRule {
	t.Helper()
	exp := exportWith("deny", nil, serverInitiatedExportRule{ExceptionID: "ex", SourceServer: src, ServiceFamily: "rdp", Port: 3389, Action: action})
	rules, errs := buildFirewallRules(exp, "", ipOnly)
	if len(errs) != 0 || len(rules) != 1 {
		t.Fatalf("source %q: rules %+v, errors %v", src, rules, errs)
	}
	return rules[0]
}

func TestASourceRangeStaysARangeInTheRule(t *testing.T) {
	for src, want := range map[string]string{
		"10.0.0.0/24":   "10.0.0.0/24",
		"2001:db8::/64": "2001:db8::/64",
		"10.0.0.5":      "10.0.0.5",
		"2001:db8::5":   "2001:db8::5",
		" 10.1.0.0/16 ": "10.1.0.0/16",
	} {
		r := ruleFor(t, src, "deny")
		if r.keepExisting || r.action != "Block" || len(r.remoteAddrs) != 1 || r.remoteAddrs[0] != want {
			t.Errorf("source %q became %+v, want one Block rule from %s", src, r, want)
		}
		if s := firewallReconcileScript([]fwRule{r}); !strings.Contains(s, "-RemoteAddress @('"+want+"')") {
			t.Errorf("source %q: the script does not add the range:\n%s", src, s)
		}
	}
	// An allow for a range is a rule too.
	if r := ruleFor(t, "192.0.2.0/24", "allow"); r.action != "Allow" || r.remoteAddrs[0] != "192.0.2.0/24" {
		t.Errorf("allow for a range became %+v", r)
	}
	// Host bits set: the rule names the range, as the firewall would.
	if r := ruleFor(t, "10.0.0.7/24", "deny"); r.remoteAddrs[0] != "10.0.0.0/24" {
		t.Errorf("10.0.0.7/24 became %v", r.remoteAddrs)
	}
}

func TestADenyWhoseNameDoesNotResolveKeepsTheRuleInPlace(t *testing.T) {
	exp := exportWith("deny", nil,
		serverInitiatedExportRule{ExceptionID: "ex-deny", SourceServer: "gone.example", Port: 445, ServiceFamily: "smb", Action: "deny"},
		serverInitiatedExportRule{ExceptionID: "ex-allow", SourceServer: "gone.example", Port: 445, ServiceFamily: "smb", Action: "allow"},
		serverInitiatedExportRule{ExceptionID: "ex-ok", SourceServer: "10.0.0.9", Port: 22, ServiceFamily: "ssh", Action: "deny"},
	)
	rules, errs := buildFirewallRules(exp, "", func(string) ([]net.IP, error) { return nil, errors.New("NXDOMAIN") })
	if len(errs) != 2 {
		t.Fatalf("both unresolved exceptions must be logged: %v", errs)
	}
	byName := map[string]fwRule{}
	for _, r := range rules {
		byName[r.name] = r
	}
	if r, ok := byName["DSSE-inbound-ex-deny"]; !ok || !r.keepExisting {
		t.Fatalf("the unresolved deny must be kept, got %+v", rules)
	}
	if _, ok := byName["DSSE-inbound-ex-allow"]; ok {
		t.Fatalf("an unresolved allow is not applied (dropping it opens nothing): %+v", rules)
	}
	if r := byName["DSSE-inbound-ex-ok"]; r.keepExisting || r.remoteAddrs[0] != "10.0.0.9" {
		t.Fatalf("the resolvable deny must be an ordinary rule: %+v", r)
	}

	s := firewallReconcileScript(rules)
	if !strings.Contains(s, "$keepKeys = @('"+fwManagedKey("ex-deny")+"')") || !strings.Contains(s, "$keepNames = @('DSSE-inbound-ex-deny')") {
		t.Errorf("the clear must spare the kept deny:\n%s", s)
	}
	if strings.Contains(s, "-DisplayName 'DSSE-inbound-ex-deny'") {
		t.Errorf("no new rule is added for a deny without addresses (it would block every source):\n%s", s)
	}
	if !strings.Contains(s, "-DisplayName 'DSSE-inbound-ex-ok'") {
		t.Errorf("the other deny must still be added:\n%s", s)
	}

	// An empty resolver answer counts as not resolved.
	rules, _ = buildFirewallRules(exp, "", func(string) ([]net.IP, error) { return nil, nil })
	if len(rules) != 2 || !rules[0].keepExisting {
		t.Fatalf("an empty answer must not become an any-source rule: %+v", rules)
	}
	// A resolver-less run (the lab mode) keeps the deny the same way.
	rules, _ = buildFirewallRules(exp, "", nil)
	if len(rules) != 2 || !rules[0].keepExisting {
		t.Fatalf("without a resolver: %+v", rules)
	}
	// Kept or not changes the fingerprint, so the next resolved answer is applied.
	resolved, _ := buildFirewallRules(exp, "", func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("10.0.0.20")}, nil })
	if fwFingerprint(resolved) == fwFingerprint(rules) {
		t.Fatal("the fingerprint must change once the name resolves")
	}
}

func TestTheReportCountsWhatIsInPlace(t *testing.T) {
	rules := []fwRule{
		{name: "DSSE-inbound-a", action: "Block", remoteAddrs: []string{"10.0.0.0/24"}},
		{name: "DSSE-inbound-b", action: "Block", keepExisting: true},
		{name: "DSSE-inbound-c", action: "Block", keepExisting: true},
	}
	n, problems, _ := fwReconcileOutcome(rules, "NOTINPLACE DSSE-inbound-c\r\nDSSE-COUNT 2\r\nDSSE-RECONCILE-COMPLETE\r\n")
	if n != 2 {
		t.Errorf("in place = %d, want the group's count 2", n)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "DSSE-inbound-c") || !strings.Contains(problems[0], "does not block") {
		t.Errorf("a deny that was never in place must be said: %v", problems)
	}
	// Without a count line: added minus failed; kept entries are not counted as added.
	n, problems, _ = fwReconcileOutcome(rules, "ADDFAIL DSSE-inbound-a: denied\nDSSE-RECONCILE-COMPLETE\n")
	if n != 0 || len(problems) != 1 {
		t.Errorf("without a count: %d %v", n, problems)
	}
	if n, _, _ = fwReconcileOutcome(rules[:1], "DSSE-RECONCILE-COMPLETE\n"); n != 1 {
		t.Errorf("one added, no count line: %d", n)
	}
}

// TestTheRealFirewallKeepsADenyAndTakesARange runs the reconcile script against this PC's Windows Firewall.
// It changes the DSSE group, so it runs only when asked (DSSE_FIREWALL_LIVETEST=1, elevated, no agent installed).
func TestTheRealFirewallKeepsADenyAndTakesARange(t *testing.T) {
	if os.Getenv("DSSE_FIREWALL_LIVETEST") != "1" {
		t.Skip("set DSSE_FIREWALL_LIVETEST=1 to change this PC's DSSE firewall group")
	}
	run := func(rules []fwRule) int {
		n, err := reconcileWindowsFirewallCounted(rules)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	addrs := func(name string) string {
		ps, err := hiddenPowerShell(fmt.Sprintf("(Get-NetFirewallRule -DisplayName '%s' -ErrorAction Stop | Get-NetFirewallAddressFilter).RemoteAddress -join ','", name))
		if err != nil {
			t.Fatal(err)
		}
		out, _ := ps.CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	defer func() {
		if err := removeDSSEFirewallRules(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}()

	first := []fwRule{
		{name: "DSSE-inbound-live-v4", action: "Block", protocol: "TCP", port: 3389, remoteAddrs: []string{"192.0.2.0/24"}},
		{name: "DSSE-inbound-live-v6", action: "Block", remoteAddrs: []string{"2001:db8::/64"}},
	}
	if n := run(first); n != 2 {
		t.Fatalf("after the first reconcile %d rules are in place, want 2", n)
	}
	if got := addrs("DSSE-inbound-live-v4"); got != "192.0.2.0/255.255.255.0" {
		t.Errorf("v4 range in the firewall = %q", got)
	}
	if got := addrs("DSSE-inbound-live-v6"); got != "2001:db8::/64" {
		t.Errorf("v6 range in the firewall = %q", got)
	}
	// The v4 deny's name stops resolving; the v6 deny is withdrawn.
	if n := run([]fwRule{{name: "DSSE-inbound-live-v4", action: "Block", keepExisting: true}}); n != 1 {
		t.Fatalf("the kept deny must stay and the withdrawn one go: %d in place", n)
	}
	if got := addrs("DSSE-inbound-live-v4"); got != "192.0.2.0/255.255.255.0" {
		t.Errorf("the kept deny changed: %q", got)
	}
	if got := addrs("DSSE-inbound-live-v6"); strings.Contains(got, "2001:db8") {
		t.Errorf("the withdrawn deny is still there: %q", got)
	}
}
