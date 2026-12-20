//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"testing"
)

// An administrator can change an incoming exception from allow to block and keep its ID. If the block's source
// name then does not resolve, the earlier ALLOW must not survive as "the rule already in place": only the same
// exception's enabled inbound BLOCK may be kept, and a deny that is not in place is reported, not counted.

func exportOf(rules ...serverInitiatedExportRule) *serverInitiatedExport {
	return &serverInitiatedExport{SchemaVersion: "server_initiated_export.v1", DefaultAction: "deny", Rules: rules}
}

const unresolvable = "nowhere.invalid"

func labResolver(host string) ([]net.IP, error) {
	if host == unresolvable {
		return nil, errors.New("no such host")
	}
	return []net.IP{net.ParseIP("192.0.2.77")}, nil
}

func TestEveryExceptionHasItsOwnKey(t *testing.T) {
	rules, _ := buildFirewallRules(exportOf(
		serverInitiatedExportRule{ExceptionID: "a'b", SourceServer: "192.0.2.1", Port: 18081, Action: "deny"},
		serverInitiatedExportRule{ExceptionID: "ab", SourceServer: "192.0.2.2", Port: 18081, Action: "deny"},
		serverInitiatedExportRule{ExceptionID: "c$d", SourceServer: unresolvable, Port: 18081, Action: "deny"},
	), "", labResolver)
	if len(rules) != 3 {
		t.Fatalf("rules: %+v", rules)
	}
	if rules[0].name != rules[1].name {
		t.Fatalf("the display names were expected to collide (that is the point): %q %q", rules[0].name, rules[1].name)
	}
	if rules[0].key == rules[1].key {
		t.Fatalf("two exceptions share the key %q", rules[0].key)
	}
	if rules[0].key != fwManagedKey("a'b") || rules[1].key != fwManagedKey("ab") {
		t.Fatalf("keys: %q %q", rules[0].key, rules[1].key)
	}
	if !rules[2].keepExisting || rules[2].key != fwManagedKey("c$d") {
		t.Fatalf("an unresolved deny keeps its exception's key: %+v", rules[2])
	}
	s := firewallReconcileScript(rules)
	if !strings.Contains(s, "-Name '"+fwManagedKey("a'b")+"'") || !strings.Contains(s, "-Name '"+fwManagedKey("ab")+"'") {
		t.Fatalf("each rule is created under its own key:\n%s", s)
	}
}

// The reconcile script's keep test, run by PowerShell on rule-shaped objects (no firewall change).
func TestOnlyTheSameExceptionsEnabledInboundBlockIsKept(t *testing.T) {
	key, name := fwManagedKey("ex-1"), "DSSE-inbound-ex-1"
	cases := []struct {
		label                          string
		ruleName, display, dir, action string
		enabled                        string
		want                           bool
	}{
		{"its own block", key, name, "Inbound", "Block", "True", true},
		{"its own allow", key, name, "Inbound", "Allow", "True", false},
		{"its own block, disabled", key, name, "Inbound", "Block", "False", false},
		{"its own block, outbound", key, name, "Outbound", "Block", "True", false},
		{"another exception's block with the same display name", fwManagedKey("ex'-1"), name, "Inbound", "Block", "True", false},
		{"an earlier version's block (no key)", "{6F1C0A52-1111-2222-3333-444455556666}", name, "Inbound", "Block", "True", true},
		{"an earlier version's allow (no key)", "{6F1C0A52-1111-2222-3333-444455556666}", name, "Inbound", "Allow", "True", false},
		{"an earlier version's block of another exception", "{6F1C0A52-1111-2222-3333-444455556666}", "DSSE-inbound-ex-2", "Inbound", "Block", "True", false},
	}
	script := firewallReconcileScript([]fwRule{{name: name, key: key, action: "Block", keepExisting: true}})
	fn := script[strings.Index(script, "function Test-DsseKeptDeny"):]
	fn = fn[:strings.Index(fn, "\n")+1]
	var sb strings.Builder
	sb.WriteString(fn)
	for i, c := range cases {
		fmt.Fprintf(&sb, "$o = [pscustomobject]@{ Name = '%s'; DisplayName = '%s'; Direction = '%s'; Action = '%s'; Enabled = '%s' }\n",
			c.ruleName, c.display, c.dir, c.action, c.enabled)
		fmt.Fprintf(&sb, "Write-Output ('%d=' + [string](Test-DsseKeptDeny $o @('%s') @('%s')))\n", i, key, name)
	}
	ps, err := hiddenPowerShell(sb.String())
	if err != nil {
		t.Fatal(err)
	}
	out, err := ps.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for i, c := range cases {
		want := fmt.Sprintf("%d=%v", i, c.want)
		if !strings.Contains(strings.ToLower(string(out)), strings.ToLower(want)) {
			t.Errorf("%s: want %s, PowerShell said:\n%s", c.label, want, out)
		}
	}
}

// TestTheRealFirewallDropsAnAllowWhenItsBlockCannotResolve walks the cases against this PC's Windows Firewall.
// It changes the DSSE group, so it runs only when asked (DSSE_FIREWALL_LIVETEST=1, elevated, no agent installed).
func TestTheRealFirewallDropsAnAllowWhenItsBlockCannotResolve(t *testing.T) {
	if os.Getenv("DSSE_FIREWALL_LIVETEST") != "1" {
		t.Skip("set DSSE_FIREWALL_LIVETEST=1 to change this PC's DSSE firewall group")
	}
	ps := func(script string) string {
		c, err := hiddenPowerShell(script)
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	group := func() []string {
		out := ps(fmt.Sprintf("Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName + '|' + $_.Action + '|' + $_.Enabled + '|' + $_.Name.StartsWith('%s') }; exit 0", dsseFirewallGroup, fwManagedKeyPrefix))
		var lines []string
		for _, l := range strings.Split(out, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
		sort.Strings(lines)
		return lines
	}
	apply := func(exp *serverInitiatedExport) (int, []string) {
		rules, _ := buildFirewallRules(exp, "", labResolver)
		c, err := hiddenPowerShell(firewallReconcileScript(rules))
		if err != nil {
			t.Fatal(err)
		}
		out, err := runBoundedOutput(c, firewallCleanupTimeout)
		if err != nil || !strings.Contains(out, fwReconcileDoneMarker) {
			t.Fatalf("reconcile: %v %s", err, out)
		}
		n, problems, unconfirmed := fwReconcileOutcome(rules, out)
		if len(unconfirmed) > 0 {
			t.Fatalf("not confirmed: %v", unconfirmed)
		}
		return n, problems
	}
	legacy := func(display, action string) { // a rule as an earlier version made it: a display name, no key
		ps(fmt.Sprintf("New-NetFirewallRule -DisplayName '%s' -Group '%s' -Direction Inbound -Action %s -Profile Any -Enabled True -Protocol TCP -LocalPort 18081 -RemoteAddress @('192.0.2.99') | Out-Null; 'ok'", display, dsseFirewallGroup, action))
	}
	reset := func() {
		if err := removeDSSEFirewallRules(); err != nil {
			t.Fatalf("clear the group: %v", err)
		}
	}
	reset()
	defer reset()
	rule := func(id, src, action string) serverInitiatedExportRule {
		return serverInitiatedExportRule{ExceptionID: id, SourceServer: src, Port: 18081, Action: action}
	}
	same := func(got []string, want ...string) bool {
		sort.Strings(want)
		return strings.Join(got, ";") == strings.Join(want, ";")
	}

	// 1. allow -> block that cannot resolve: the allow goes, the block is reported as not in place.
	apply(exportOf(rule("ex-1", "192.0.2.10", "allow")))
	if g := group(); !same(g, "DSSE-inbound-ex-1|Allow|True|True") {
		t.Fatalf("setup: %v", g)
	}
	n, problems := apply(exportOf(rule("ex-1", unresolvable, "deny")))
	if g := group(); len(g) != 0 || n != 0 {
		t.Errorf("allow -> unresolved block: the group holds %v (count %d), want nothing", g, n)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "DSSE-inbound-ex-1") {
		t.Errorf("the block that is not in place must be reported: %v", problems)
	}

	// 2. block -> block that cannot resolve: the block stays and counts.
	reset()
	apply(exportOf(rule("ex-2", "192.0.2.20", "deny")))
	n, problems = apply(exportOf(rule("ex-2", unresolvable, "deny")))
	if g := group(); !same(g, "DSSE-inbound-ex-2|Block|True|True") || n != 1 || len(problems) != 0 {
		t.Errorf("block -> unresolved block: %v count %d problems %v", g, n, problems)
	}

	// 3. An earlier version's block (no key) survives an unresolved block; its allow does not.
	reset()
	legacy("DSSE-inbound-ex-3", "Block")
	legacy("DSSE-inbound-ex-4", "Allow")
	n, problems = apply(exportOf(rule("ex-3", unresolvable, "deny"), rule("ex-4", unresolvable, "deny")))
	if g := group(); !same(g, "DSSE-inbound-ex-3|Block|True|False") || n != 1 {
		t.Errorf("earlier version's rules: %v count %d", g, n)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "DSSE-inbound-ex-4") {
		t.Errorf("only ex-4 is not in place: %v", problems)
	}

	// 4. block -> allow, and removal: an ordinary sync takes the old block away.
	reset()
	apply(exportOf(rule("ex-5", "192.0.2.50", "deny")))
	apply(exportOf(rule("ex-5", "192.0.2.50", "allow")))
	if g := group(); !same(g, "DSSE-inbound-ex-5|Allow|True|True") {
		t.Errorf("block -> allow: %v", g)
	}
	apply(exportOf())
	if g := group(); len(g) != 0 {
		t.Errorf("removed: %v", g)
	}

	// 5. Two IDs that share a display name are not mistaken for each other.
	reset()
	apply(exportOf(rule("ab", "192.0.2.60", "allow")))
	n, problems = apply(exportOf(rule("a'b", unresolvable, "deny")))
	if g := group(); len(g) != 0 || n != 0 || len(problems) != 1 {
		t.Errorf("a'b must not keep ab's rule: %v count %d problems %v", g, n, problems)
	}
	reset()
	apply(exportOf(rule("ab", "192.0.2.60", "deny")))
	n, _ = apply(exportOf(rule("a'b", unresolvable, "deny")))
	if g := group(); len(g) != 0 || n != 0 {
		t.Errorf("a'b must not keep ab's block either (it is ab's, and ab is gone): %v count %d", g, n)
	}

	// 6. ab is applied while a'b cannot resolve: ab's rule shares the display name, yet a'b is not in place.
	reset()
	n, problems = apply(exportOf(rule("ab", "192.0.2.60", "allow"), rule("a'b", unresolvable, "deny")))
	if g := group(); !same(g, "DSSE-inbound-ab|Allow|True|True") || n != 1 {
		t.Errorf("ab with a'b unresolved: %v count %d", g, n)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "DSSE-inbound-ab") {
		t.Errorf("a'b is not in place even though ab's rule carries the same display name: %v", problems)
	}
}
