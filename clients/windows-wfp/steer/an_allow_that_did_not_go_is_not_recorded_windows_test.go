//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// When an exception changes from allow to block, the old allow has to go. If it did not go, could not be removed,
// or the group could not be read back, the firewall may still admit a source the exceptions no longer allow: the
// sync must not count as applied, and the next sync must run it again. A deny that is simply not there yet is a
// different report from an allow that was left behind.

// fakeFirewallPS replaces the firewall cmdlets with functions over an in-memory list, so the real reconcile
// script runs end to end without touching this PC's firewall. locked: removals and additions are refused (as
// for a caller without the right to change the firewall). readFails: every read fails with something other
// than "nothing found".
func fakeFirewallPS(rules []string, locked bool, readFails bool) string {
	var sb strings.Builder
	sb.WriteString("$global:fwStore = [System.Collections.ArrayList]@()\n")
	for _, r := range rules {
		fmt.Fprintf(&sb, "[void]$global:fwStore.Add(%s)\n", r)
	}
	fmt.Fprintf(&sb, "$global:fwLocked = $%t\n$global:fwReadFails = $%t\n", locked, readFails)
	sb.WriteString(`function Get-NetFirewallRule { [CmdletBinding()] param($Group)
  if ($global:fwReadFails) { Write-Error -Category PermissionDenied -Message 'the firewall service did not answer' ; return }
  $r = @($global:fwStore | Where-Object { $_.Group -eq $Group })
  if ($r.Count -eq 0) { Write-Error -Category ObjectNotFound -Message 'no rules'; return }
  $r }
function Remove-NetFirewallRule { [CmdletBinding()] param([Parameter(ValueFromPipeline=$true)]$InputObject)
  process { if ($global:fwLocked) { Write-Error -Category PermissionDenied -Message 'Access is denied'; return }; $global:fwStore.Remove($InputObject) } }
function New-NetFirewallRule { [CmdletBinding()] param($Name, $DisplayName, $Group, $Direction, $Action, $Profile, $Enabled, $Protocol, $LocalPort, $RemoteAddress)
  if ($global:fwLocked) { Write-Error -Category PermissionDenied -Message 'Access is denied'; return }
  if (@($global:fwStore | Where-Object { $_.Name -eq $Name }).Count -gt 0) { Write-Error -Category ResourceExists -Message 'already exists'; return }
  $o = [pscustomobject]@{ Name = $Name; DisplayName = $DisplayName; Group = $Group; Direction = $Direction; Action = $Action; Enabled = [string]$Enabled }
  [void]$global:fwStore.Add($o); $o }
`)
	return sb.String()
}

func fakeRule(name, display, action string) string {
	return fmt.Sprintf("[pscustomobject]@{ Name = '%s'; DisplayName = '%s'; Group = '%s'; Direction = 'Inbound'; Action = '%s'; Enabled = 'True' }",
		name, display, dsseFirewallGroup, action)
}

func runReconcileOnFake(t *testing.T, rules []fwRule, store []string, locked, readFails bool) string {
	t.Helper()
	c, err := hiddenPowerShell(fakeFirewallPS(store, locked, readFails) + firewallReconcileScript(rules))
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return string(out)
}

func TestAnAllowThatCouldNotBeRemovedIsNotApplied(t *testing.T) {
	key := fwManagedKey("ex-1")
	oldAllow := fakeRule(key, "DSSE-inbound-ex-1", "Allow")
	resolvedBlock := []fwRule{{name: "DSSE-inbound-ex-1", key: key, action: "Block", remoteAddrs: []string{"192.0.2.10"}}}
	unresolvedBlock := []fwRule{{name: "DSSE-inbound-ex-1", key: key, action: "Block", keepExisting: true}}

	cases := []struct {
		label     string
		rules     []fwRule
		store     []string
		locked    bool
		readFails bool
		wantOK    bool
		wantIn    []string // in the unconfirmed text
		wantCount int
	}{
		{"the allow goes, the block comes", resolvedBlock, []string{oldAllow}, false, false, true, nil, 1},
		{"the allow goes, the unresolved block is reported missing", unresolvedBlock, []string{oldAllow}, false, false, true, nil, 0},
		{"the allow cannot be removed (resolved block)", resolvedBlock, []string{oldAllow}, true, false, false, []string{"could not remove DSSE-inbound-ex-1 (Allow)", "DSSE-inbound-ex-1 (Allow) is still in place"}, 0},
		{"the allow cannot be removed (unresolved block)", unresolvedBlock, []string{oldAllow}, true, false, false, []string{"could not remove DSSE-inbound-ex-1 (Allow)", "DSSE-inbound-ex-1 (Allow) is still in place"}, 0},
		{"the group cannot be read", resolvedBlock, []string{oldAllow}, false, true, false, []string{"could not read the group back before the clear", "could not read the group back after the changes"}, 0},
		{"an earlier version's allow is left", resolvedBlock, []string{fakeRule("{6F1C0A52-1111-2222-3333-444455556666}", "DSSE-inbound-ex-1", "Allow")}, true, false, false, []string{"DSSE-inbound-ex-1 (Allow) is still in place"}, 0},
		{"an empty group is not a read failure", resolvedBlock, nil, false, false, true, nil, 1},
	}
	for _, c := range cases {
		out := runReconcileOnFake(t, c.rules, c.store, c.locked, c.readFails)
		n, err := firewallCountedFromOutput(c.rules, out)
		if c.wantOK {
			if err != nil || n != c.wantCount {
				t.Errorf("%s: got %d %v, want %d applied\n%s", c.label, n, err, c.wantCount, out)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: recorded as applied (%d)\n%s", c.label, n, out)
			continue
		}
		for _, w := range c.wantIn {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q not in %v", c.label, w, err)
			}
		}
	}
}

func TestAMissingDenyAndALeftAllowAreReportedApart(t *testing.T) {
	key := fwManagedKey("ex-1")
	unresolvedBlock := []fwRule{{name: "DSSE-inbound-ex-1", key: key, action: "Block", keepExisting: true}}

	// The allow went; only the deny is missing.
	out := runReconcileOnFake(t, unresolvedBlock, []string{fakeRule(key, "DSSE-inbound-ex-1", "Allow")}, false, false)
	_, problems, unconfirmed := fwReconcileOutcome(unresolvedBlock, out)
	if len(unconfirmed) != 0 || len(problems) != 1 || !strings.Contains(problems[0], "no enabled inbound deny of it is in place") {
		t.Fatalf("missing deny: problems %v unconfirmed %v\n%s", problems, unconfirmed, out)
	}
	if strings.Contains(problems[0], "removed") {
		t.Errorf("the missing-deny report claims something about a removal it did not check: %s", problems[0])
	}

	// The allow stayed: that is said as such, not as a missing deny only.
	out = runReconcileOnFake(t, unresolvedBlock, []string{fakeRule(key, "DSSE-inbound-ex-1", "Allow")}, true, false)
	_, problems, unconfirmed = fwReconcileOutcome(unresolvedBlock, out)
	if len(unconfirmed) == 0 || !strings.Contains(strings.Join(unconfirmed, ";"), "(Allow) is still in place") {
		t.Fatalf("left allow: problems %v unconfirmed %v\n%s", problems, unconfirmed, out)
	}

	// A kept deny of its own stays and is neither missing nor left over.
	out = runReconcileOnFake(t, unresolvedBlock, []string{fakeRule(key, "DSSE-inbound-ex-1", "Block")}, false, false)
	n, problems, unconfirmed := fwReconcileOutcome(unresolvedBlock, out)
	if n != 1 || len(problems) != 0 || len(unconfirmed) != 0 {
		t.Fatalf("kept deny: %d %v %v\n%s", n, problems, unconfirmed, out)
	}
}

// The service loop: a sync that is not confirmed is not recorded, and the next tick runs it again even though
// the export did not change; once it is confirmed it is recorded and an unchanged export is skipped.
func TestAnUnconfirmedSyncIsRunAgain(t *testing.T) {
	outputs := map[string]string{
		"leftover":   "LEFTOVER DSSE-inbound-ex-1 (Allow)\nDSSE-COUNT 1\nDSSE-RECONCILE-COMPLETE\n",
		"removefail": "REMOVEFAIL DSSE-inbound-ex-1 (Allow): Access is denied\nLEFTOVER DSSE-inbound-ex-1 (Allow)\nDSSE-COUNT 1\nDSSE-RECONCILE-COMPLETE\n",
		"readfail":   "READFAIL after the changes: the firewall service did not answer\nDSSE-RECONCILE-COMPLETE\n",
	}
	for label, bad := range outputs {
		var mu sync.Mutex
		calls := 0
		x := newIncomingExceptions(nil, "https://edge.invalid", time.Hour)
		x.resolve = ipOnly
		x.fetch = func(context.Context) (*serverInitiatedExport, error) {
			return exportWith("deny", []string{}, serverInitiatedExportRule{ExceptionID: "ex-1", SourceServer: "10.0.0.5", Action: "deny"}), nil
		}
		x.reconcile = func(rules []fwRule) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			calls++
			if calls <= 2 {
				return firewallCountedFromOutput(rules, bad)
			}
			return firewallCountedFromOutput(rules, "DSSE-COUNT 1\nDSSE-RECONCILE-COMPLETE\n")
		}
		x.interval = 20 * time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		go x.run(ctx)
		waitIncoming(t, func() bool { mu.Lock(); defer mu.Unlock(); return calls >= 2 })
		if got := x.applied.Load(); got != -1 {
			t.Errorf("%s: recorded %d rules after an unconfirmed sync", label, got)
		}
		waitIncoming(t, func() bool { return x.applied.Load() == 1 })
		mu.Lock()
		after := calls
		mu.Unlock()
		time.Sleep(150 * time.Millisecond)
		cancel()
		mu.Lock()
		if calls != after {
			t.Errorf("%s: a confirmed, unchanged sync ran again (%d -> %d)", label, after, calls)
		}
		mu.Unlock()
	}
}

// TestTheRealFirewallKeepsAnAllowItCouldNotRemoveUnapplied puts an allow in the DSSE group of this PC's firewall,
// then runs the reconcile for a block of the same exception WITHOUT administrator rights (explorer.exe starts it
// with the limited token), so the real firewall refuses the removal. The output must not count as applied.
// Opt-in: DSSE_FIREWALL_LIVETEST=1, elevated, no agent installed.
func TestTheRealFirewallKeepsAnAllowItCouldNotRemoveUnapplied(t *testing.T) {
	if os.Getenv("DSSE_FIREWALL_LIVETEST") != "1" {
		t.Skip("set DSSE_FIREWALL_LIVETEST=1 to change this PC's DSSE firewall group")
	}
	if err := removeDSSEFirewallRules(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := removeDSSEFirewallRules(); err != nil {
			t.Errorf("clear the group: %v", err)
		}
	}()
	allow, _ := buildFirewallRules(exportOf(serverInitiatedExportRule{ExceptionID: "ex-1", SourceServer: "192.0.2.10", Port: 18081, Action: "allow"}), "", labResolver)
	if _, err := reconcileWindowsFirewallCounted(allow); err != nil {
		t.Fatalf("setup: %v", err)
	}
	for _, block := range [][]fwRule{
		mustRules(exportOf(serverInitiatedExportRule{ExceptionID: "ex-1", SourceServer: "192.0.2.10", Port: 18081, Action: "deny"})),
		mustRules(exportOf(serverInitiatedExportRule{ExceptionID: "ex-1", SourceServer: unresolvable, Port: 18081, Action: "deny"})),
	} {
		out := runLimited(t, firewallReconcileScript(block))
		n, err := firewallCountedFromOutput(block, out)
		if err == nil {
			t.Fatalf("recorded as applied (%d) although the allow could not be removed:\n%s", n, out)
		}
		if !strings.Contains(err.Error(), "(Allow) is still in place") || !strings.Contains(err.Error(), "could not remove") {
			t.Errorf("the report: %v", err)
		}
		t.Logf("limited-token reconcile: %v", err)
	}
	// The allow is really still there; an elevated sync then takes it away and is recorded.
	block := mustRules(exportOf(serverInitiatedExportRule{ExceptionID: "ex-1", SourceServer: unresolvable, Port: 18081, Action: "deny"}))
	if n, err := reconcileWindowsFirewallCounted(block); err != nil || n != 0 {
		t.Fatalf("the elevated sync after it: %d %v", n, err)
	}
}

func mustRules(exp *serverInitiatedExport) []fwRule {
	r, _ := buildFirewallRules(exp, "", labResolver)
	return r
}

// runLimited runs a PowerShell script with this desktop user's limited token (explorer.exe starts what it is
// given unelevated) and returns what it printed.
func runLimited(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	ps1, out, done := filepath.Join(dir, "s.ps1"), filepath.Join(dir, "out.txt"), filepath.Join(dir, "done.txt")
	body := "$ErrorActionPreference = 'Continue'\n& {\n" + script + "\n} *>&1 | Out-File -Encoding utf8 '" + out + "'\n'done' | Out-File '" + done + "'\n"
	if err := os.WriteFile(ps1, append([]byte{0xEF, 0xBB, 0xBF}, []byte(body)...), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := filepath.Join(dir, "s.cmd")
	if err := os.WriteFile(cmd, []byte("@powershell.exe -NoProfile -ExecutionPolicy Bypass -File \""+ps1+"\"\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("explorer.exe", cmd).Run() // explorer's exit code says nothing about the script
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if _, err := os.Stat(done); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the limited-token script did not finish")
		}
		time.Sleep(500 * time.Millisecond)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(string(b), "\xef\xbb\xbf")
}
