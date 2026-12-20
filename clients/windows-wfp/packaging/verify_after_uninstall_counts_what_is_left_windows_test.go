//go:build windows

package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// R4-1 and the uninstall lock file (12-19): after an uninstall, the verifier fails on a withdrawn-exclusion block
// that is still in place, says n/a when the filters cannot be read (never "none left"), and fails on a
// C:\Program Files\DSSE that is still there, even empty.

// countBlocks runs the script's own Get-WithdrawnExclusionBlockCount with netsh replaced: it writes filters (a
// filter list as netsh would) or fails to write anything.
func countBlocks(t *testing.T, filters string) string {
	t.Helper()
	script, err := filepath.Abs("verify-windows-install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	ps := `
function netsh { $f = ($args | Where-Object { "$_" -like 'file=*' }) -replace '^file=', ''; if ($env:T_FILTERS -ne 'UNREADABLE') { Set-Content -Path $f -Value $env:T_FILTERS } }
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:T_SCRIPT, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-WithdrawnExclusionBlockCount' }, $true)) { Invoke-Expression $f.Extent.Text }
$n = Get-WithdrawnExclusionBlockCount
if ($null -eq $n) { 'NULL' } else { "$n" }
`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps)
	cmd.Env = append(os.Environ(), "T_SCRIPT="+script, "T_FILTERS="+filters)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("powershell: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestTheVerifierCountsTheWithdrawnExclusionBlocks(t *testing.T) {
	two := `<item><displayData><name>DsseWithdrawnExclusionBlockNewV4</name></displayData></item>` +
		`<item><displayData><name>DsseWithdrawnExclusionBlockNewV6</name></displayData></item>` +
		`<item><displayData><name>DsseFailClosedHoldBlockV4</name></displayData></item>`
	if got := countBlocks(t, two); got != "2" {
		t.Fatalf("two block rows and a hold row: %s, want 2", got)
	}
	if got := countBlocks(t, `<item><displayData><name>DsseFailClosedHoldBlockV4</name></displayData></item>`); got != "0" {
		t.Fatalf("only a hold row: %s, want 0", got)
	}
	if got := countBlocks(t, "UNREADABLE"); got != "NULL" {
		t.Fatalf("filters that could not be read: %s, want NULL (n/a, never 0)", got)
	}
	src, err := os.ReadFile("verify-windows-install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "if ($AfterUninstall) {")
	if i < 0 {
		t.Fatal("no -AfterUninstall section")
	}
	after := s[i:]
	for _, want := range []string{
		"$wblock = Get-WithdrawnExclusionBlockCount",
		`if ($null -eq $wblock) { na "whether the withdrawn-exclusion blocks are gone could not be read`,
		`elseif ($wblock -gt 0) {
    bad "withdrawn-exclusion blocks are STILL IN PLACE`,
	} {
		if !strings.Contains(strings.ReplaceAll(after, "\r\n", "\n"), want) {
			t.Errorf("the -AfterUninstall section does not have: %s", want)
		}
	}
}

// The whole -AfterUninstall run with ProgramFiles pointed at a folder holding an empty DSSE folder.
func TestTheVerifierFailsOnAnEmptyProgramFilesFolderLeftByTheUninstall(t *testing.T) {
	script, err := filepath.Abs("verify-windows-install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	pf := t.TempDir()
	run := func() string {
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-AfterUninstall")
		// Windows sets a 64-bit process's ProgramFiles from ProgramW6432.
		cmd.Env = append(os.Environ(), "ProgramFiles="+pf, "ProgramW6432="+pf)
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if out := run(); !strings.Contains(out, "ok   "+filepath.Join(pf, "DSSE")+" is gone") {
		t.Fatalf("no DSSE folder: the run did not say it is gone:\n%s", out)
	}
	if err := os.Mkdir(filepath.Join(pf, "DSSE"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out := run(); !strings.Contains(out, "FAIL "+filepath.Join(pf, "DSSE")+" is still there after the uninstall (0 item(s))") {
		t.Fatalf("an empty DSSE folder left behind did not fail:\n%s", out)
	}
}

// ★ 0.5.2 A10: the whole -AfterUninstall run with ProgramData pointed at a folder: the updater's files and the
// release tool folder left behind fail; the administrator's local plan.json alone does not.
func TestTheVerifierFailsOnTheUpdatersFilesLeftByTheUninstall(t *testing.T) {
	script, err := filepath.Abs("verify-windows-install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	pd, pf := t.TempDir(), t.TempDir()
	dsse := filepath.Join(pd, "DSSE")
	run := func() string {
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-AfterUninstall")
		cmd.Env = append(os.Environ(), "ProgramData="+pd, "ProgramFiles="+pf, "ProgramW6432="+pf)
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	put := func(rel string) {
		p := filepath.Join(dsse, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	upd, hold := filepath.Join(dsse, "update"), filepath.Join(dsse, "fail-closed-hold")
	out := run()
	for _, want := range []string{"ok   the updater's files are gone", "ok   " + hold + " is gone"} {
		if !strings.Contains(out, want) {
			t.Fatalf("nothing left: missing %q:\n%s", want, out)
		}
	}
	put(`update\plan.json`)
	if out := run(); !strings.Contains(out, "ok   the updater's files are gone (the local plan.json is kept)") {
		t.Fatalf("only the local plan: \n%s", out)
	}
	put(`update\update.lock`)
	put(`update\reports\last-refusal`)
	if out := run(); !strings.Contains(out, "FAIL the updater's files are still in "+upd+" after the uninstall (2 item(s): ") {
		t.Fatalf("the updater's files left behind did not fail:\n%s", out)
	}
	if err := os.MkdirAll(hold, 0o755); err != nil {
		t.Fatal(err)
	}
	if out := run(); !strings.Contains(out, "FAIL "+hold+" is still there after the uninstall (0 item(s))") {
		t.Fatalf("an empty release tool folder left behind did not fail:\n%s", out)
	}
}
