//go:build windows

package main

// inbound_netsh_windows.go — server-initiated inbound enforcement via the STANDARD Windows Defender Firewall
// (real, visible inbound rules) instead of the custom WFP callout driver (capture_wfp_inbound.go / driver.c).
// See docs/server_initiated_windows_firewall_handoff.md.
//
// It reuses the existing fetch (loadInboundExport → server_initiated_export.v1), the group filter
// (groupMatches) and the service_family→protocol mapping (serviceFamilyProtocol); it only changes ENFORCEMENT
// from an IOCTL-to-driver to Windows Firewall rules. Windows already default-denies unsolicited inbound, so
// v1 manages only the exception rules and never touches the profile DefaultInboundAction (handoff
// recommendation: least surprise). Observe (log/log_alert) actions get no enforcing rule in v1.
//
// It shells out to powershell.exe, and the installed agent runs it from the service (inbound_service_windows.go,
// LocalSystem, session 0). Measured 2026-12-14 on the development PC with a LocalSystem service in session 0:
// adding a rule with a network range, reading it back and removing it all succeeded, three times in a row.
// A child process from session 0 has failed before on a PC whose session-0 desktop heap was exhausted
// (0xC0000142, 2026-07-01; see winnet_api_windows.go). If that happens here, the reconcile fails, is logged and
// retried, and the device report keeps the number of rules actually in place, so the Console shows the gap.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/winbin"
)

// dsseFirewallGroup tags every rule we create so a poll can list + clear our own rules idempotently without
// touching anything else in the machine's firewall.
const dsseFirewallGroup = "DSSE Server-Initiated"

// fwReconcileEvery forces a full reconcile every N polls even when the export is unchanged, so manual rule
// deletion/tampering self-heals without delete/recreate flapping on every poll.
const fwReconcileEvery = 10

// hiddenPowerShell runs a PowerShell (NetSecurity module) command with no visible window — mirrors hiddenNetsh
// in quicblock_windows.go. Firewall changes require an ELEVATED process.
func hiddenPowerShell(script string) (*exec.Cmd, error) {
	// From the system directory, never %PATH% — see package winbin. This one runs an ELEVATED script that
	// rewrites the machine's inbound firewall rules; "whatever answers first on the search path" is not an
	// acceptable answer to which interpreter gets to do that.
	ps, err := winbin.PowerShell()
	if err != nil {
		return nil, err
	}
	c := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c, nil
}

// fwRule is one desired Windows Firewall inbound rule, derived from an export rule.
type fwRule struct {
	name        string   // DSSE-inbound-<exception_id>, the display name (some characters of the ID are dropped)
	key         string   // the rule's Name: fwManagedKey(exception_id), one per exception (see fwManagedKey)
	action      string   // Allow | Block
	protocol    string   // TCP | UDP | "" (any; port is then ignored — -LocalPort needs a protocol)
	port        int      // 0 = any
	remoteAddrs []string // source IPs or network ranges (CIDR); empty = any source
	// keepExisting marks a deny whose source could not be turned into addresses this time (a host name that did
	// not resolve). No rule is added for it, but the same exception's enabled inbound BLOCK already in the group is
	// left in place, so a failed lookup never silently removes an administrator's deny. Nothing else of that
	// exception is kept: an earlier ALLOW (the administrator changed the exception from allow to block) is removed.
	keepExisting bool
}

// fwManagedKeyPrefix starts the Name of every rule this version creates. A rule in the group whose Name does not
// start with it was made by an earlier version, which set only a display name.
const fwManagedKeyPrefix = "DSSE-inbound-x-"

// fwManagedKey is the Name given to an exception's rule: the exception ID in hex. The display name cannot identify
// an exception, because characters PowerShell cannot carry are dropped from it ("a'b" and "ab" share one); the
// key keeps every ID distinct and can be read back to the ID.
func fwManagedKey(exceptionID string) string {
	return fwManagedKeyPrefix + hex.EncodeToString([]byte(exceptionID))
}

// managedKey is r.key, or the key for a rule built without one (the tests build rules by display name).
func (r fwRule) managedKey() string {
	if r.key != "" {
		return r.key
	}
	return fwManagedKey(strings.TrimPrefix(r.name, "DSSE-inbound-"))
}

// protoName maps the existing serviceFamilyProtocol() IP-protocol number to a Windows Firewall -Protocol name.
// Empty family (no protocol constraint) => "" = any protocol (match by source only).
func protoName(family string) string {
	if strings.TrimSpace(family) == "" {
		return ""
	}
	switch serviceFamilyProtocol(family) { // existing helper: smb/rdp/ssh/... => 6 (TCP); unknown => TCP
	case 17:
		return "UDP"
	default:
		return "TCP"
	}
}

// buildFirewallRules converts an S2 export into the desired firewall rule set (pure given a resolver;
// unit-tested). source_server is an IP, a network range (CIDR) or a host name; a range stays a range in the
// rule. When a host name cannot be resolved: an allow is omitted (DSSE does not change the default inbound
// action, so dropping an allow never opens anything); a deny becomes a keepExisting entry, so the deny already
// in place stays (DSSE does not impose the default, so dropping a deny could let in what it was there to stop).
func buildFirewallRules(exp *serverInitiatedExport, deviceGroup string, resolve inboundResolver) ([]fwRule, []error) {
	var rules []fwRule
	var errs []error
	if exp == nil {
		return rules, errs
	}
	// "Allow by default" (Console: server_initiated_enabled=false → export default_action=allow): DSSE stops
	// managing inbound — desired state is NO rules (the group is withdrawn) and the machine's own firewall
	// posture is left untouched. This is "not managing", NOT "open everything" (we never touch the profile
	// DefaultInboundAction). See the handoff's default-inbound-semantics section.
	if strings.EqualFold(strings.TrimSpace(exp.DefaultAction), "allow") {
		return rules, errs
	}
	for _, r := range exp.Rules {
		if !groupMatches(r.DeviceGroup, deviceGroup) {
			continue
		}
		var action string
		switch strings.ToLower(strings.TrimSpace(r.Action)) {
		case "allow":
			action = "Allow"
		case "deny":
			action = "Block" // Windows evaluates Block before Allow, so an explicit deny wins
		default:
			continue // log / log_alert (observe) — no enforcing rule in v1 (see handoff "Observe")
		}
		name := "DSSE-inbound-" + sanitizePSName(r.ExceptionID)
		var addrs []string
		if src := strings.TrimSpace(r.SourceServer); src != "" {
			var unresolved error
			if ip, err := netip.ParseAddr(src); err == nil {
				addrs = []string{ip.String()}
			} else if p, err := netip.ParsePrefix(src); err == nil {
				addrs = []string{p.Masked().String()}
			} else if resolve != nil {
				ips, rerr := resolve(src)
				if rerr == nil && len(ips) == 0 {
					rerr = errors.New("no addresses")
				}
				unresolved = rerr
				for _, ip := range ips {
					addrs = append(addrs, ip.String())
				}
			} else {
				unresolved = errors.New("not an address or a network range, and no resolver")
			}
			if unresolved != nil {
				if action == "Block" {
					errs = append(errs, fmt.Errorf("source_server %q (exception %s): %v — the deny already in place, if any, is kept", src, r.ExceptionID, unresolved))
					rules = append(rules, fwRule{name: name, key: fwManagedKey(r.ExceptionID), action: action, keepExisting: true})
				} else {
					errs = append(errs, fmt.Errorf("source_server %q (exception %s): %v — this allow is not applied", src, r.ExceptionID, unresolved))
				}
				continue
			}
		}
		fr := fwRule{
			name:        name,
			key:         fwManagedKey(r.ExceptionID),
			action:      action,
			protocol:    protoName(r.ServiceFamily),
			remoteAddrs: addrs,
		}
		if fr.protocol != "" && r.Port > 0 && r.Port <= 0xffff {
			fr.port = r.Port // -LocalPort is only valid together with a protocol
		}
		rules = append(rules, fr)
	}
	return rules, errs
}

// firewallReconcileScript renders ONE PowerShell script that clears the DSSE group and re-adds the desired
// rules — a single powershell.exe per reconcile instead of one per rule. Each add is wrapped in try/catch so
// one bad rule cannot abort the rest; failures surface as ADDFAIL lines parsed by the caller.
func firewallReconcileScript(rules []fwRule) string {
	var sb strings.Builder
	// The clear must be try/catch-swallowed, not -ErrorAction SilentlyContinue: in Windows PowerShell 5.1 a
	// suppressed non-terminating error still fails the process exit code. And a swallowed catch as the LAST
	// statement STILL exits 1 — only a succeeding statement after it resets the exit code — which is why the
	// script always ends with the marker line below (a zero-rule reconcile against a not-yet-existing group
	// is otherwise misreported as exit 1 with no output).
	// What may stay through the clear: for each deny that could not be resolved, the SAME exception's enabled
	// inbound Block. A rule this version made is matched by its key (its Name); a rule an earlier version made has
	// no key, and is matched by display name, so an update never drops a deny that is still wanted. An Allow, a
	// disabled rule, or another exception's rule never stays.
	var keepKeys, keepNames []string
	for _, r := range rules {
		if r.keepExisting {
			keepKeys = append(keepKeys, "'"+r.managedKey()+"'")
			keepNames = append(keepNames, "'"+r.name+"'")
		}
	}
	fmt.Fprintf(&sb, "$keepKeys = @(%s)\n$keepNames = @(%s)\n", strings.Join(keepKeys, ","), strings.Join(keepNames, ","))
	fmt.Fprintf(&sb, "function Test-DsseKeptDeny($r, $keys, $names) { ($r.Direction -eq 'Inbound') -and ($r.Action -eq 'Block') -and ($r.Enabled -eq 'True') -and (($keys -contains $r.Name) -or ((-not $r.Name.StartsWith('%s')) -and ($names -contains $r.DisplayName))) }\n", fwManagedKeyPrefix)
	// An empty group is ObjectNotFound, which is not a failure. Any other error reading the group, and every rule
	// that cannot be removed, is said (READFAIL / REMOVEFAIL): an allow that should go and did not is still in force.
	sb.WriteString("function Test-DsseNotFound($e) { $e.CategoryInfo.Category -eq 'ObjectNotFound' }\n")
	fmt.Fprintf(&sb, "$before = @(); try { $before = @(Get-NetFirewallRule -Group '%s' -ErrorAction Stop) } catch { if (-not (Test-DsseNotFound $_)) { Write-Output ('%sbefore the clear: ' + $_.Exception.Message) } }\n", dsseFirewallGroup, fwReadFailPrefix)
	fmt.Fprintf(&sb, "foreach ($r in @($before | Where-Object { -not (Test-DsseKeptDeny $_ $keepKeys $keepNames) })) { try { $r | Remove-NetFirewallRule -ErrorAction Stop } catch { Write-Output ('%s' + $r.DisplayName + ' (' + $r.Action + '): ' + $_.Exception.Message) } }\n", fwRemoveFailPrefix)
	for _, r := range rules {
		if r.keepExisting {
			continue
		}
		var cmd strings.Builder
		fmt.Fprintf(&cmd, "New-NetFirewallRule -Name '%s' -DisplayName '%s' -Group '%s' -Direction Inbound -Action %s -Profile Any -Enabled True",
			r.managedKey(), r.name, dsseFirewallGroup, r.action)
		if r.protocol != "" {
			fmt.Fprintf(&cmd, " -Protocol %s", r.protocol)
			if r.port > 0 {
				fmt.Fprintf(&cmd, " -LocalPort %d", r.port)
			}
		}
		if len(r.remoteAddrs) > 0 {
			quoted := make([]string, 0, len(r.remoteAddrs))
			for _, a := range r.remoteAddrs {
				quoted = append(quoted, "'"+sanitizePSValue(a)+"'")
			}
			fmt.Fprintf(&cmd, " -RemoteAddress @(%s)", strings.Join(quoted, ","))
		}
		fmt.Fprintf(&sb, "try { %s | Out-Null } catch { Write-Output ('ADDFAIL %s: ' + $_.Exception.Message) }\n", cmd.String(), r.name)
	}
	// Read back what is in place: the count for the device report, which kept denies were never there, and any
	// rule that should have gone and is still there (LEFTOVER). When the read itself fails nothing is claimed.
	fmt.Fprintf(&sb, "$readOK = $true; try { $inPlace = @(Get-NetFirewallRule -Group '%s' -ErrorAction Stop) } catch { $inPlace = @(); if (-not (Test-DsseNotFound $_)) { $readOK = $false; Write-Output ('%safter the changes: ' + $_.Exception.Message) } }\n", dsseFirewallGroup, fwReadFailPrefix)
	var want []string
	for _, r := range rules {
		if !r.keepExisting {
			want = append(want, fmt.Sprintf("'%s'='%s'", r.managedKey(), r.action))
		}
	}
	fmt.Fprintf(&sb, "$want = @{%s}\n", strings.Join(want, ";"))
	fmt.Fprintf(&sb, "if ($readOK) { foreach ($r in $inPlace) { if (Test-DsseKeptDeny $r $keepKeys $keepNames) { continue }; if ($want.ContainsKey($r.Name) -and ([string]$r.Action -eq $want[$r.Name]) -and ([string]$r.Direction -eq 'Inbound')) { continue }; Write-Output ('%s' + $r.DisplayName + ' (' + $r.Action + ')') } }\n", fwLeftoverPrefix)
	// A kept deny counts as in place only if its own enabled inbound Block is there.
	for _, r := range rules {
		if r.keepExisting {
			fmt.Fprintf(&sb, "if ($readOK -and @($inPlace | Where-Object { Test-DsseKeptDeny $_ @('%s') @('%s') }).Count -eq 0) { Write-Output '%s%s' }\n",
				r.managedKey(), r.name, fwNotInPlacePrefix, r.name)
		}
	}
	sb.WriteString("if ($readOK) { Write-Output ('" + fwCountPrefix + "' + $inPlace.Count) }\n")
	sb.WriteString("Write-Output '" + fwReconcileDoneMarker + "'\n") // always-succeeding terminal statement (see clear comment)
	return sb.String()
}

const (
	fwCountPrefix      = "DSSE-COUNT "
	fwNotInPlacePrefix = "NOTINPLACE "
	fwRemoveFailPrefix = "REMOVEFAIL "
	fwLeftoverPrefix   = "LEFTOVER "
	fwReadFailPrefix   = "READFAIL "
)

// fwReconcileOutcome reads the reconcile script's output: rules in place afterwards (the group's count when the
// script reported it, otherwise the rules it added minus the ones that failed), the ADDFAIL / NOTINPLACE lines,
// and unconfirmed: what keeps the sync from counting as applied. A rule that should have been removed and is
// still there (or could not be removed), and a group that could not be read back, mean the firewall may still
// admit a source the exceptions no longer allow; the caller does not record such a sync and tries it again.
func fwReconcileOutcome(rules []fwRule, out string) (inPlace int, problems, unconfirmed []string) {
	added, failed, counted := 0, 0, -1
	for _, r := range rules {
		if !r.keepExisting {
			added++
		}
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ADDFAIL "):
			failed++
			problems = append(problems, line)
		case strings.HasPrefix(line, fwNotInPlacePrefix):
			problems = append(problems, fmt.Sprintf("%s: a deny whose source could not be resolved, and no enabled "+
				"inbound deny of it is in place (read back); this device does not block that source until it resolves",
				strings.TrimPrefix(line, fwNotInPlacePrefix)))
		case strings.HasPrefix(line, fwRemoveFailPrefix):
			unconfirmed = append(unconfirmed, "could not remove "+strings.TrimPrefix(line, fwRemoveFailPrefix)+
				"; the rule is still in force")
		case strings.HasPrefix(line, fwLeftoverPrefix):
			unconfirmed = append(unconfirmed, strings.TrimPrefix(line, fwLeftoverPrefix)+
				" is still in place after the sync, and it should have been removed")
		case strings.HasPrefix(line, fwReadFailPrefix):
			unconfirmed = append(unconfirmed, "could not read the group back "+strings.TrimPrefix(line, fwReadFailPrefix)+
				"; whether the sync took effect is not known")
		case strings.HasPrefix(line, fwCountPrefix):
			var n int
			if _, err := fmt.Sscanf(line, fwCountPrefix+"%d", &n); err == nil {
				counted = n
			}
		}
	}
	if counted >= 0 {
		return counted, problems, unconfirmed
	}
	return added - failed, problems, unconfirmed
}

// fwUnconfirmedError is what a sync whose result is not confirmed returns: it is logged and not recorded as
// applied, so the next sync runs it again.
func fwUnconfirmedError(unconfirmed []string) error {
	return fmt.Errorf("the Windows Firewall was not confirmed to match the exceptions (%s); not recorded as applied, "+
		"the next sync tries again", strings.Join(unconfirmed, "; "))
}

// fwReconcileDoneMarker is the script's terminal success line: it both resets the PS 5.1 exit-code quirk above
// and lets the caller distinguish "script ran to completion" from a crash that produced partial output.
const fwReconcileDoneMarker = "DSSE-RECONCILE-COMPLETE"

// reconcileWindowsFirewall materializes the desired rule set as standard Windows Defender Firewall inbound
// rules: clear the DSSE group, then re-add — idempotent, no orphans accumulate across polls.
func reconcileWindowsFirewall(rules []fwRule) error {
	c, err := hiddenPowerShell(firewallReconcileScript(rules))
	if err != nil {
		return fmt.Errorf("firewall reconcile: %w", err)
	}
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("firewall reconcile: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), fwReconcileDoneMarker) {
		return fmt.Errorf("firewall reconcile did not run to completion: %s", strings.TrimSpace(string(out)))
	}
	n, problems, unconfirmed := fwReconcileOutcome(rules, string(out))
	for _, p := range problems {
		log.Printf("dsse inbound: %s", p)
	}
	if len(unconfirmed) > 0 {
		return fwUnconfirmedError(unconfirmed)
	}
	log.Printf("dsse inbound: reconciled Windows Firewall — %d rule(s) in place in group %q", n, dsseFirewallGroup)
	return nil
}

// fwFingerprint is a change-detection key over the desired rule set (order-stable: export rules are sorted by
// exception_id on the Edge side).
func fwFingerprint(rules []fwRule) string {
	var sb strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&sb, "%s|%s|%s|%s|%d|%s|%t\n", r.managedKey(), r.name, r.action, r.protocol, r.port, strings.Join(r.remoteAddrs, ","), r.keepExisting)
	}
	return sb.String()
}

// runInboundNetsh mirrors runInbound (inbound_runtime_windows.go) but reconciles the STANDARD Windows Firewall
// each poll instead of pushing to the WFP driver. The firewall backend is always enforcing (rules are real);
// cfg.enforce is ignored and observe is deferred (handoff v1). Wired in main_windows.go behind
// -inbound-backend=firewall.
func runInboundNetsh(cfg inboundRuntimeConfig) (result error) {
	lastFP := "\x00never" // != any real fingerprint => first pass always reconciles
	sincePush := 0
	reconcile := func() {
		exp, err := loadInboundExport(cfg)
		if err != nil {
			log.Printf("dsse inbound: load export: %v (keeping last applied rules)", err)
			return
		}
		rules, berrs := buildFirewallRules(exp, cfg.deviceGroup, net.LookupIP)
		for _, e := range berrs {
			log.Printf("dsse inbound: rule build warning: %v", e)
		}
		fp := fwFingerprint(rules)
		sincePush++
		if fp == lastFP && sincePush < fwReconcileEvery {
			return // unchanged — skip the delete/recreate flap; periodic forced reconcile self-heals drift
		}
		if err := reconcileWindowsFirewall(rules); err != nil {
			log.Printf("dsse inbound: reconcile: %v", err)
			return
		}
		lastFP, sincePush = fp, 0
	}

	fmt.Printf("inbound: firewall backend active — reconciling group %q (device_group=%q)\n", dsseFirewallGroup, cfg.deviceGroup)
	reconcile()
	defer func() {
		if err := removeDSSEFirewallRules(); err != nil {
			result = errors.Join(result, fmt.Errorf("inbound firewall cleanup: %w", err))
			log.Printf("dsse inbound: firewall rules not confirmed cleared: %v", err)
			return
		}
		fmt.Println("inbound: firewall rules cleared")
	}()

	poll := cfg.poll
	if poll <= 0 {
		poll = 5 * time.Second
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	// Shutdown hook (handoff verify 5): Ctrl+C must run the deferred rule cleanup, not kill the process
	// mid-loop — Go does not run defers on an unhandled interrupt.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	var deadline time.Time
	if cfg.timeout > 0 {
		deadline = time.Now().Add(cfg.timeout)
	}
	for {
		select {
		case <-sig:
			fmt.Println("inbound: interrupt — cleaning up")
			return nil
		case <-ticker.C:
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			return nil
		}
		reconcile()
	}
}

// removeDSSEFirewallRules confirms all DSSE-group rules are absent. These may
// include inbound ALLOW rules, so an uncertain result must be visible to recovery.
func removeDSSEFirewallRules() error {
	return removeOwnedFirewallRules("Group", dsseFirewallGroup)
}

// sanitizePSName / sanitizePSValue strip single quotes (and control chars) so an id/address cannot break out of
// the single-quoted PowerShell literal. The export values originate from admin-authored exceptions, but keep the
// boundary explicit.
func sanitizePSName(s string) string  { return strings.Map(dropUnsafePS, s) }
func sanitizePSValue(s string) string { return strings.Map(dropUnsafePS, s) }

func dropUnsafePS(r rune) rune {
	if r == '\'' || r == '`' || r == ';' || r == '$' || r == '\n' || r == '\r' || r < 0x20 {
		return -1
	}
	return r
}
