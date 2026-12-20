//go:build windows

// inbound_service_windows.go — the installed agent applies the tenant's Incoming exceptions (the Console's
// Incoming Connections). 0.5.2: until now only `--mode inbound` (a lab mode the MSI never starts) did this, so an
// exception an administrator saved and the Console showed as applied reached no device (handoff 12-11).
//
// What it may change is exactly the Windows Defender Firewall rules in the group dsseFirewallGroup. The
// machine's default inbound action and every rule outside that group are left as they are (decided 12-10: DSSE
// does not impose the default). It is separate from outbound steering: it neither stops nor removes steering,
// so it gives nobody — an intruder included — a way to take steering off. Firewall rules can only be changed
// by an administrator, so a user without administrator rights cannot remove or alter what it puts in place.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// incomingExportPath is the device-facing export: authorized by the (T) transport's mTLS device identity, no
// administrator secret on the endpoint.
const incomingExportPath = "/steer/server-initiated-export"

// incomingExceptions applies the export inside --service-run.
type incomingExceptions struct {
	client   *http.Client
	baseURL  string
	interval time.Duration
	// applied is what the device report sends as server_initiated_rule_count: the number of rules this
	// agent has in the group now. -1 until it knows.
	applied atomic.Int64

	// Seams for tests; nil means the real thing.
	fetch     func(ctx context.Context) (*serverInitiatedExport, error)
	reconcile func(rules []fwRule) (int, error)
	count     func() (int, error)
	resolve   inboundResolver
}

func newIncomingExceptions(client *http.Client, baseURL string, interval time.Duration) *incomingExceptions {
	if interval <= 0 {
		interval = time.Minute
	}
	x := &incomingExceptions{client: client, baseURL: strings.TrimRight(baseURL, "/"), interval: interval}
	x.applied.Store(-1)
	return x
}

// ruleCount is the value for the device report. Unknown reports 0, as before this existed.
func (x *incomingExceptions) ruleCount() int {
	if n := x.applied.Load(); n > 0 {
		return int(n)
	}
	return 0
}

func (x *incomingExceptions) fetchExport(ctx context.Context) (*serverInitiatedExport, error) {
	if x.fetch != nil {
		return x.fetch(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, x.baseURL+incomingExportPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := x.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch the Incoming exceptions: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the Edge refused the Incoming exceptions: %s", edgeRefusal(resp))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read the Incoming exceptions: %w", err)
	}
	var exp serverInitiatedExport
	if err := json.Unmarshal(raw, &exp); err != nil {
		return nil, fmt.Errorf("parse the Incoming exceptions: %w", err)
	}
	if exp.SchemaVersion != "server_initiated_export.v1" {
		return nil, fmt.Errorf("unexpected Incoming exceptions schema_version %q", exp.SchemaVersion)
	}
	return &exp, nil
}

// run keeps the group in step with the export until ctx ends. It never removes the group on the way out: the
// rules are the administrator's decision and stay in force while the agent restarts or updates. Uninstall
// clears the group (dsse-steer --mode recover, run by the uninstall).
func (x *incomingExceptions) run(ctx context.Context) {
	lastFP := "\x00never"
	sincePush := 0
	tick := func() {
		fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		exp, err := x.fetchExport(fctx)
		cancel()
		if err != nil {
			// Keep what is in place: never open or close the device because of a failed fetch.
			log.Printf("incoming exceptions: %v (the rules in place are kept)", err)
			if x.applied.Load() < 0 {
				x.learnCountInPlace()
			}
			return
		}
		scoped, skipped := scopeExportToThisDevice(exp)
		for _, s := range skipped {
			log.Printf("incoming exceptions: %s", s)
		}
		resolve := x.resolve
		if resolve == nil {
			resolve = net.LookupIP
		}
		rules, berrs := buildFirewallRules(scoped, "", resolve)
		for _, e := range berrs {
			log.Printf("incoming exceptions: %v", e)
		}
		fp := fwFingerprint(rules)
		sincePush++
		if fp == lastFP && sincePush < fwReconcileEvery {
			return
		}
		n, err := x.reconcileRules(rules)
		if err != nil {
			log.Printf("incoming exceptions: %v (will try again)", err)
			return
		}
		lastFP, sincePush = fp, 0
		x.applied.Store(int64(n))
	}
	tick()
	t := time.NewTicker(x.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}

func (x *incomingExceptions) reconcileRules(rules []fwRule) (int, error) {
	if x.reconcile != nil {
		return x.reconcile(rules)
	}
	return reconcileWindowsFirewallCounted(rules)
}

func (x *incomingExceptions) learnCountInPlace() {
	count := x.count
	if count == nil {
		count = countDSSEFirewallRules
	}
	if n, err := count(); err == nil {
		x.applied.Store(int64(n))
	}
}

// reconcileWindowsFirewallCounted is reconcileWindowsFirewall bounded in time (a hung PowerShell must not stop
// the loop, which runs in the service) and returning how many rules are in place afterwards.
func reconcileWindowsFirewallCounted(rules []fwRule) (int, error) {
	c, err := hiddenPowerShell(firewallReconcileScript(rules))
	if err != nil {
		return 0, fmt.Errorf("firewall reconcile: %w", err)
	}
	out, err := runBoundedOutput(c, firewallCleanupTimeout)
	if err != nil {
		return 0, fmt.Errorf("firewall reconcile: %v: %s", err, strings.TrimSpace(out))
	}
	return firewallCountedFromOutput(rules, out)
}

// firewallCountedFromOutput reads the reconcile script's output. It returns an error, and so the sync is not
// recorded as applied, when the script did not finish or when what it read back does not confirm the result.
func firewallCountedFromOutput(rules []fwRule, out string) (int, error) {
	if !strings.Contains(out, fwReconcileDoneMarker) {
		return 0, fmt.Errorf("firewall reconcile did not run to completion: %s", strings.TrimSpace(out))
	}
	n, problems, unconfirmed := fwReconcileOutcome(rules, out)
	for _, p := range problems {
		log.Printf("incoming exceptions: %s", p)
	}
	if len(unconfirmed) > 0 {
		return 0, fwUnconfirmedError(unconfirmed)
	}
	log.Printf("incoming exceptions: %d rule(s) in place in the Windows Firewall group %q", n, dsseFirewallGroup)
	return n, nil
}

// countDSSEFirewallRules reads how many rules the group holds now (used once, when the first fetch fails and
// the agent does not yet know what an earlier run left in place).
func countDSSEFirewallRules() (int, error) {
	c, err := hiddenPowerShell(fmt.Sprintf(
		"try { $n = @(Get-NetFirewallRule -Group '%s' -ErrorAction Stop).Count } catch { $n = 0 }; Write-Output ('DSSE-COUNT ' + $n)",
		dsseFirewallGroup))
	if err != nil {
		return 0, err
	}
	out, err := runBoundedOutput(c, firewallCleanupTimeout)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(out, "\n") {
		var n int
		if _, perr := fmt.Sscanf(strings.TrimSpace(line), "DSSE-COUNT %d", &n); perr == nil {
			return n, nil
		}
	}
	return 0, fmt.Errorf("could not read the rule count: %s", strings.TrimSpace(out))
}

// scopeExportToThisDevice decides which exceptions are this device's. The device does not decide its own
// group: the export carries the groups the server says this device is in (device_groups). A rule for every
// device group ("" or "*") always applies; a rule that names a group applies only when the server listed
// that group for this device. When the server did not list any, named-group rules are left out and said so,
// rather than guessed: guessing would either block or open a server's access to the wrong devices.
//
// "Allow by default" (the Console's switch off: default_action=allow) is passed through unchanged, so
// buildFirewallRules yields no rules and the group is emptied.
func scopeExportToThisDevice(exp *serverInitiatedExport) (*serverInitiatedExport, []string) {
	if exp == nil {
		return nil, nil
	}
	out := *exp
	out.Rules = nil
	mine := map[string]bool{}
	for _, g := range exp.DeviceGroups {
		if g = strings.ToLower(strings.TrimSpace(g)); g != "" {
			mine[g] = true
		}
	}
	var skipped []string
	for _, r := range exp.Rules {
		g := strings.ToLower(strings.TrimSpace(r.DeviceGroup))
		switch {
		case g == "" || g == "*":
		case mine[g]:
		case exp.DeviceGroups == nil:
			skipped = append(skipped, fmt.Sprintf("exception %s is for device group %q, and the server did not say "+
				"which groups this device is in; it is not applied here", r.ExceptionID, r.DeviceGroup))
			continue
		default:
			continue // another group's exception
		}
		r.DeviceGroup = "" // decided above; buildFirewallRules must not filter it again
		out.Rules = append(out.Rules, r)
	}
	return &out, skipped
}
