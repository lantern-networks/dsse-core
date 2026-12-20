//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Handoff 12-11: the installed agent (--service-run) never applied the Incoming exceptions, and its report
// always said 0 rules.

func exportWith(def string, groups []string, rules ...serverInitiatedExportRule) *serverInitiatedExport {
	return &serverInitiatedExport{SchemaVersion: "server_initiated_export.v1", DefaultAction: def,
		RuleCount: len(rules), Rules: rules, DeviceGroups: groups}
}

func ipOnly(string) ([]net.IP, error) { return nil, errors.New("no DNS in this test") }

func TestOnlyThisDevicesExceptionsAreApplied(t *testing.T) {
	any := serverInitiatedExportRule{ExceptionID: "ex-any", SourceServer: "10.0.0.5", Port: 3389, ServiceFamily: "rdp", Action: "allow"}
	star := serverInitiatedExportRule{ExceptionID: "ex-star", SourceServer: "10.0.0.6", DeviceGroup: "*", Action: "deny"}
	eng := serverInitiatedExportRule{ExceptionID: "ex-eng", SourceServer: "10.0.0.7", DeviceGroup: "Engineering", Action: "deny"}
	sales := serverInitiatedExportRule{ExceptionID: "ex-sales", SourceServer: "10.0.0.8", DeviceGroup: "Sales", Action: "allow"}

	names := func(exp *serverInitiatedExport) []string {
		rules, _ := buildFirewallRules(exp, "", ipOnly)
		var out []string
		for _, r := range rules {
			out = append(out, r.name)
		}
		return out
	}

	// The server lists this device's groups: its own group's rules and the any-group rules apply, no other.
	scoped, skipped := scopeExportToThisDevice(exportWith("deny", []string{"engineering"}, any, star, eng, sales))
	if got := strings.Join(names(scoped), ","); got != "DSSE-inbound-ex-any,DSSE-inbound-ex-star,DSSE-inbound-ex-eng" {
		t.Fatalf("rules applied = %s", got)
	}
	if len(skipped) != 0 {
		t.Fatalf("nothing should be reported as left out: %v", skipped)
	}

	// The device is in no group: only the any-group rules.
	scoped, _ = scopeExportToThisDevice(exportWith("deny", []string{}, any, eng))
	if got := strings.Join(names(scoped), ","); got != "DSSE-inbound-ex-any" {
		t.Fatalf("a device in no group got %s", got)
	}

	// The server did not say: named-group rules are left out and said so, never guessed.
	scoped, skipped = scopeExportToThisDevice(exportWith("deny", nil, any, eng, sales))
	if got := strings.Join(names(scoped), ","); got != "DSSE-inbound-ex-any" {
		t.Fatalf("without the device's groups, rules applied = %s", got)
	}
	if len(skipped) != 2 || !strings.Contains(skipped[0], "ex-eng") || !strings.Contains(skipped[0], "did not say") {
		t.Fatalf("the left-out exceptions must be named: %v", skipped)
	}

	// The Console's switch off (default_action=allow): no rules, so the group is emptied.
	scoped, _ = scopeExportToThisDevice(exportWith("allow", []string{"engineering"}, any, eng))
	if got := names(scoped); len(got) != 0 {
		t.Fatalf("with the switch off the group must be emptied, got %v", got)
	}
}

type fakeFirewall struct {
	mu        sync.Mutex
	calls     [][]fwRule
	countRead int
}

func (f *fakeFirewall) reconcile(rules []fwRule) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]fwRule(nil), rules...))
	return len(rules), nil
}

func (f *fakeFirewall) count() (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.countRead++
	return 3, nil
}

func (f *fakeFirewall) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestAFailedFetchKeepsTheRulesInPlace(t *testing.T) {
	fw := &fakeFirewall{}
	var mu sync.Mutex
	answers := []func() (*serverInitiatedExport, error){
		func() (*serverInitiatedExport, error) { return nil, errors.New("Edge unreachable") },
		func() (*serverInitiatedExport, error) {
			return exportWith("deny", []string{}, serverInitiatedExportRule{ExceptionID: "a", SourceServer: "10.0.0.5", Action: "allow"},
				serverInitiatedExportRule{ExceptionID: "b", SourceServer: "10.0.0.6", Action: "deny"}), nil
		},
		func() (*serverInitiatedExport, error) { return nil, errors.New("Edge unreachable again") },
		func() (*serverInitiatedExport, error) { return exportWith("allow", []string{}), nil },
	}
	i := 0
	x := newIncomingExceptions(nil, "https://edge.invalid", time.Hour)
	x.reconcile, x.count, x.resolve = fw.reconcile, fw.count, ipOnly
	x.fetch = func(context.Context) (*serverInitiatedExport, error) {
		mu.Lock()
		defer mu.Unlock()
		f := answers[i]
		if i < len(answers)-1 {
			i++
		}
		return f()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	x.interval = 20 * time.Millisecond

	// 1: the first fetch fails — nothing is changed; the count is read from what is in place.
	go x.run(ctx)
	waitIncoming(t, func() bool { mu.Lock(); defer mu.Unlock(); return i >= 1 })
	waitIncoming(t, func() bool { return x.ruleCount() == 3 || fw.n() > 0 })
	// 2: two rules applied.
	waitIncoming(t, func() bool { return fw.n() >= 1 })
	if got := len(fw.calls[0]); got != 2 {
		t.Fatalf("first reconcile had %d rules, want 2", got)
	}
	// 3: a failed fetch changes nothing; 4: switch off empties the group.
	waitIncoming(t, func() bool { return fw.n() >= 2 })
	cancel()
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.countRead != 1 {
		t.Errorf("the count in place was read %d times, want once (only before the agent knew)", fw.countRead)
	}
	if got := len(fw.calls[1]); got != 0 {
		t.Errorf("after the switch was turned off the group should be emptied, got %d rules", got)
	}
	if got := x.ruleCount(); got != 0 {
		t.Errorf("the report says %d rules after the group was emptied", got)
	}
}

func waitIncoming(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTheExportIsFetchedWithTheDeviceIdentityOnly(t *testing.T) {
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"schema_version":"server_initiated_export.v1","default_action":"deny","rules":[],"device_groups":["sales"]}`))
	}))
	defer srv.Close()
	x := newIncomingExceptions(srv.Client(), srv.URL+"/", time.Minute)
	exp, err := x.fetchExport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/steer/server-initiated-export" {
		t.Errorf("fetched %q", gotPath)
	}
	if gotAuth != "" {
		t.Errorf("an administrator credential was sent: %q", gotAuth)
	}
	if len(exp.DeviceGroups) != 1 || exp.DeviceGroups[0] != "sales" {
		t.Errorf("device_groups = %v", exp.DeviceGroups)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"schema_version":"admin_legacy_exceptions.v1"}`))
	}))
	defer bad.Close()
	if _, err := newIncomingExceptions(bad.Client(), bad.URL, time.Minute).fetchExport(context.Background()); err == nil {
		t.Error("a document that is not the device export was accepted")
	}
}

// The installed agent starts it and reports what it applied.
func TestTheServiceStartsItAndReportsTheCount(t *testing.T) {
	src, err := os.ReadFile("main_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, want := range []string{"go incoming.run(", "ServerInitiatedRuleCount: incoming.ruleCount()"} {
		if !strings.Contains(s, want) {
			t.Errorf("main_windows.go does not contain %q", want)
		}
	}
	if strings.Contains(s, "ServerInitiatedRuleCount: 0") {
		t.Error("the report still says 0 rules")
	}
}

// Only the DSSE group is touched: the reconcile script clears and adds within dsseFirewallGroup and never
// changes the profile defaults.
func TestOnlyTheDSSEGroupIsTouched(t *testing.T) {
	script := firewallReconcileScript([]fwRule{{name: "DSSE-inbound-a", action: "Block", remoteAddrs: []string{"10.0.0.5"}}})
	if !strings.Contains(script, "Get-NetFirewallRule -Group '"+dsseFirewallGroup+"'") {
		t.Error("the clear is not limited to the DSSE group")
	}
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "New-NetFirewallRule") && !strings.Contains(line, "-Group '"+dsseFirewallGroup+"'") {
			t.Errorf("a rule is added outside the DSSE group: %s", line)
		}
	}
	for _, forbidden := range []string{"Set-NetFirewallProfile", "DefaultInboundAction", "Remove-NetFirewallRule -All"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("the script changes more than the group: %s", forbidden)
		}
	}
}

func TestTheReportSaysHowManyRulesAreInPlace(t *testing.T) {
	x := newIncomingExceptions(nil, "https://edge.invalid", time.Minute)
	if got := x.ruleCount(); got != 0 {
		t.Errorf("before the agent knows, the report says %d, want 0", got)
	}
	for _, n := range []int64{1, 2, 7} {
		x.applied.Store(n)
		if got := x.ruleCount(); got != int(n) {
			t.Errorf("with %d rules in place the report says %d", n, got)
		}
	}
}
