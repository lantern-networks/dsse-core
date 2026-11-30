package main

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/edgeplane"
)

// ★★★ 2026-11-27: two years on, an organization's inspection authority ended and every device of that organization
// was refused; twenty-five days before, nothing had said so. The end is carried in the organization's setup and
// said in the control plane's log from thirty days out.

func TestAnInspectionAuthoritysEndIsJudged(t *testing.T) {
	now := time.Date(2028, 11, 1, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	for _, tc := range []struct {
		name            string
		ends            []time.Time
		ok, soon, ended bool
		days            int
	}{
		{"a long way off", []time.Time{now.Add(400 * day)}, true, false, false, 400},
		{"thirty-one days", []time.Time{now.Add(31 * day)}, true, false, false, 31},
		{"thirty days", []time.Time{now.Add(30 * day)}, true, true, false, 30},
		{"a day", []time.Time{now.Add(day + time.Hour)}, true, true, false, 1},
		{"hours", []time.Time{now.Add(3 * time.Hour)}, true, true, false, 0},
		{"this instant", []time.Time{now}, true, false, true, 0},
		{"last week", []time.Time{now.Add(-7 * day)}, true, false, true, 0},
		{"the root ends before the issuing certificate", []time.Time{now.Add(400 * day), now.Add(10 * day)}, true, true, false, 10},
		{"one end unknown", []time.Time{{}, now.Add(12 * day)}, true, true, false, 12},
		{"nothing known", []time.Time{{}}, false, false, false, 0},
	} {
		got, ok := inspectionAuthorityEndOf(now, tc.ends...)
		if ok != tc.ok || got.EndingSoon != tc.soon || got.Ended != tc.ended || got.DaysLeft != tc.days {
			t.Fatalf("%s: ok=%v %+v", tc.name, ok, got)
		}
	}
}

func inspectionItemFor(t *testing.T, tenant string, mintedDaysAgo int, now time.Time) organizationSetupItem {
	t.Helper()
	interception, err := edgeplane.NewNetworkExtensionLabTLSInterception([]string{"*"}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, issuingPEM, keyPEM, err := mintTenantInterceptionAuthority(tenant, "Northwind", now.AddDate(0, 0, -mintedDaysAgo))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := interception.LoadOfflineTenantIntermediate(tenant, []byte(rootPEM), []byte(issuingPEM), []byte(keyPEM)); err != nil {
		t.Fatal(err)
	}
	for _, item := range organizationSetupReport(organizationSetupSources{
		Tenant: adminTenantModel{TenantID: tenant, DisplayName: "Northwind"}, TenantExists: true,
		Evaluator: decision.Evaluator{}, Config: serverConfig{NetworkExtensionLabTLS: interception}, Now: now, EnforcementEdge: true,
	}) {
		if item.Key == "inspection_authority" {
			return item
		}
	}
	t.Fatal("the setup does not report the inspection authority")
	return organizationSetupItem{}
}

// The setup — what the organizations list and the organization's own page are drawn from — carries the end.
func TestTheSetupSaysAnInspectionAuthorityEndsSoon(t *testing.T) {
	now := time.Date(2028, 11, 1, 12, 0, 0, 0, time.UTC)
	life := int(tenantInterceptionIssuingValidity / (24 * time.Hour))
	young := inspectionItemFor(t, "tenant_northwind", 10, now)
	if young.State != organizationSetupDone || young.Values["ending_soon"] != false || strings.Contains(young.Detail, "ends ") {
		t.Fatalf("an authority with years left: %+v", young)
	}
	if days, _ := young.Values["days_left"].(int); days < life-12 || days > life-9 {
		t.Fatalf("an authority made ten days ago has %v day(s) left of %d", young.Values["days_left"], life)
	}
	old := inspectionItemFor(t, "tenant_northwind", life-20, now)
	if old.State != organizationSetupDone || old.Values["ending_soon"] != true {
		t.Fatalf("an authority twenty days from its end: %+v", old)
	}
	days, _ := old.Values["days_left"].(int)
	ends, _ := old.Values["ends_at"].(string)
	if days < 18 || days > 20 || !strings.HasPrefix(ends, "2028-11-2") {
		t.Fatalf("days_left=%d ends_at=%q", days, ends)
	}
	for _, want := range []string{"ends 2028-11-2", fmt.Sprintf("in %d day(s)", days), "every device of this organization is refused"} {
		if !strings.Contains(old.Detail, want) {
			t.Fatalf("the detail does not say %q: %s", want, old.Detail)
		}
	}
}

// The control plane says it once for each day on the wall, and says nothing of an authority with time left.
func TestTheControlPlaneSaysWhichInspectionAuthoritiesEnd(t *testing.T) {
	made := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	authority := newTenantInterceptionAuthority(nil, nil, func() time.Time { return made.AddDate(1, 6, 0) })
	for tenant, at := range map[string]time.Time{"tenant_ending": made, "tenant_young": made.AddDate(1, 0, 0)} {
		rootPEM, issuingPEM, keyPEM, err := mintTenantInterceptionAuthority(tenant, tenant, at)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := authority.Import(tenant, rootPEM, issuingPEM, keyPEM); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var lines []string
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	said := func() string {
		mu.Lock()
		defer mu.Unlock()
		out := strings.Join(lines, "\n")
		lines = nil
		return out
	}
	end := made.Add(tenantInterceptionIssuingValidity)
	reportInspectionAuthoritiesEnding(authority, end.AddDate(0, 0, -40), logf)
	if got := said(); got != "" {
		t.Fatalf("forty days out: %s", got)
	}
	reportInspectionAuthoritiesEnding(authority, end.AddDate(0, 0, -25), logf)
	if got := said(); !strings.Contains(got, `ENDING tenant="tenant_ending"`) || !strings.Contains(got, "days_left=2") || strings.Contains(got, "tenant_young") {
		t.Fatalf("twenty-five days out: %s", got)
	}
	reportInspectionAuthoritiesEnding(authority, end.Add(time.Hour), logf)
	if got := said(); !strings.Contains(got, `ENDED tenant="tenant_ending"`) || strings.Contains(got, "tenant_young") {
		t.Fatalf("an hour after it ended: %s", got)
	}
	// The watch: at once, then once for each day on the wall however often it looks.
	clock := end.AddDate(0, 0, -25)
	var clockMu sync.Mutex
	stop := watchInspectionAuthoritiesEnding(authority, func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return clock }, logf)
	defer stop()
	if got := said(); strings.Count(got, "ENDING") != 1 {
		t.Fatalf("when the watch starts: %q", got)
	}
	// The control plane starts it, where it holds the authorities.
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "watchInspectionAuthoritiesEnding(tenantInterceptionAuthorityValue, time.Now, log.Printf)") {
		t.Fatal("the control plane does not start the watch")
	}
}
