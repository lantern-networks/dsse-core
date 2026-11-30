package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Measured 2026-11-17 on three regions: the leader's machine lost power while the database primary was in another
// region. The primary kept the dead machine's session, and with it the advisory lock that IS leadership, because
// nothing had closed the connection and the operating system asks an idle peer after two hours. No control plane
// led until the session was ended by hand.
func TestTheDatabaseAsksASilentClientWhetherItIsThere(t *testing.T) {
	work := t.TempDir()
	dir := filepath.Join(work, "region-a")
	plan := installFromPlan(t, writePlan(t, work), dir)

	check := func(who, compose string) {
		t.Helper()
		line := ""
		for _, l := range strings.Split(compose, "\n") {
			if strings.Contains(l, "SPILO_CONFIGURATION:") && !strings.HasPrefix(strings.TrimSpace(l), "#") {
				line = l
			}
		}
		if line == "" {
			t.Fatalf("%s: the database service carries no SPILO_CONFIGURATION", who)
		}
		// Inside postgresql.parameters, which the image merges over its own; a top-level key would be ignored.
		params := regexp.MustCompile(`postgresql: \{parameters: \{(.*?)\}, connect_address:`).FindStringSubmatch(line)
		if params == nil {
			t.Fatalf("%s: the keepalive parameters are not in postgresql.parameters:\n%s", who, line)
		}
		// tcp_user_timeout is not optional beside the keepalives: measured, the dead leader's session was dropped
		// after 15 minutes, which is the retransmission of an answer it never acknowledged, not the keepalive.
		for name, value := range map[string]string{"tcp_keepalives_idle": "5", "tcp_keepalives_interval": "2", "tcp_keepalives_count": "3", "tcp_user_timeout": "11000"} {
			want := regexp.MustCompile(name + `: \$\{DSSE_PG_[A-Z_]+:-` + value + `\}`)
			if !want.MatchString(params[1]) {
				t.Errorf("%s: %s is not set (default %s, raisable in deployment.env): %s", who, name, value, params[1])
			}
		}
		// What was there before must still be there: the address the other regions dial.
		if !strings.Contains(line, `connect_address: "${DSSE_PG_A_ADVERTISE:-dsse-postgres-a:5432}"`) {
			t.Errorf("%s: the database lost the address it advertises:\n%s", who, line)
		}
	}
	check("the founding machine", deploymentFileContents(t, dir, "docker-compose.yml"))
	for _, region := range plan.Regions {
		for _, machine := range region.Machines {
			if region.Founding || !machine.Holds.has("control-plane") || !region.HoldsState {
				continue
			}
			dest := filepath.Join(t.TempDir(), machine.Name+".tar.gz")
			if err := carryPlanMachine(plan, dir, dest, machine.Name); err != nil {
				t.Fatalf("%s: %v", machine.Name, err)
			}
			check(machine.Name, fileFromTarball(t, dest, "docker-compose.yml"))
		}
	}
}
