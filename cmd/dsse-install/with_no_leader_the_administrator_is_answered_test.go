package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Measured 2026-11-17 on three regions of one machine, two of them without power: the admin name closed the
// TLS connection and the Console answered 502 with no body, at sign-in and on every screen. Nothing said the
// deployment had lost its majority. The profiled layouts already answer 503 from a responder that holds nothing;
// a plan of several regions has one beside each control plane too.
func TestAMultiRegionDoorAnswersTheAdministratorWhileNobodyLeads(t *testing.T) {
	work := t.TempDir()
	dir := filepath.Join(work, "region-a")
	plan := installFromPlan(t, writePlan(t, work), dir)

	check := func(who, door, compose string) {
		t.Helper()
		if !strings.Contains(compose, "\n  dsse-cp-unavailable:") {
			t.Errorf("%s: the compose file starts no responder, so the door would name a server that does not exist", who)
		}
		backend := doorBackend(t, door, "cp_admin_unavailable")
		if !strings.Contains(backend, "server unavailable dsse-cp-unavailable:9443 check check-ssl check-sni admin.dsse.example verify required") {
			t.Errorf("%s: the responder is not checked as this deployment's own:\n%s", who, backend)
		}
		unavailable := strings.Index(door, "use_backend cp_admin_unavailable if")
		doorways := strings.Index(door, "use_backend cp_admin_doorways if")
		direct := strings.Index(door, "use_backend cp_admin_plane if")
		if unavailable < 0 || doorways < 0 || direct < 0 || !(unavailable < doorways && doorways < direct) {
			t.Fatalf("%s: the responder is not asked before the doorways and the direct control planes (%d, %d, %d)", who, unavailable, doorways, direct)
		}
		rule := door[unavailable:]
		rule = rule[:strings.Index(rule, "\n")]
		for _, want := range []string{"{ nbsrv(cp_admin_plane) eq 0 }", "{ nbsrv(cp_admin_doorways) eq 0 }", "admin.dsse.example", "admin.region-a.dsse.example", "admin.region-b.dsse.example"} {
			if !strings.Contains(rule, want) {
				t.Errorf("%s: the responder's rule lacks %s, so it answers while a leader can still be reached, or not for every admin name:\n%s", who, want, rule)
			}
		}
		if strings.Contains(rule, "authority.") {
			t.Errorf("%s: the responder answers the authority's names; a node writing to the authority must fail and retry, not be told 503 by something that is not a control plane:\n%s", who, rule)
		}
	}
	door := deploymentFileContents(t, dir, "haproxy-edge.cfg")
	check("the founding control plane", door, deploymentFileContents(t, dir, "docker-compose.yml"))

	for _, region := range plan.Regions {
		for _, machine := range region.Machines {
			if region.Founding && machine.Holds.has("control-plane") {
				continue
			}
			dest := filepath.Join(t.TempDir(), machine.Name+".tar.gz")
			if err := carryPlanMachine(plan, dir, dest, machine.Name); err != nil {
				t.Fatalf("%s: %v", machine.Name, err)
			}
			compose := fileFromTarball(t, dest, "docker-compose.yml")
			if !machine.Holds.has("control-plane") {
				if strings.Contains(compose, "\n  dsse-cp-unavailable:") {
					t.Errorf("%s holds no control plane and was given the responder", machine.Name)
				}
				continue
			}
			check(machine.Name, fileFromTarball(t, dest, "haproxy-edge.cfg"), compose)
		}
	}

	t.Run("HAProxy accepts the door", func(t *testing.T) {
		checker := threeNodeHAProxyChecker(t)
		anchor := filepath.Join(t.TempDir(), "deployment-anchor.pem")
		body, err := os.ReadFile(filepath.Join(dir, "deployment-anchor.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(anchor, body, 0o600); err != nil {
			t.Fatal(err)
		}
		runnable := filepath.Join(t.TempDir(), "haproxy-check.cfg")
		// The helper that read the door trims it; HAProxy wants the final newline the generated file has.
		if err := os.WriteFile(runnable, []byte(strings.TrimRight(strings.ReplaceAll(door, "/deployment/deployment-anchor.pem", anchor), "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(checker, "-c", "-f", runnable).CombinedOutput(); err != nil {
			t.Fatalf("HAProxy rejected the door: %v\n%s", err, output)
		}
	})
}

// One machine, or one region, has nothing to fall back from: no responder is started and the door names none.
func TestADeploymentOfOneRegionHasNoResponder(t *testing.T) {
	dir := t.TempDir()
	if err := writeRegionFrontDoorConfig(dir, planeNamesFor("example.test")); err != nil {
		t.Fatal(err)
	}
	if door := deploymentFileContents(t, dir, "haproxy-edge.cfg"); strings.Contains(door, "cp_admin_unavailable") {
		t.Error("a door with no other region names a responder nothing starts")
	}
}
