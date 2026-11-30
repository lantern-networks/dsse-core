package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every machine that holds state must name the same, complete list of log store members: a machine that names
// fewer disagrees with the others about what a majority is.
func TestEveryStateMachineNamesTheWholeLogStore(t *testing.T) {
	for _, file := range []string{"single-region.json", "three-regions.json", "one-region-three-independent-entries.json", "three-regions-multi-edge.json"} {
		t.Run(file, func(t *testing.T) {
			p, err := LoadPlan("../../docs/plans/" + file)
			if err != nil {
				t.Fatal(err)
			}
			lists := map[string]bool{}
			ids := map[string]string{}
			members := 0
			for _, m := range p.machines() {
				env, err := p.MachineEnvironment(m.Name)
				if err != nil {
					t.Fatal(err)
				}
				list := env["DSSE_LOG_STORE_MEMBERS"]
				if list == "" {
					continue // holds no state, runs no ClickHouse
				}
				members++
				lists[list] = true
				if !strings.Contains(list, env["DSSE_LOG_STORE_ID"]+"=") {
					t.Fatalf("%s: its id %s is not in %s", m.Name, env["DSSE_LOG_STORE_ID"], list)
				}
				if other, dup := ids[env["DSSE_LOG_STORE_ID"]]; dup {
					t.Fatalf("%s and %s have the same id", other, m.Name)
				}
				ids[env["DSSE_LOG_STORE_ID"]] = m.Name
				if env["DSSE_LOG_STORE_REPLICA"] == "" || env["DSSE_LOG_STORE_HOST"] == "" {
					t.Fatalf("%s: no replica name or host: %v", m.Name, env)
				}
			}
			if members == 0 {
				t.Fatal("no machine holds the log store")
			}
			if len(lists) != 1 {
				t.Fatalf("the machines name %d different member lists: %v", len(lists), lists)
			}
			for list := range lists {
				if n := len(strings.Split(list, ",")); n != members {
					t.Fatalf("the list names %d members and %d machines hold state: %s", n, members, list)
				}
			}
		})
	}
}

func TestTwoMembersWithTheSameIDAreRefused(t *testing.T) {
	if _, err := logStoreEnvironment([]logStoreMember{{"a", "h1"}, {"A", "h2"}}, "a", ""); err == nil {
		t.Fatal("two members whose names differ only in case got the same id and were accepted")
	}
	if _, err := logStoreEnvironment([]logStoreMember{{"a", "h1"}}, "b", ""); err == nil {
		t.Fatal("a machine that is not a member was accepted")
	}
}

func TestTheGeneratedClickHouseRunsItsKeeperApart(t *testing.T) {
	for _, s := range []string{"dsse-log-keeper:", `"keeper"]`, `"server"]`, "log-keeper-data:/var/lib/clickhouse-keeper",
		"./store-member-key.pem:/deployment/store-member-key.pem:ro", "${DSSE_LOG_STORE_RAFT_PUBLISH:-127.0.0.1:19234}:19234"} {
		if !strings.Contains(composeClickHouseForTest(), s) {
			t.Fatalf("the generated ClickHouse services do not carry %q", s)
		}
	}
}

// composeClickHouseForTest is the fragment of the generated compose file that defines the hot store.
func composeClickHouseForTest() string { return composeControlPlaneOwnedWith("admin", "edge") }

// A machine installed with 0.4.3 has no log store settings. The upgrade derives them from the plan, the same
// list every machine derives, and leaves settings that are already there alone.
func TestAnUpgradeGivesA043MachineItsLogStoreMembership(t *testing.T) {
	p, err := LoadPlan("../../docs/plans/three-regions.json")
	if err != nil {
		t.Fatal(err)
	}
	var lists []string
	for _, m := range p.machines() {
		want, err := p.MachineEnvironment(m.Name)
		if err != nil || want["DSSE_LOG_STORE_MEMBERS"] == "" {
			continue
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "deployment.env"), []byte("DSSE_NODE_NAME='"+m.Name+"'\nCLICKHOUSE_PASSWORD='x'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := carryLogStoreSettings(dir, p); err != nil {
			t.Fatal(err)
		}
		got, err := readEnvFile(filepath.Join(dir, "deployment.env"))
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range logStoreEnvironmentKeys {
			if got[k] != want[k] {
				t.Fatalf("%s: %s=%q after the upgrade, want %q", m.Name, k, got[k], want[k])
			}
		}
		if got["CLICKHOUSE_PASSWORD"] != "x" {
			t.Fatal("the upgrade changed a setting it does not own")
		}
		lists = append(lists, got["DSSE_LOG_STORE_MEMBERS"])
		// Run again: nothing changes.
		before, _ := os.ReadFile(filepath.Join(dir, "deployment.env"))
		if err := carryLogStoreSettings(dir, p); err != nil {
			t.Fatal(err)
		}
		after, _ := os.ReadFile(filepath.Join(dir, "deployment.env"))
		if string(before) != string(after) {
			t.Fatal("a second upgrade rewrote the log store settings")
		}
	}
	if len(lists) != 3 || lists[0] != lists[1] || lists[1] != lists[2] {
		t.Fatalf("the three upgraded machines name %v", lists)
	}

	// A one-host deployment without a plan has one member.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "deployment.env"), []byte("DSSE_ETCD_A_NAME='dsse-store-a'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := carryLogStoreSettings(dir, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := readEnvFile(filepath.Join(dir, "deployment.env"))
	if got["DSSE_LOG_STORE_REPLICA"] != "dsse-store-a" || strings.Count(got["DSSE_LOG_STORE_MEMBERS"], "=") != 1 {
		t.Fatalf("one host: %v", got)
	}
}

// Every machine that runs Edges in a region with a control plane names that region's control planes, its own
// machine first, each by a per-node name its door routes and at an address on 443.
func TestEdgesNameTheirRegionsControlPlanes(t *testing.T) {
	for _, file := range []string{"single-region.json", "three-regions.json", "one-region-three-independent-entries.json",
		"three-regions-multi-edge.json", "one-region-multi-edge.json"} {
		t.Run(file, func(t *testing.T) {
			p, err := LoadPlan("../../docs/plans/" + file)
			if err != nil {
				t.Fatal(err)
			}
			named := 0
			for _, r := range p.Regions {
				hasCP := false
				for _, m := range r.Machines {
					hasCP = hasCP || m.Holds.has("control-plane")
				}
				for _, m := range r.Machines {
					env, err := p.MachineEnvironment(m.Name)
					if err != nil {
						t.Fatal(err)
					}
					got := env["DSSE_CP_INGEST_TARGETS"]
					if !m.Holds.has("edges") || !hasCP {
						if got != "" && !m.Holds.has("edges") {
							t.Fatalf("%s runs no Edges and names %q", m.Name, got)
						}
						continue
					}
					targets, perr := parseIngestTargetsForTest(got)
					if perr != nil || len(targets) == 0 {
						t.Fatalf("%s (%s): %q %v", m.Name, r.ID, got, perr)
					}
					for _, tg := range targets {
						if !strings.HasSuffix(tg.name, ".admin."+p.Deployment) || !strings.HasSuffix(tg.dial, ":443") {
							t.Fatalf("%s: target %+v", m.Name, tg)
						}
					}
					if m.Holds.has("control-plane") && targets[0].dial != net.JoinHostPort(m.reachableAt(), "443") {
						t.Fatalf("%s holds a control plane and names %s first", m.Name, targets[0].dial)
					}
					named++
				}
			}
			if named == 0 {
				t.Fatal("no Edge machine names its region's control plane")
			}
		})
	}
}

type ingestTargetForTest struct{ name, dial string }

func parseIngestTargetsForTest(raw string) ([]ingestTargetForTest, error) {
	var out []ingestTargetForTest
	for _, e := range strings.Split(raw, ",") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(e), "https://")
		name, dial, found := strings.Cut(rest, "@")
		if !ok || !found {
			return nil, fmt.Errorf("bad target %q", e)
		}
		out = append(out, ingestTargetForTest{name, dial})
	}
	return out, nil
}

func TestAnUpgradeGivesAnEdgeMachineItsRegionsControlPlanes(t *testing.T) {
	p, err := LoadPlan("../../docs/plans/three-regions-multi-edge.json")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, m := range p.machines() {
		want, err := p.MachineEnvironment(m.Name)
		if err != nil || want["DSSE_CP_INGEST_TARGETS"] == "" {
			continue
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "deployment.env"), []byte("DSSE_NODE_NAME='"+m.Name+"'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := carryLogStoreSettings(dir, p); err != nil {
			t.Fatal(err)
		}
		got, _ := readEnvFile(filepath.Join(dir, "deployment.env"))
		if got["DSSE_CP_INGEST_TARGETS"] != want["DSSE_CP_INGEST_TARGETS"] {
			t.Fatalf("%s: %q, want %q", m.Name, got["DSSE_CP_INGEST_TARGETS"], want["DSSE_CP_INGEST_TARGETS"])
		}
		if m.Holds.has("control-plane") != (got["DSSE_LOG_STORE_MEMBERS"] != "") {
			t.Fatalf("%s: log store membership %q", m.Name, got["DSSE_LOG_STORE_MEMBERS"])
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no machine checked")
	}
}
