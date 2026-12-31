package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An Edge carries a device's flow to a machine of its own deployment on ports 443 and 80 only, and it knows which
// addresses those machines have because the installer tells it: every address of every machine in the plan, in
// every machine's environment, handed to the Edge's container.
func TestAnEdgeIsToldTheDeploymentsMachines(t *testing.T) {
	p, err := LoadPlan(filepath.Join("..", "..", "docs", "plans", "one-region-three-independent-entries.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, m := range p.machines() {
		for _, a := range append(append([]string(nil), m.Addresses...), m.ReachableAddress) {
			if a = strings.TrimSpace(a); a != "" {
				want[a] = true
			}
		}
	}
	if len(want) < 3 {
		t.Fatalf("the premise: a plan of several machines, and it names %d addresses", len(want))
	}
	for _, m := range p.machines() {
		env, err := p.MachineEnvironment(m.Name)
		if err != nil {
			t.Fatal(err)
		}
		told := map[string]bool{}
		for _, a := range strings.Split(env["DSSE_DEPLOYMENT_NODE_ADDRESSES"], ",") {
			told[a] = true
		}
		for a := range want {
			if !told[a] {
				t.Errorf("%s is not told of %s: %q", m.Name, a, env["DSSE_DEPLOYMENT_NODE_ADDRESSES"])
			}
		}
	}
	if !strings.Contains(composeEdgeFleetWith("", "", ""), "DSSE_DEPLOYMENT_NODE_ADDRESSES: ${DSSE_DEPLOYMENT_NODE_ADDRESSES:-}") {
		t.Error("the Edge's container is not handed the addresses")
	}
}

// A machine being upgraded keeps its deployment.env, which an earlier release wrote without the addresses: the
// upgrade writes them from the plan, once, so that the Edge it starts is told.
func TestAnUpgradeTellsTheEdgeTheDeploymentsMachines(t *testing.T) {
	plan, err := LoadPlan(filepath.Join("..", "..", "docs", "plans", "one-region-three-independent-entries.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	env := filepath.Join(dir, "deployment.env")
	if err := os.WriteFile(env, []byte("DSSE_NODE_NAME='node-a'\nADMIN_TOKEN='keep'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := carryPlanSettingsThisReleaseReads(dir, plan); err != nil {
		t.Fatal(err)
	}
	got, _ := readEnvFile(env)
	if got["DSSE_DEPLOYMENT_NODE_ADDRESSES"] != strings.Join(plan.nodeAddresses(), ",") || got["DSSE_DEPLOYMENT_NODE_ADDRESSES"] == "" || got["ADMIN_TOKEN"] != "keep" {
		t.Fatalf("deployment.env after the upgrade: %v", got)
	}
	before, _ := os.ReadFile(env)
	if err := carryPlanSettingsThisReleaseReads(dir, plan); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(env); string(after) != string(before) {
		t.Fatal("a second upgrade wrote the setting again")
	}
	// And the Edge reads exactly that variable.
	if src, err := os.ReadFile(filepath.Join("..", "dsse-edge", "main.go")); err != nil || !strings.Contains(string(src), `os.Getenv("DSSE_DEPLOYMENT_NODE_ADDRESSES")`) {
		t.Fatalf("the Edge no longer reads DSSE_DEPLOYMENT_NODE_ADDRESSES (%v)", err)
	}
}
