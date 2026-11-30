package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 0.4.3 acceptance (2026-11-15), item 3: every service a door names has an address the deployment decides, on
// every machine of every published plan — inside the region's subnet, outside the range the network hands out,
// and no two services, nor a service and the door, on one address. A recreated service comes back on its address,
// so an address the door holds for one service is never another's.
func TestEveryServiceTheDoorNamesKeepsItsAddress(t *testing.T) {
	plans, _ := filepath.Glob("../../docs/plans/*.json")
	if len(plans) < 5 {
		t.Fatalf("expected the published sample plans, found %d", len(plans))
	}
	named := map[string]string{"dsse-edge-a": "DSSE_EDGE_A_ADDRESS", "dsse-console": "DSSE_CONSOLE_ADDRESS",
		"dsse-control-plane-a": "DSSE_CP_A_ADDRESS", "dsse-cp-unavailable": "DSSE_CP_UNAVAILABLE_ADDRESS"}
	service := regexp.MustCompile(`(?m)^  (dsse-[a-z0-9-]+):\s*(&\S+)?$`)
	for _, planPath := range plans {
		t.Run(filepath.Base(planPath), func(t *testing.T) {
			source := filepath.Join(t.TempDir(), "source")
			plan := installFromPlan(t, planPath, source)
			founding := plan.foundingRegion().controlPlane().Name
			for _, name := range plan.MachineNames() {
				t.Run(name, func(t *testing.T) {
					dir := source
					if name != founding {
						archive := filepath.Join(t.TempDir(), "node.tar.gz")
						if err := carryPlanMachine(plan, source, archive, name); err != nil {
							t.Fatal(err)
						}
						dir = unpackCarry(t, archive)
					}
					raw, err := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
					if err != nil {
						t.Fatal(err)
					}
					compose := string(raw)
					env := readDeploymentEnv(dir)
					// A machine whose environment names none takes the compose file's own defaults.
					valueOf := func(key, fallback string) string {
						if v := strings.TrimSpace(env[key]); v != "" {
							return v
						}
						return fallback
					}
					subnet, err := netip.ParsePrefix(valueOf("DSSE_SUBNET", "10.77.0.0/16"))
					if err != nil {
						t.Fatalf("the region's subnet %q: %v", env["DSSE_SUBNET"], err)
					}
					handedOut, err := netip.ParsePrefix(valueOf("DSSE_SUBNET_RANGE", "10.77.1.0/24"))
					if err != nil {
						t.Fatalf("the range the network hands out %q: %v", env["DSSE_SUBNET_RANGE"], err)
					}
					taken := map[netip.Addr]string{}
					if door, err := netip.ParseAddr(valueOf("DSSE_FRONT_DOOR_A", "10.77.0.5")); err == nil {
						taken[door] = "the door"
						// And the region address the Edges' certificates carry: x.x.0.10 of the region's subnet.
						taken[netip.AddrFrom4([4]byte{door.As4()[0], door.As4()[1], 0, 10})] = "the region address"
					}
					starts := service.FindAllStringSubmatchIndex(compose, -1)
					for i, m := range starts {
						svc := compose[m[2]:m[3]]
						key, isNamed := named[svc]
						if !isNamed {
							continue
						}
						end := len(compose)
						if i+1 < len(starts) {
							end = starts[i+1][0]
						}
						fixed := regexp.MustCompile(`ipv4_address: \$\{` + key + `:-([0-9.]+)\}`).FindStringSubmatch(compose[m[0]:end])
						if fixed == nil {
							t.Errorf("%s has no fixed address", svc)
							continue
						}
						addr, err := netip.ParseAddr(valueOf(key, fixed[1]))
						if err != nil {
							t.Errorf("%s: %s is %q", svc, key, valueOf(key, fixed[1]))
							continue
						}
						if !subnet.Contains(addr) || handedOut.Contains(addr) {
							t.Errorf("%s's address %s is outside %s, or inside the range handed out %s", svc, addr, subnet, handedOut)
						}
						if other, dup := taken[addr]; dup {
							t.Errorf("%s's address %s is also %s's", svc, addr, other)
						}
						taken[addr] = svc
					}
				})
			}
		})
	}
}

// The region step writes the same addresses for the region it renders.
func TestTheRegionStepGivesTheDoorsServicesTheirAddresses(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "deployment.env"), []byte("ADMIN_TOKEN='x'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setRegionEnvironment(dir, "region-b", false, false); err != nil {
		t.Fatal(err)
	}
	env := readDeploymentEnv(dir)
	subnet, err := netip.ParsePrefix(env["DSSE_SUBNET"])
	if err != nil {
		t.Fatalf("the region's subnet: %v", err)
	}
	for key := range fixedServiceAddresses(0) {
		addr, err := netip.ParseAddr(env[key])
		if err != nil || !subnet.Contains(addr) {
			t.Errorf("%s is %q, not an address in %s", key, env[key], subnet)
		}
	}
}
