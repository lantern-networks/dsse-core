package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hostWith(addresses ...string) func() ([]net.Addr, error) {
	return func() ([]net.Addr, error) {
		var out []net.Addr
		for _, a := range append([]string{"127.0.0.1"}, addresses...) {
			out = append(out, &net.IPNet{IP: net.ParseIP(a), Mask: net.CIDRMask(24, 32)})
		}
		return out, nil
	}
}

// aBackupWithThePlan is a backup of a deployment made from one of the published plans, with the settings files that
// carry its addresses beside it.
func aBackupWithThePlan(t *testing.T, planFile string) (*backupFixture, string, []string) {
	t.Helper()
	f, into := backupForRestoreTest(t)
	raw, err := os.ReadFile("../../docs/plans/" + planFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, installPlanFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := LoadPlan(filepath.Join(f.dir, installPlanFile))
	if err != nil {
		t.Fatal(err)
	}
	addresses := planAddresses(plan)
	if len(addresses) == 0 {
		t.Fatal("the plan names no address; this test would prove nothing")
	}
	var text strings.Builder
	for _, a := range addresses {
		text.WriteString("server " + a + ":443 near 1" + a + " and " + a + "9.\n")
	}
	if err := os.WriteFile(filepath.Join(f.dir, "haproxy-edge.cfg"), []byte(text.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.out); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runBackup(backupInput{Dir: f.dir, KeyFile: f.keyPath, Out: f.out}, f.deps("PGDMP", nil), &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	return f, into, addresses
}

func TestARestoreOntoAMachineWithoutTheAddressStartsNothingAndSaysWhatToGive(t *testing.T) {
	f, into, addresses := aBackupWithThePlan(t, "single-region.json")
	fake := &restoreFake{}
	deps := fake.deps()
	deps.interfaces = hostWith("192.0.2.77")
	var stdout, stderr bytes.Buffer
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into}, deps, &stdout, &stderr); code == 0 {
		t.Fatal("restored onto a machine that does not have the deployment's address")
	}
	if !strings.Contains(stderr.String(), "-restore-address "+addresses[0]+"=") {
		t.Fatalf("the refusal does not say what to give:\n%s", stderr.String())
	}
	for _, call := range fake.calls {
		if strings.Contains(call, " up ") {
			t.Fatalf("something was started: %s", call)
		}
	}
	if left, _ := os.ReadDir(into); len(left) != 0 {
		t.Fatalf("the refused restore left %d files", len(left))
	}
}

func TestARestoreWithAnotherAddressChangesItWhereverTheDeploymentReadsIt(t *testing.T) {
	f, into, addresses := aBackupWithThePlan(t, "three-regions.json")
	if len(addresses) != 3 {
		t.Fatalf("three machines expected, the plan names %v", addresses)
	}
	fake := &restoreFake{}
	deps := fake.deps()
	deps.interfaces = hostWith("192.0.2.1", "192.0.2.2", "192.0.2.3")
	var values []string
	for i, a := range addresses {
		values = append(values, a+"=192.0.2."+string(rune('1'+i)))
	}
	var stdout, stderr bytes.Buffer
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into, Addresses: values}, deps, &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	plan, err := LoadPlan(filepath.Join(into, installPlanFile))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(planAddresses(plan), " "); got != "192.0.2.1 192.0.2.2 192.0.2.3" {
		t.Fatalf("the plan now names %s", got)
	}
	proxy, err := os.ReadFile(filepath.Join(into, "haproxy-edge.cfg"))
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range addresses {
		if strings.Contains(string(proxy), "server "+a+":") || !strings.Contains(string(proxy), "server 192.0.2."+string(rune('1'+i))+":443") {
			t.Fatalf("%s is still where the deployment reads it:\n%s", a, proxy)
		}
		if !strings.Contains(string(proxy), "1"+a+" and "+a+"9.") {
			t.Fatalf("an address that only contains %s was changed:\n%s", a, proxy)
		}
	}
	if info, err := os.Stat(filepath.Join(into, "haproxy-edge.cfg")); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("the changed file lost its permissions: %v %v", info.Mode(), err)
	}
}

func TestTheNewAddressAloneIsEnoughForOneMachine(t *testing.T) {
	f, into, _ := aBackupWithThePlan(t, "single-region.json")
	deps := (&restoreFake{}).deps()
	deps.interfaces = hostWith("192.0.2.9")
	var stdout, stderr bytes.Buffer
	if code := runRestore(restoreInput{Backup: f.out, KeyFile: f.keyPath, Dir: into, Addresses: []string{"192.0.2.9"}}, deps, &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	plan, err := LoadPlan(filepath.Join(into, installPlanFile))
	if err != nil || strings.Join(planAddresses(plan), " ") != "192.0.2.9" {
		t.Fatalf("%v %v", planAddresses(plan), err)
	}
}

func TestAddressesThatCannotBeRightAreRefused(t *testing.T) {
	raw, err := LoadPlan("../../docs/plans/three-regions.json")
	if err != nil {
		t.Fatal(err)
	}
	a := planAddresses(raw)
	for _, values := range [][]string{
		{"192.0.2.1"},              // which of the three?
		{"198.51.100.1=192.0.2.1"}, // not this deployment's
		{a[0] + "=" + a[1]},        // another machine's
		{a[0] + "=not-an-address"}, //
		{a[0] + "=0.0.0.0"},        //
		{a[0] + "=127.0.0.1"},      // every machine's own
		{"127.0.0.1=192.0.2.1"},    // what only this machine may open
		{"=" + a[0]},               //
		{a[0] + "=192.0.2.1", a[0] + "=192.0.2.2"},
		{a[0] + "=192.0.2.1", a[1] + "=192.0.2.1"},
	} {
		moves, err := parseMovedAddresses(values)
		if err == nil {
			_, err = movesIn(raw, moves)
		}
		if err == nil {
			t.Errorf("%v was accepted", values)
		}
	}
	moves, err := parseMovedAddresses([]string{a[0] + "=" + a[1], a[1] + "=" + a[0]})
	if err != nil {
		t.Fatal(err)
	}
	swapped, err := movesIn(raw, moves)
	if err != nil {
		t.Fatalf("two machines exchanging their addresses: %v", err)
	}
	if got := replaceAddresses(a[0]+" "+a[1], swapped); got != a[1]+" "+a[0] {
		t.Fatalf("exchanged to %q", got)
	}
}

func TestTheCredentialStepWaitsForTheFrontDoor(t *testing.T) {
	dir := t.TempDir()
	raw, err := os.ReadFile("../../docs/plans/single-region.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, installPlanFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "authority"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{privateTokenDestination(dir), privateInstallReadTokenDestination(dir)} {
		if err := os.WriteFile(path, []byte("kept\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	asked, waited := 0, 0
	steps := remintSteps{
		pause: func(context.Context, time.Duration) { waited++ },
		answers: func(string) error {
			if asked++; asked < 4 {
				return errors.New("connection refused")
			}
			return nil
		},
		serves: func(string, string, []string, []string) (bool, error) {
			if asked < 4 {
				t.Fatal("asked about a token before the door answered")
			}
			return true, nil
		},
	}
	if err := remintInstallerCredentials(context.Background(), dir, steps); err != nil || waited != 3 {
		t.Fatalf("%v after %d waits", err, waited)
	}
	steps.answers = func(string) error { return errors.New("connection refused") }
	if err := remintInstallerCredentials(context.Background(), dir, steps); err == nil || !strings.Contains(err.Error(), "-restore-finish") {
		t.Fatalf("a door that never opens: %v", err)
	}
}

func TestTheFrontDoorsOwnErrorIsNotAnAnswer(t *testing.T) {
	status := http.StatusServiceUnavailable
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer server.Close()
	if frontDoorAnswers(server.Client(), server.URL) == nil {
		t.Fatal("503 was taken for the control plane's answer")
	}
	status = http.StatusUnauthorized
	if err := frontDoorAnswers(server.Client(), server.URL); err != nil {
		t.Fatal(err)
	}
}

// A loopback in the plan is not an address a machine is moved from: it is also what the database and the log store
// bind, and replaced there it would open them to the network.
func TestALoopbackInThePlanIsNotMoved(t *testing.T) {
	plan, err := LoadPlan("../../docs/plans/single-region.json")
	if err != nil {
		t.Fatal(err)
	}
	before := planAddresses(plan)
	plan.Regions[0].Machines[0].ReachableAddress = "127.0.0.1"
	if got := planAddresses(plan); strings.Join(got, " ") != strings.Join(before, " ") {
		t.Fatalf("addresses that can be moved: %v, want %v", got, before)
	}
	moves, err := movesIn(plan, []movedAddress{{to: "192.0.2.9"}})
	if err != nil {
		t.Fatal(err)
	}
	bind := "listen 127.0.0.1:5432\n"
	if got := replaceAddresses(bind, moves); got != bind {
		t.Fatalf("a door of this machine alone is now %q", got)
	}
}

// Certificates that name an address came back naming the old one.
func TestAnAddressTheCertificatesNameIsNotMoved(t *testing.T) {
	for name, change := range map[string]func(*Plan, string){
		"a machine with no name":     func(p *Plan, _ string) { p.Regions[0].Machines[0].Reachable = "" },
		"a machine named by it":      func(p *Plan, a string) { p.Regions[0].Machines[0].Reachable = a },
		"where revocation lists are": func(p *Plan, a string) { p.DeploymentCRLOrigins = []string{"http://" + a + ":8080"} },
	} {
		plan, err := LoadPlan("../../docs/plans/single-region.json")
		if err != nil {
			t.Fatal(err)
		}
		from := planAddresses(plan)[0]
		moves := map[string]string{from: "192.0.2.9"}
		if named := certificatesNaming(plan, moves); named != "" {
			t.Fatalf("the published plan is refused: %s", named)
		}
		change(plan, from)
		if certificatesNaming(plan, moves) == "" {
			t.Errorf("%s: moved, and its certificates name %s", name, from)
		}
		if named := certificatesNaming(plan, nil); named != "" {
			t.Errorf("%s: refused though nothing moves: %s", name, named)
		}
	}
}
