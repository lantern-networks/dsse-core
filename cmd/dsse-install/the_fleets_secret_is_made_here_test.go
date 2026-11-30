package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A deployment made before the fleet's secret is given one of its own: a new random value, written beside the
// others, and a new one each time it is asked for.
func TestANewFleetSecretIsWrittenIntoTheDeployment(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deployment.env")
	if err := os.WriteFile(path, []byte("# kept\nADMIN_TOKEN='break-glass'\nEDGE_CP_TOKEN='minted-before'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runNewFleetSecret(dir); err != nil {
		t.Fatal(err)
	}
	first, err := readEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(first[fleetSecretKey]) < 32 || first[fleetSecretKey] == first["EDGE_CP_TOKEN"] || first["ADMIN_TOKEN"] != "break-glass" {
		t.Fatalf("the fleet's secret was not written as a value of its own beside the others: %d characters", len(first[fleetSecretKey]))
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("deployment.env is no longer private: %v %v", info.Mode(), err)
	}
	if raw, _ := os.ReadFile(path); !strings.HasPrefix(string(raw), "# kept\n") {
		t.Fatal("the file's comments were not kept")
	}
	if err := runNewFleetSecret(dir); err != nil {
		t.Fatal(err)
	}
	second, _ := readEnvFile(path)
	if second[fleetSecretKey] == first[fleetSecretKey] {
		t.Fatal("asked again, the fleet's secret is the same")
	}
	// The earlier credential left deployment.env, which is carried, for authority/, which is not; and a second run
	// keeps the value found first (sixteenth review of 2026-11-20).
	if _, still := second["EDGE_CP_TOKEN"]; still {
		t.Fatal("the earlier credential stayed in deployment.env, which every carry hands on")
	}
	retired := filepath.Join(dir, retiredFleetCredentialFile)
	raw, err := os.ReadFile(retired)
	if err != nil || !strings.HasPrefix(string(raw), "minted-before\n") {
		t.Fatalf("the earlier credential was not kept for -verify: %v", err)
	}
	if info, _ := os.Stat(retired); info.Mode().Perm() != 0o600 || !strings.HasPrefix(retiredFleetCredentialFile, authorityDirName+string(filepath.Separator)) {
		t.Fatalf("the earlier credential is kept where it is carried, or readable by others: %v", info.Mode())
	}
	// Replaced again, the value in force before is kept too (seventeenth review of 2026-11-20).
	kept, err := retiredFleetCredentials(dir)
	if err != nil || !slices.Equal(kept, []string{"minted-before", first[fleetSecretKey]}) {
		t.Fatalf("the values the Edges presented before were not all kept: %d kept, %v", len(kept), err)
	}

	// A deployment that has only ever had FLEET_SECRET keeps it when it is replaced.
	fresh := t.TempDir()
	if err := os.WriteFile(filepath.Join(fresh, "deployment.env"), []byte("FLEET_SECRET='in-force'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runNewFleetSecret(fresh); err != nil {
		t.Fatal(err)
	}
	if kept, err := retiredFleetCredentials(fresh); err != nil || !slices.Equal(kept, []string{"in-force"}) {
		t.Fatalf("the value in force was not kept when replaced: %d kept, %v", len(kept), err)
	}
	// Where the earlier values cannot be kept and read back, nothing is replaced.
	stuck := t.TempDir()
	if err := os.WriteFile(filepath.Join(stuck, "deployment.env"), []byte("FLEET_SECRET='in-force'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stuck, retiredFleetCredentialFile), 0o700); err != nil { // a directory where the file goes
		t.Fatal(err)
	}
	if err := runNewFleetSecret(stuck); err == nil {
		t.Fatal("the secret was replaced although the earlier one could not be kept")
	}
	if env, _ := readEnvFile(filepath.Join(stuck, "deployment.env")); env[fleetSecretKey] != "in-force" {
		t.Fatal("deployment.env was changed although the earlier value could not be kept")
	}
	if err := runNewFleetSecret(""); err == nil {
		t.Fatal("no directory was taken as one")
	}
}

// -verify asks it: the check is among the walk's.
func TestVerifyAsksWhetherTheRetiredFleetValueIsRefused(t *testing.T) {
	src, err := os.ReadFile("verify.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "out = append(out, verifyTheRetiredFleetValueIsRefused(client, dir, everyControlPlane, env)...)") {
		t.Fatal("-verify does not ask whether the Edges' credential before FLEET_SECRET is refused")
	}
	// Of every control plane named, not the leader alone (sixteenth review of 2026-11-20), and each by a name of its
	// own (seventeenth).
	for _, want := range []string{"everyControlPlane := append([]string{cpAdmin}, cpPeers...)",
		"if err := doorNamesThatAreAmbiguous(cpAdmin, cpPeers, edgeAdmin, edgeTransport, consoleURL); err != nil {"} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("-verify does not ask: %q", want)
		}
	}
}

// -verify asks every control plane named with the Edges' credential before FLEET_SECRET and passes only when each
// refuses it: as the fleet on a route only the fleet is answered on, and as anybody when it is asked who presents it
// (sixteenth review of 2026-11-20: the leader alone was asked).
func TestTheEdgesCredentialBeforeTheFleetSecretMustBeRefused(t *testing.T) {
	type answers struct{ fleet, session int }
	controlPlane := func(a answers) *httptest.Server {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer SENTINEL-OLD" {
				t.Errorf("the walk presented something other than the retired value to %s", r.URL.Path)
			}
			switch r.URL.Path {
			case "/admin/agent-updates/distribution":
				w.WriteHeader(a.fleet)
			case "/admin/session":
				w.WriteHeader(a.session)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	refusing := answers{http.StatusUnauthorized, http.StatusUnauthorized}
	run := func(a answers, env map[string]string) []verifyResult {
		srv := controlPlane(a)
		return verifyTheRetiredFleetValueIsRefused(srv.Client(), t.TempDir(), []string{srv.URL}, env)
	}
	switched := map[string]string{"EDGE_CP_TOKEN": "SENTINEL-OLD", fleetSecretKey: "new"}
	for _, tc := range []struct {
		what string
		a    answers
		env  map[string]string
		ok   bool
		says string
	}{
		{"refused everywhere", refusing, switched, true, "remove"},
		{"still the fleet's", answers{http.StatusOK, http.StatusOK}, switched, false, "restart"},
		{"still a token", answers{http.StatusForbidden, http.StatusOK}, switched, false, "revoke"},
		{"not a refusal", answers{http.StatusUnauthorized, http.StatusServiceUnavailable}, switched, false, "not judged"},
		{"a redirect is not a refusal", answers{http.StatusFound, http.StatusFound}, switched, false, "not judged"},
		{"no fleet secret yet", refusing, map[string]string{"EDGE_CP_TOKEN": "SENTINEL-OLD"}, false, "-new-fleet-secret"},
		{"the fleet secret is the old value", refusing,
			map[string]string{"EDGE_CP_TOKEN": "SENTINEL-OLD", fleetSecretKey: "SENTINEL-OLD"}, false, "-new-fleet-secret"},
	} {
		got := run(tc.a, tc.env)
		if len(got) != 1 || got[0].ok != tc.ok || !strings.Contains(got[0].note, tc.says) {
			t.Errorf("%s: %+v", tc.what, got)
		}
		if len(got) == 1 && strings.Contains(got[0].note, "SENTINEL") {
			t.Errorf("%s: the line carries the value: %q", tc.what, got[0].note)
		}
	}
	// A deployment that never held the value has nothing to prove.
	if got := run(answers{http.StatusOK, http.StatusOK}, map[string]string{fleetSecretKey: "new"}); len(got) != 0 {
		t.Fatalf("a deployment with no earlier value was asked about it: %+v", got)
	}
	// And it is sent over https only.
	if got := verifyTheRetiredFleetValueIsRefused(http.DefaultClient, t.TempDir(), []string{"http://cp.example"}, switched); len(got) != 1 || got[0].ok {
		t.Fatalf("the retired value was sent over http: %+v", got)
	}

	// Every control plane is asked, and a standby that still answers it is named. The value is read from where
	// -new-fleet-secret put it.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, authorityDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, retiredFleetCredentialFile), []byte("SENTINEL-OLD\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	leader, standby := controlPlane(refusing), controlPlane(answers{http.StatusOK, http.StatusOK})
	client := leader.Client()
	pool := client.Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(standby.Certificate())
	got := verifyTheRetiredFleetValueIsRefused(client, dir, []string{leader.URL, standby.URL}, map[string]string{fleetSecretKey: "new"})
	if len(got) != 1 || got[0].ok || !strings.Contains(got[0].note, standby.URL) {
		t.Fatalf("a standby that still answers the earlier credential was passed: %+v", got)
	}
	other := controlPlane(refusing)
	pool.AddCert(other.Certificate())
	got = verifyTheRetiredFleetValueIsRefused(client, dir, []string{leader.URL, other.URL, ""}, map[string]string{fleetSecretKey: "new"})
	if len(got) != 1 || !got[0].ok || !strings.Contains(got[0].note, leader.URL) || !strings.Contains(got[0].note, other.URL) ||
		!strings.Contains(got[0].note, retiredFleetCredentialFile) {
		t.Fatalf("every control plane refusing was not named: %+v", got)
	}
}

// Sixteenth review of 2026-11-20, P1: a directory an earlier installer made holds start scripts that name only
// EDGE_CP_TOKEN. The carry copied them, and filtered deployment.env by what they named: the machine was given the
// earlier credential and not FLEET_SECRET, and its -upgrade stopped for want of it. The carry packs the start scripts
// this installer writes, and the values they read.
func TestTheCarryHandsOnTheFleetSecretFromADirectoryAnEarlierInstallerMade(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "dsse.example", "Test Deployment", 10, false); err != nil {
		t.Fatalf("install: %v", err)
	}
	for _, script := range []string{"start-edge.sh", "start-control-plane.sh"} {
		old := "#!/usr/bin/env sh\nexec \"$DSSE_EDGE_BINARY\" -steer-exclusion-source-token=\"$EDGE_CP_TOKEN\"\n"
		if err := os.WriteFile(filepath.Join(dir, script), []byte(old), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.OpenFile(filepath.Join(dir, "deployment.env"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("EDGE_CP_TOKEN='minted-before'\n")
	f.Close()
	if err := runNewFleetSecret(dir); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		shape  machineShape
		script string
	}{
		{machineShape{holds: regionShapeEdgesOnly, edges: true}, "start-edge.sh"},
		{machineShape{holds: regionShapeStateBearing, edges: false}, "start-control-plane.sh"},
	} {
		dest := filepath.Join(t.TempDir(), "carry.tar.gz")
		if _, _, err := carryDeploymentFor(dir, dest, c.shape, "", nil); err != nil {
			t.Fatalf("carry: %v", err)
		}
		if script := fileFromCarry(t, dest, c.script); !strings.Contains(script, "FLEET_SECRET") {
			t.Errorf("%s was carried as the earlier installer wrote it", c.script)
		}
		env := fileFromCarry(t, dest, "deployment.env")
		if !strings.Contains(env, "\nFLEET_SECRET=") {
			t.Errorf("the carry for %s left FLEET_SECRET out of deployment.env", c.script)
		}
		if strings.Contains(env, "EDGE_CP_TOKEN") || strings.Contains(env, "minted-before") {
			t.Errorf("the carry for %s handed on the earlier credential", c.script)
		}
	}
}

// Seventeenth review of 2026-11-20, P2: a file of earlier credentials that cannot be read was taken for none, and the
// check passed asking nothing; and one name given two addresses was asked as one control plane.
func TestTheEarlierCredentialsAreAskedOrSaidNotToBe(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, retiredFleetCredentialFile), 0o700); err != nil {
		t.Fatal(err)
	}
	got := verifyTheRetiredFleetValueIsRefused(http.DefaultClient, dir, []string{"https://cp.example"}, map[string]string{fleetSecretKey: "new"})
	if len(got) != 1 || got[0].ok || !strings.Contains(got[0].note, "not judged") {
		t.Fatalf("an unreadable file of earlier credentials was taken for none: %+v", got)
	}
	if err := doorNamesThatAreAmbiguous("https://cp.example@192.0.2.1:9444", "https://cp.example@192.0.2.2:9444"); err == nil {
		t.Fatal("one name given two addresses was taken")
	}
	if err := doorNamesThatAreAmbiguous("https://cp-a.example@192.0.2.1", "https://cp-b.example@192.0.2.2,https://cp-a.example@192.0.2.1"); err != nil {
		t.Fatalf("distinct names, or one name given one address twice, were refused: %v", err)
	}
	// One name given once to be looked up and once with an address is two ways to one name (eighteenth review).
	if err := doorNamesThatAreAmbiguous("https://cp.example:9444", "https://cp.example@192.0.2.9:9444"); err == nil {
		t.Fatal("one name given its own lookup and an address was taken")
	}
	if err := doorNamesThatAreAmbiguous("https://cp.example:9444", "https://cp.example:9444/"); err != nil {
		t.Fatalf("one name given its own lookup twice was refused: %v", err)
	}
	// With credentials kept but nothing to ask them with, or nobody to ask, the answer is no pass — and no crash
	// (seventeenth review's tests of 2026-11-20 asked with no client).
	kept := t.TempDir()
	if err := os.MkdirAll(filepath.Join(kept, authorityDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kept, retiredFleetCredentialFile), []byte("earlier\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cps := range [][]string{nil, {"https://cp.example"}} {
		got := verifyTheRetiredFleetValueIsRefused(nil, kept, cps, map[string]string{fleetSecretKey: "new"})
		if len(got) != 1 || got[0].ok {
			t.Fatalf("earlier credentials asked of %v with no client passed: %+v", cps, got)
		}
	}
}
