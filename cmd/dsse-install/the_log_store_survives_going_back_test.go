package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// The log store service as 0.4.3 generated it: no Keeper, no entrypoint of its own.
const logStoreServiceOf043 = `  dsse-clickhouse:
    image: ${DSSE_CLICKHOUSE_IMAGE:-clickhouse/clickhouse-server:26.8.42.13-alpine@sha256:38a6f40752f68b21eec18f5b554d1420c73a66979d316731ec802558c0d20f5a}
    restart: unless-stopped
    ports: ["${DSSE_CLICKHOUSE_PUBLISH:-127.0.0.1:18123}:8123"]
    environment:
      CLICKHOUSE_DB: dsse
      CLICKHOUSE_USER: dsse
      CLICKHOUSE_PASSWORD: ${CLICKHOUSE_PASSWORD:?set CLICKHOUSE_PASSWORD - the hot store holds every record this deployment produces}
      CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT: "1"
    volumes:
      - "clickhouse-data:/var/lib/clickhouse"
      - "./clickhouse-init:/docker-entrypoint-initdb.d:ro"
    ulimits:
      nofile: { soft: 262144, hard: 262144 }
`

func composeOf043ForTest() []byte {
	// As generated: every service's logging points at one shared anchor.
	return []byte(boundEveryServicesLog("name: dsse\nservices:\n  dsse-edge-a:\n    image: ${DSSE_IMAGE}\n" + logStoreServiceOf043 + "volumes:\n  clickhouse-data:\n  pg-a:\n"))
}

func composeOfThisReleaseForTest() []byte {
	// The fragment's console ports are filled in where the whole file is generated.
	services := strings.ReplaceAll(composeClickHouseForTest(), "__CONSOLE_PORTS__", `ports: ["127.0.0.1:18443:8443"]`)
	return []byte(boundEveryServicesLog("name: dsse\nservices:\n" + services + "volumes:\n  clickhouse-data:\n  log-keeper-data:\n  pg-a:\n"))
}

var logStoreEnvForTest = map[string]string{
	"DSSE_LOG_STORE_MEMBERS":         "11=10.0.1.5,22=10.0.2.5,33=10.0.3.5",
	"DSSE_LOG_STORE_ID":              "11",
	"DSSE_LOG_STORE_REPLICA":         "region-a-store",
	"DSSE_LOG_STORE_HOST":            "10.0.1.5",
	"DSSE_LOG_STORE_REPLICA_PUBLISH": "10.0.1.5:19010",
	"DSSE_LOG_STORE_RAFT_PUBLISH":    "10.0.1.5:19234",
}

func overrideService(t *testing.T, body []byte, name string) map[string]any {
	t.Helper()
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
		Volumes  map[string]any            `yaml:"volumes"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("the override is not YAML: %v\n%s", err, body)
	}
	return doc.Services[name]
}

// Review of 2026-11-16: going back with the kept files started 0.4.3's ClickHouse without its Keeper, and the
// replicated tables refused every insert. The kept files now carry the log store, and only the log store.
func TestGoingBackTo043KeepsThisMachinesLogStoreAMember(t *testing.T) {
	keptEnv := map[string]string{"CLICKHOUSE_PASSWORD": "p", "DSSE_CLICKHOUSE_IMAGE": "clickhouse/clickhouse-server@sha256:aa", "DSSE_IMAGE": "old"}
	env := map[string]string{}
	for k, v := range keptEnv {
		env[k] = v
	}
	for k, v := range logStoreEnvForTest {
		env[k] = v
	}
	body, err := logStoreGoBackOverride(composeOf043ForTest(), composeOfThisReleaseForTest(), keptEnv, env, "oldrev", "newrev")
	if err != nil || body == nil {
		t.Fatalf("override %v %s", err, body)
	}
	if !isLogStoreGoBackOverride(body) {
		t.Fatal("the override does not say who wrote it, so the next upgrade could not remove it")
	}
	text := string(body)
	// On the lab (2026-11-16) the override named the shared logging anchor without defining it, and docker
	// compose refused the whole file. It must stand on its own.
	if strings.Contains(text, "*dsse-logging") || !strings.Contains(text, "max-size") {
		t.Errorf("the override refers to an anchor it does not define, or lost what it referred to:\n%s", text)
	}
	for _, absent := range []string{"${DSSE_LOG_STORE", "dsse-edge-a", "CLICKHOUSE_PASSWORD", "pg-a", "clickhouse-data:/var/lib/clickhouse", ":8123"} {
		if strings.Contains(text, absent) {
			t.Errorf("the override carries %q, which is not the log store's or which the kept settings already give:\n%s", absent, text)
		}
	}
	server := overrideService(t, body, "dsse-clickhouse")
	if server == nil || server["entrypoint"] == nil || server["image"] != nil || server["restart"] != nil {
		t.Fatalf("the log store server's settings: %v", server)
	}
	if e, _ := server["environment"].(map[string]any); e["DSSE_LOG_STORE_MEMBERS"] != logStoreEnvForTest["DSSE_LOG_STORE_MEMBERS"] ||
		e["DSSE_LOG_STORE_REPLICA"] != "region-a-store" {
		t.Errorf("this machine's membership is not written in: %v", e)
	}
	for _, want := range []string{"10.0.1.5:19010:19010", "./clickhouse-entrypoint.sh:/usr/local/bin/dsse-clickhouse-entrypoint:ro",
		"./store-member-key.pem:/deployment/store-member-key.pem:ro", "10.0.1.5:19234:19234", "log-keeper-data:/var/lib/clickhouse-keeper",
		"${DSSE_CLICKHOUSE_IMAGE:-"} {
		if !strings.Contains(text, want) {
			t.Errorf("the override lacks %q:\n%s", want, text)
		}
	}
	keeper := overrideService(t, body, "dsse-log-keeper")
	if keeper == nil || keeper["restart"] != "unless-stopped" {
		t.Fatalf("the Keeper service: %v", keeper)
	}
	var doc struct {
		Volumes map[string]any `yaml:"volumes"`
	}
	_ = yaml.Unmarshal(body, &doc)
	if _, ok := doc.Volumes["log-keeper-data"]; !ok || len(doc.Volumes) != 1 {
		t.Errorf("volumes %v, want the Keeper's only", doc.Volumes)
	}
}

func TestNoOverrideWhereTheKeptFilesAlreadyRunTheLogStore(t *testing.T) {
	this := composeOfThisReleaseForTest()
	if body, err := logStoreGoBackOverride(this, this, nil, logStoreEnvForTest, "a", "b"); err != nil || body != nil {
		t.Fatalf("an upgrade between releases that both run the Keeper wrote %s %v", body, err)
	}
	edgeOnly := []byte("services:\n  dsse-edge-a:\n    image: x\n")
	if body, err := logStoreGoBackOverride(edgeOnly, this, nil, logStoreEnvForTest, "a", "b"); err != nil || body != nil {
		t.Fatalf("a machine that ran no log store got %s %v", body, err)
	}
}

func upgradeLogStoreMachine(t *testing.T, override string) string {
	t.Helper()
	dir := installedMachine(t, true)
	if err := os.WriteFile(filepath.Join(dir, composeFileName()), composeOf043ForTest(), 0o600); err != nil {
		t.Fatal(err)
	}
	if override != "" {
		if err := os.WriteFile(filepath.Join(dir, composeOverrideFile), []byte(override), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The whole round: upgrade, go back with the kept files, upgrade again.
func TestAnUpgradeKeepsTheLogStoreForGoingBackAndTheNextUpgradeRemovesIt(t *testing.T) {
	dir := upgradeLogStoreMachine(t, "")
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 18), Timeout: time.Minute},
		rec.deps(string(composeOfThisReleaseForTest())), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	keep := filepath.Join(dir, "upgrade-kept", "20261113T040000Z-from-oldrevision0")
	override, err := os.ReadFile(filepath.Join(keep, composeOverrideFile))
	if err != nil || !isLogStoreGoBackOverride(override) {
		t.Fatalf("the kept files carry no log store override: %v", err)
	}
	if entry, err := os.Stat(filepath.Join(keep, clickhouseEntrypointFile)); err != nil || entry.Mode().Perm()&0o100 == 0 {
		t.Fatalf("the kept files lack the entrypoint the override names: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, composeOverrideFile)); !os.IsNotExist(err) {
		t.Fatal("the override was left where this release runs")
	}
	for _, want := range []string{"To go back to release oldrevision0", "cp -p " + keep + "/* " + dir + "/", composeOverrideFile} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the upgrade did not say %q:\n%s", want, out.String())
		}
	}
	// Going back: the kept files over the ones in use.
	entries, _ := os.ReadDir(keep)
	for _, e := range entries {
		body, _ := os.ReadFile(filepath.Join(keep, e.Name()))
		if err := os.WriteFile(filepath.Join(dir, e.Name()), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Remove(filepath.Join(dir, upgradeUnfinishedFile))
	rec2 := &recordedUpgrade{}
	out.Reset()
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 18), Timeout: time.Minute},
		rec2.deps(string(composeOfThisReleaseForTest())), &out, &errOut); code != 0 {
		t.Fatalf("upgrading again: exit %d: %s", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dir, composeOverrideFile)); !os.IsNotExist(err) {
		t.Fatal("upgrading again left the override in place, where it would override this release's own compose file")
	}
}

// An operator's own override is neither replaced nor removed.
func TestAnOperatorsOwnOverrideIsLeftAndTheLogStoreIsWrittenBesideIt(t *testing.T) {
	own := "services:\n  dsse-edge-a:\n    labels: [mine]\n"
	dir := upgradeLogStoreMachine(t, own)
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 18), Timeout: time.Minute},
		rec.deps(string(composeOfThisReleaseForTest())), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if body, _ := os.ReadFile(filepath.Join(dir, composeOverrideFile)); string(body) != own {
		t.Fatalf("the operator's override was changed: %q", body)
	}
	keep := filepath.Join(dir, "upgrade-kept", "20261113T040000Z-from-oldrevision0")
	if body, _ := os.ReadFile(filepath.Join(keep, composeOverrideFile)); string(body) != own {
		t.Fatalf("the kept override is not the operator's: %q", body)
	}
	if body, err := os.ReadFile(filepath.Join(keep, logStoreGoBackFile)); err != nil || !isLogStoreGoBackOverride(body) {
		t.Fatalf("the log store settings were not written beside it: %v", err)
	}
	// Re-review of 2026-11-16: adding only the services to the operator's file left the Keeper's volume
	// undefined, and editing it before the copy had the copy put it back. The three files are named instead.
	if !strings.Contains(out.String(), "-f "+composeFileName()+" -f "+composeOverrideFile+" -f "+logStoreGoBackFile+" up -d") {
		t.Errorf("the upgrade did not name the three files to go back with:\n%s", out.String())
	}
	body, _ := os.ReadFile(filepath.Join(keep, logStoreGoBackFile))
	var doc struct {
		Volumes map[string]any `yaml:"volumes"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Volumes["log-keeper-data"]; !ok {
		t.Errorf("%s does not declare the Keeper's volume it mounts:\n%s", logStoreGoBackFile, body)
	}
}

// Re-review of 2026-11-16: an upgrade that failed while replacing the services and was run again finished
// without saying how to go back with the log store, and named the new release as the one to go back to. The
// kept files and the record of the unfinished upgrade say both.
func TestAResumedUpgradeStillSaysHowToGoBackWithTheLogStore(t *testing.T) {
	for _, tc := range []struct {
		name, own, want string
	}{
		{"without an override of the operator's", "", "They include " + composeOverrideFile + ": release oldrevision0"},
		{"with the operator's own override", "services:\n  dsse-edge-a:\n    labels: [mine]\n",
			"-f " + composeFileName() + " -f " + composeOverrideFile + " -f " + logStoreGoBackFile + " up -d"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := upgradeLogStoreMachine(t, tc.own)
			manifest := upgradeManifest(t, t.TempDir(), 18)
			first := &recordedUpgrade{failUp: true}
			var out, errOut bytes.Buffer
			if code := runUpgrade(upgradeInput{Dir: dir, Manifest: manifest, Timeout: time.Minute},
				first.deps(string(composeOfThisReleaseForTest())), &out, &errOut); code == 0 {
				t.Fatal("the first run was to fail while replacing the services")
			}
			again := &recordedUpgrade{}
			out.Reset()
			if code := runUpgrade(upgradeInput{Dir: dir, Manifest: manifest, Timeout: time.Minute},
				again.deps(string(composeOfThisReleaseForTest())), &out, &errOut); code != 0 {
				t.Fatalf("running it again: exit %d: %s", code, errOut.String())
			}
			said := out.String()
			if !strings.Contains(said, "an earlier upgrade") {
				t.Fatalf("the second run did not resume the first:\n%s", said)
			}
			for _, want := range []string{"To go back to release oldrevision0", tc.want} {
				if !strings.Contains(said, want) {
					t.Errorf("the resumed upgrade did not say %q:\n%s", want, said)
				}
			}
		})
	}
}

// Third review of 2026-11-16: the message of an upgrade that failed while replacing the services still gave the
// command without the log store's file, which compose does not read unless it is named.
func TestAFailedReplacementSaysTheSameWayBack(t *testing.T) {
	for _, tc := range []struct{ name, own, want string }{
		{"without an override of the operator's", "", "--env-file deployment.env up -d`"},
		{"with the operator's own override", "services:\n  dsse-edge-a:\n    labels: [mine]\n",
			"-f " + composeFileName() + " -f " + composeOverrideFile + " -f " + logStoreGoBackFile + " up -d`"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := upgradeLogStoreMachine(t, tc.own)
			rec := &recordedUpgrade{failUp: true}
			var out, errOut bytes.Buffer
			if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 18), Timeout: time.Minute},
				rec.deps(string(composeOfThisReleaseForTest())), &out, &errOut); code == 0 {
				t.Fatal("the run was to fail while replacing the services")
			}
			keep := filepath.Join(dir, "upgrade-kept", "20261113T040000Z-from-oldrevision0")
			if !strings.Contains(errOut.String(), "cp -p "+keep+"/* "+dir+"/") || !strings.Contains(errOut.String(), tc.want) {
				t.Fatalf("the failure did not give the way back ending %q:\n%s", tc.want, errOut.String())
			}
		})
	}
}
