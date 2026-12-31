package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQuorumSyncVerificationReadsLivePatroniConfig(t *testing.T) {
	config := `{"synchronous_mode":"quorum","synchronous_mode_strict":true,"synchronous_node_count":1}`
	// Patroni's REST API on the member's address, over TLS with the database's certificate; this is not a /healthz read.
	dir := t.TempDir()
	server := patroniForTest(t, dir, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(config))
	}))
	env := map[string]string{"DSSE_PG_A_API_PUBLISH": strings.TrimPrefix(server.URL, "https://")}
	if got := verifyOneRegionThreeNodesSync(dir, env); !got.ok {
		t.Fatalf("live quorum config was refused: %+v", got)
	}
	for _, refused := range []struct{ config, says string }{
		// One named standby: losing it suddenly stopped every write for 67 s.
		{`{"synchronous_mode":true,"synchronous_mode_strict":true,"synchronous_node_count":1}`, "67 s"},
		// Asynchronous: the three-Region layout of 0.4.3.
		{`{"synchronous_mode":false,"synchronous_mode_strict":false,"synchronous_node_count":1}`, "Asynchronous"},
		{`{}`, "Asynchronous"},
		// Quorum without strict answers a write on a lone copy when no replica answers.
		{`{"synchronous_mode":"quorum","synchronous_mode_strict":false,"synchronous_node_count":1}`, "synchronous_mode_strict=false"},
	} {
		config = refused.config
		if got := verifyOneRegionThreeNodesSync(dir, env); got.ok || !strings.Contains(got.note, refused.says) {
			t.Fatalf("%s: %+v", refused.config, got)
		}
	}
}

func TestOneRegionThreeNodesVerifiesTwoReplicasWithoutInventingASecondRegion(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"database":{"replicas_streaming":2,"replica_members":["dsse-pg-node-b","dsse-pg-node-c"]}}`))
	}))
	defer server.Close()
	got := verifyAuthorityStateForProfile(server.Client(), server.URL, true)
	for _, result := range got {
		if !result.ok {
			t.Fatalf("three independent Node DBs in one DSSE Region were rejected: %+v", result)
		}
		if strings.Contains(result.name, "losing this region") {
			t.Fatalf("one-region topology was evaluated as a cross-region topology: %+v", result)
		}
	}
}

// Every plan whose database is in three places sets quorum when it is installed; a plan with one does not.
func TestEveryThreePlacePlanSetsQuorumWhenInstalled(t *testing.T) {
	for _, file := range []string{"single-region.json", "three-regions.json", "one-region-three-independent-entries.json",
		"three-regions-multi-edge.json", "one-region-multi-edge.json"} {
		p, err := LoadPlan("../../docs/plans/" + file)
		if err != nil {
			t.Fatal(err)
		}
		set := false
		for _, s := range p.InstallOrder("/opt/dsse", "/opt/dsse/plan.json") {
			set = set || strings.Contains(s.Do, databaseQuorumCommand)
		}
		if want := p.databasePlaceCount() >= 3; set != want {
			t.Fatalf("%s: %d database place(s), quorum step present=%v", file, p.databasePlaceCount(), set)
		}
		if file == "three-regions.json" && !set {
			t.Fatal("the three-Region plan is left asynchronous")
		}
	}
}

// A machine of a deployment whose database is in three places sets quorum when it is upgraded; one of a
// single-machine deployment does not.
func TestAnUpgradeSetsQuorumWhereTheDatabaseIsInThreePlaces(t *testing.T) {
	for _, members := range []string{"", "1=localhost", "1=a,2=b,3=c"} {
		dir := installedMachine(t, true)
		if members != "" {
			f, err := os.OpenFile(filepath.Join(dir, "deployment.env"), os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("DSSE_LOG_STORE_MEMBERS='" + members + "'\n")
			f.Close()
		}
		rec := &recordedUpgrade{}
		var out, errOut bytes.Buffer
		deps := rec.deps("services:\n  new: {}\n")
		deps.run = func(_ context.Context, _ string, _ io.Reader, stdout, _ io.Writer, _ ...string) error {
			fmt.Fprint(stdout, `[{"Member":"dsse-postgres-a","Role":"Replica","State":"streaming"},{"Member":"b","Role":"Leader","State":"running"}]`)
			return nil
		}
		if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 19), Timeout: time.Minute},
			deps, &out, &errOut); code != 0 {
			t.Fatalf("%q: exit %d: %s", members, code, errOut.String())
		}
		set := false
		for _, c := range rec.composed {
			set = set || (strings.Contains(c, "exec -T dsse-postgres-a") && strings.Contains(c, "synchronous_mode=quorum"))
		}
		if want := members == "1=a,2=b,3=c"; set != want {
			t.Fatalf("members %q: quorum set=%v (compose calls %v)", members, set, rec.composed)
		}
	}
}
