package main

import (
	"context"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lantern-networks/dsse-core/agentpolicy"
)

// 12-14 lab, item 4: the Console's "applied on devices" showed only the administrator's five exclusions for the
// Windows device and no built-in one, although the capture always lets the agent's own image out directly.

func TestTheAgentsOwnExclusionIsReportedButNotApplied(t *testing.T) {
	signer, _ := agentpolicy.LoadOrGenerateSigner("", true)
	var reportFails atomic.Bool
	var cap capturedReport
	srv := reportingPolicyServer(t, signer, []string{"corpvpn.exe"}, &reportFails, &cap)
	defer srv.Close()

	var applied atomic.Value
	s := &exclusionSync{
		client:         srv.Client(),
		baseURL:        srv.URL,
		pinHex:         signer.PublicKeyHex(),
		localBaseline:  []string{"automation"},
		alwaysExcluded: reportedSelfExclusion("DSSE-Steer.exe"),
		apply:          func(v []string) { applied.Store(v) },
	}
	if _, err := s.refreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	body, _ := cap.body.Load().(map[string]any)
	if body == nil {
		t.Fatal("no report")
	}
	got := toStrings(body["effective_app_signing_ids"])
	if want := []string{"dsse-steer.exe", "automation", "corpvpn.exe"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("reported %v, want %v", got, want)
	}
	if n, _ := body["server_app_signing_id_count"].(float64); int(n) != 1 {
		t.Errorf("server_app_signing_id_count = %v; the agent's own exclusion is not a server-issued one", n)
	}
	a, _ := applied.Load().([]string)
	for _, id := range a {
		if id == "dsse-steer.exe" {
			t.Errorf("the agent's own image was passed to apply (%v); the capture already holds it", a)
		}
	}
	if reportedSelfExclusion("  ") != nil {
		t.Error("an unreadable image must report nothing, not an empty id")
	}
}

// The service wires the capture's own image into the report, and the Edge's default known floor names it, so
// the Console classifies it as built-in rather than as an exclusion nobody configured.
func TestTheServiceReportsItsOwnImageAndTheEdgeKnowsIt(t *testing.T) {
	src, err := os.ReadFile("main_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "alwaysExcluded: reportedSelfExclusion(capCfg.selfImage)") {
		t.Error("the exclusion sync does not report the capture's own image")
	}
	edge, err := os.ReadFile("../../../cmd/dsse-edge/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(edge), `"steer-exclusion-known-floor", "a.out,limactl-*,dsse-steer.exe"`) {
		t.Error("the Edge's default known floor does not name dsse-steer.exe; the Console would flag it as unmanaged")
	}
}
