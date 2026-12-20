package updateplatform

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// The Edge serves release bytes only inside the tunnel, and the agent brings them. Before it has, the updater waits
// for the package: it does not make a direct request that the Edge refuses every time (0.5.2, H3).
func TestAPackageTheAgentHasNotBroughtYetIsWaitedFor(t *testing.T) {
	restore := SetDataRootForTest(t.TempDir())
	defer restore()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "a verified device transport identity is required", http.StatusUnauthorized)
	}))
	defer srv.Close()
	m := agentupdate.Manifest{Version: "0.5.2+20261209010619", ArtifactURL: srv.URL + "/steer/agent-update-artifact",
		ArtifactSize: 10, ArtifactSHA256: strings.Repeat("a", 64)}
	_, err := Stage(context.Background(), srv.Client(), m)
	if !errors.Is(err, ErrNotBroughtYet) {
		t.Fatalf("a package the agent has not brought was not waited for: %v", err)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the updater fetched the Edge's route directly %d time(s)", n)
	}
}

// A download address an administrator serves is not brought by the agent, so it is fetched, and its 401 is its own
// refusal and is shown as such: "not yet" there would have the administrator wait for something that will not come
// (0.5.1 17th review).
func TestAnotherServersRefusalIsNotCalledNotYet(t *testing.T) {
	restore := SetDataRootForTest(t.TempDir())
	defer restore()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "authorization required", http.StatusUnauthorized)
	}))
	defer srv.Close()
	m := agentupdate.Manifest{Version: "0.5.2+20261209010619", ArtifactURL: srv.URL + "/releases/dsse-agent-0.5.2.pkg",
		ArtifactSize: 10, ArtifactSHA256: strings.Repeat("a", 64)}
	_, err := Stage(context.Background(), srv.Client(), m)
	if err == nil || errors.Is(err, ErrNotBroughtYet) || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("another server's 401 was not shown as that server's refusal: %v", err)
	}
}
