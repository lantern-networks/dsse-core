package updateplatform

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// The Edge refuses a direct fetch of release bytes (they are served inside the tunnel, and the agent brings them).
// Before the agent has, the updater says that, rather than only "HTTP 401" (2026-12-09 lab).
func TestAPackageTheAgentHasNotBroughtYetIsSaidSo(t *testing.T) {
	restore := SetDataRootForTest(t.TempDir())
	defer restore()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"a verified device transport identity is required: this edge serves release bytes inside the tunnel, and the agent couriers them to the updater"}`, http.StatusUnauthorized)
	}))
	defer srv.Close()
	m := agentupdate.Manifest{Version: "0.5.2+20261209010619", ArtifactURL: srv.URL + "/steer/agent-update-artifact",
		ArtifactSize: 10, ArtifactSHA256: strings.Repeat("a", 64)}
	_, err := Stage(context.Background(), srv.Client(), m)
	if err == nil || !strings.Contains(err.Error(), "has not been brought to this Mac yet") || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("the refusal of a direct fetch was not said for what it is: %v", err)
	}
}

// A download address an administrator serves is not brought by the courier, so its 401 is its own refusal and is
// shown as such: "not yet" there would have the administrator wait for something that will not come (0.5.1 17th
// review).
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
	if err == nil || strings.Contains(err.Error(), "has not been brought") || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("another server's 401 was not shown as that server's refusal: %v", err)
	}
}
