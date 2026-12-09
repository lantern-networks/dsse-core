package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The 2026-12-08 lab: an upgrade replaced the update pin on two of three machines and nothing could ask a node
// what it pinned, so -verify passed. The control plane's own release listing now names the keys THIS process
// checks releases against — the ones it was started with, not a copy of some other node's file.
func TestTheReleaseListingNamesTheUpdateKeysThisProcessPins(t *testing.T) {
	signer := updateSigner(t)
	pinned := pinnedKey(t, signer)
	keys := []string{" " + strings.ToUpper(pinned) + " ", pinned, ""}
	mux := http.NewServeMux()
	gate := func(_ string, next http.HandlerFunc) http.HandlerFunc { return next }
	registerAgentUpdatePublishRoutes(mux, gate, newPublishedAgentUpdateStore(), keys, false, nil, testEvaluator(), "",
		nil, nil, nil, "operator")
	req := httptest.NewRequest(http.MethodGet, "/admin/agent-updates", nil)
	req = req.WithContext(context.WithValue(req.Context(), adminIdentityContextKey{},
		adminIdentity{TenantID: "operator", AuthMethod: "admin_api_token", Roles: []string{"admin"}, Scopes: []string{"admin.agents.read"}}))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("the release listing was refused: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Pinned *[]string `json:"pinned_update_keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Pinned == nil {
		t.Fatalf("the listing does not say which update key this process pins: %s", rec.Body.String())
	}
	if got := *body.Pinned; len(got) != 1 || got[0] != strings.ToLower(pinned) {
		t.Fatalf("pinned keys = %v, want exactly [%s]", got, strings.ToLower(pinned))
	}

	// A process that pins nothing says so with an empty list, which is an answer; a missing field is not.
	mux = http.NewServeMux()
	registerAgentUpdatePublishRoutes(mux, gate, newPublishedAgentUpdateStore(), nil, false, nil, testEvaluator(), "",
		nil, nil, nil, "operator")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"pinned_update_keys":[]`) {
		t.Fatalf("a process that pins nothing did not say so: %d %s", rec.Code, rec.Body.String())
	}
}
