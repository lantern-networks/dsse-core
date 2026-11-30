package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Measured 2026-11-18 on three regions: with 102,000 destinations the bundle passed what an Edge reads, and
// every pull was refused as a bundle nobody had signed.
func TestABundleLargerThanAnEdgeReadsIsCalledThat(t *testing.T) {
	previous := configBundleReadLimit
	configBundleReadLimit = 4 << 10
	t.Cleanup(func() { configBundleReadLimit = previous })

	padding := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"generation": 1, "epoch": "e", "padding": padding})
	}))
	defer server.Close()
	// requireSigned with a pinned key is the deployed shape, and the shape that produced the wrong message.
	source := configBundleSource{tenantID: "tenant_lab_001", url: server.URL, client: server.Client(),
		verifyPubKeyHex: strings.Repeat("ab", 32), requireSigned: true}

	padding = strings.Repeat("x", 8<<10)
	_, err := source.fetch(context.Background())
	if err == nil {
		t.Fatal("a bundle larger than the Edge reads was applied")
	}
	if !strings.Contains(err.Error(), "larger than") || strings.Contains(err.Error(), "UNSIGNED") {
		t.Fatalf("a bundle cut short was reported as: %v", err)
	}

	// One within what it reads, and not signed, is still refused for what it is.
	padding = ""
	if _, err := source.fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "UNSIGNED") {
		t.Fatalf("an unsigned bundle of ordinary size was reported as: %v", err)
	}
}

// Found in the third review: a body that stopped arriving left a partial one to be judged, and that was
// reported as unsigned too.
func TestABundleThatStoppedArrivingIsCalledThat(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "5000")
		_, _ = w.Write([]byte(`{"generation":1,`))
	}))
	defer server.Close()
	source := configBundleSource{tenantID: "tenant_lab_001", url: server.URL, client: server.Client(),
		verifyPubKeyHex: strings.Repeat("ab", 32), requireSigned: true}
	_, err := source.fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "stopped arriving") || strings.Contains(err.Error(), "UNSIGNED") {
		t.Fatalf("a bundle that stopped arriving was reported as: %v", err)
	}
}
