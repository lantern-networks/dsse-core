package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 2026-12-06 (E7, the 34.5 seconds of a lab day's upgrade): new per-Edge interception material is taken only once
// its leaf list has been published, because only the leading control plane can record one, and an issuer whose
// list is not recorded signs nothing. While no control plane leads, the issuer in force keeps signing.
func TestNewInterceptionMaterialIsTakenOnlyOnceItsListIsPublished(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"interception": []tenantInterceptionMaterial{{TenantID: "tenant_a"}},
			"generation": 7})
	}))
	defer server.Close()
	f := newTenantTransportMaterialFetcher(server.URL, "test-only", nil, func() []string { return nil })
	f.dataURL = func() string { return "" }
	var steps []string
	leaderless := true
	f.loadInterception = func(tenantInterceptionMaterial) error { steps = append(steps, "load"); return nil }
	f.publishInterceptionCRL = func(string) error { steps = append(steps, "republish"); return nil }
	f.publishCandidateCRL = func(tenantInterceptionMaterial) (func() error, error) {
		if leaderless {
			steps = append(steps, "publish-refused")
			return nil, errors.New("control plane rejected signed leaf CRL (HTTP 503)")
		}
		steps = append(steps, "publish")
		return func() error { steps = append(steps, "confirm"); return nil }, nil
	}
	// The node already signs for tenant_a under an issuer whose list it publishes.
	f.crlTenants = map[string]bool{"tenant_a": true}
	published := time.Now().Add(-time.Minute)
	f.crlPublishedAt = map[string]time.Time{"tenant_a": published}

	_, _ = f.FetchOnce()
	if strings.Join(steps, ",") != "publish-refused" {
		t.Fatalf("with no leader: %v — the issuer in force must not be replaced by one that cannot sign", steps)
	}
	if !f.crlTenants["tenant_a"] || !f.crlPublishedAt["tenant_a"].Equal(published) {
		t.Fatal("the issuer in force stopped being republished, so it would stop signing too")
	}
	if f.generation != 0 {
		t.Fatalf("the round that took nothing recorded generation %d, so the material would never be asked for again", f.generation)
	}

	steps, leaderless = nil, false
	_, _ = f.FetchOnce()
	if strings.Join(steps, ",") != "publish,load,confirm" {
		t.Fatalf("with a leader: %v, want the list published, then the issuer loaded, then confirmed", steps)
	}
	if !f.crlTenants["tenant_a"] || f.generation != 7 {
		t.Fatalf("the new issuer was not taken into the round: crl=%v generation=%d", f.crlTenants, f.generation)
	}
}
