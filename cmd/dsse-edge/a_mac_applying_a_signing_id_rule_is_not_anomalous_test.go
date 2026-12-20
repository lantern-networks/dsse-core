package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	steerexclusion "github.com/lantern-networks/dsse-core/steerexclusion"
)

// A Mac applies a "signing-id:<id>" exclusion and reports the bare identifier it applied. The report was compared
// with the authored spelling only, so the rule an administrator wrote was filed as "not in the configuration" on
// every Mac that applied it, and each such Mac was counted as anomalous. On a Windows device a bare value is an
// image path, not a signing identifier, so there the two spellings are still different things.
func TestAMacApplyingASigningIDRuleIsNotCountedAsAnomalous(t *testing.T) {
	store := steerexclusion.NewStore()
	if _, err := store.Upsert(steerexclusion.Policy{TenantID: "t1", ScopeType: "tenant",
		ExcludedAppSigningIDs: []string{"signing-id: Com.Example.Remote ", "team-id:ADMIN1"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	observed := newObservedExclusionStore(0)
	handler := observedTestServer(t, store, observed)

	report := func(device, platform string, effective []string) observedExclusionEntry {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"platform": platform, "effective_app_signing_ids": effective,
			"server_app_signing_id_count": 2})
		cert := leafWithCN(t, device)
		req := httptest.NewRequest(http.MethodPost, "/steer/agent-policy/effective", bytes.NewReader(body))
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("report status = %d, body=%s", rec.Code, rec.Body)
		}
		for _, e := range observed.List("t1") {
			if e.DeviceIdentity == device {
				return e
			}
		}
		t.Fatalf("no report recorded for %s", device)
		return observedExclusionEntry{}
	}

	// What the Mac extension reports for the two rules: the signing identifier bare, the team id with its prefix.
	mac := report("mac-dev-1", "macos", []string{"com.example.remote", "team-id:ADMIN1"})
	if mac.anomalous() {
		t.Fatalf("a Mac applying exactly the authored rules was counted as anomalous: unmanaged=%v", mac.UnmanagedAppSigningIDs)
	}
	if !slices.Contains(mac.AdminAppSigningIDs, "com.example.remote") {
		t.Fatalf("the bare identifier a Mac applied for a signing-id rule is not filed as admin-authored: admin=%v", mac.AdminAppSigningIDs)
	}

	// Windows does not apply signing-id rules, and a bare value there is an image path: still not configured.
	win := report("win-dev-1", "windows", []string{"com.example.remote"})
	if !slices.Contains(win.UnmanagedAppSigningIDs, "com.example.remote") {
		t.Fatalf("on Windows a bare value was matched to a signing-id rule: unmanaged=%v admin=%v", win.UnmanagedAppSigningIDs, win.AdminAppSigningIDs)
	}

	// Something nobody configured is still flagged on a Mac. (A later report replaces the earlier one.)
	time.Sleep(2 * time.Millisecond)
	rogue := report("mac-dev-1", "macos", []string{"com.example.remote", "com.example.unknown"})
	if !slices.Equal(rogue.UnmanagedAppSigningIDs, []string{"com.example.unknown"}) {
		t.Fatalf("unmanaged on a Mac = %v, want only the identifier nobody configured", rogue.UnmanagedAppSigningIDs)
	}
}
