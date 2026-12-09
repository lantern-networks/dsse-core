package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lantern-networks/dsse-core/steerexclusion"
)

// ★★★ A REPORTED FIELD WITH NO READER IS THE SAME SILENCE AS NO FIELD (2026-08-19).
//
// The report handler decodes into its own request struct and copies field by field, so adding a field to the
// STORED record changes nothing at all. That is how renewal_recovery_sni_sent went unread: Windows shipped it
// in 0.2.10, macOS shipped it the same day, the Edge stored a struct that had the field — and every device
// still read as silent, because the two structs never met. Measured live: mac-dev-1 held serial 53 carrying
// the name and reported nothing.
//
// This posts the device's own JSON and asserts it arrives, which is the only version of this check that can
// fail for the real reason. Add a case here whenever a field is added to the report.
func TestWhatTheDeviceReportsReachesTheStore(t *testing.T) {
	observed := newObservedExclusionStore(0)
	handler := observedTestServer(t, steerexclusion.NewStore(), observed)

	body, _ := json.Marshal(map[string]any{
		"platform":                  "macos",
		"effective_app_signing_ids": []string{"com.x"},
		"adopted_trust_serial":      53,
		"renewal_recovery_sni_sent": "Recovery.DSSE.Invalid",
		"renewal_recovery_target":   "Edge.DSSE.Invalid:8443",
		// What the root guard on a Mac counted (2026-12-01): a time in another zone is stored in UTC.
		"extension_unexpected_stops":        3,
		"extension_last_unexpected_stop_at": "2026-12-01T10:00:00.5+09:00",
	})
	cert := leafWithCN(t, "mac-dev-1")
	req := httptest.NewRequest(http.MethodPost, "/steer/agent-policy/effective", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("report rejected: HTTP %d %s", rec.Code, rec.Body.String())
	}

	entries := observed.List("t1")
	if len(entries) != 1 {
		t.Fatalf("the report did not reach the store at all: %+v", entries)
	}
	if entries[0].AdoptedTrustSerial != 53 {
		t.Fatalf("adopted_trust_serial did not survive the handler: %+v", entries[0])
	}
	if entries[0].RenewalRecoverySNISent != "recovery.dsse.invalid" {
		t.Fatalf("renewal_recovery_sni_sent did not survive the handler (%q) — the port-closing gate would "+
			"count this device as silent forever", entries[0].RenewalRecoverySNISent)
	}
	// ★ Added the day it was found missing (2026-08-20). The readiness rule required this field from
	// 2026-08-19 and the handler never read it, so every device counted as silent for ever and the fold's
	// measurement could not say "holds" about anybody — with the dedicated port already closed underneath it.
	if entries[0].ExtensionUnexpectedStops != 3 || entries[0].ExtensionLastUnexpectedStopAt != "2026-12-01T01:00:00Z" {
		t.Fatalf("the extension's unexpected stops did not survive the handler: %d %q",
			entries[0].ExtensionUnexpectedStops, entries[0].ExtensionLastUnexpectedStopAt)
	}
	if entries[0].RenewalRecoveryTarget != "edge.dsse.invalid:8443" {
		t.Fatalf("renewal_recovery_target did not survive the handler (%q) — the gate that asks where a device "+
			"would actually dial can never be satisfied", entries[0].RenewalRecoveryTarget)
	}
}

// A count a device reports is never below zero, and a time that does not parse is dropped, not stored as sent.
func TestAnExtensionStopCountIsSanitized(t *testing.T) {
	if got := normalizeReportedInstant("yesterday"); got != "" {
		t.Fatalf("an unparseable time was kept: %q", got)
	}
	if got := normalizeReportedInstant(" 2026-12-01T01:02:03Z "); got != "2026-12-01T01:02:03Z" {
		t.Fatalf("got %q", got)
	}
	observed := newObservedExclusionStore(0)
	handler := observedTestServer(t, steerexclusion.NewStore(), observed)
	body, _ := json.Marshal(map[string]any{"platform": "macos", "effective_app_signing_ids": []string{"com.x"},
		"extension_unexpected_stops": -7, "extension_last_unexpected_stop_at": "not a time"})
	cert := leafWithCN(t, "mac-dev-1")
	req := httptest.NewRequest(http.MethodPost, "/steer/agent-policy/effective", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	entries := observed.List("t1")
	if len(entries) != 1 || entries[0].ExtensionUnexpectedStops != 0 || entries[0].ExtensionLastUnexpectedStopAt != "" {
		t.Fatalf("HTTP %d, entries %+v", rec.Code, entries)
	}
}
