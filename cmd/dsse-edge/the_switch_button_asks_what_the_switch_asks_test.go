package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// 2026-12-05: the Console offered the switch because every device held the incoming root, and the switch refused
// because a Mac had not taken the organization's distribution in force. The readiness now asks that too.
func TestTheSwitchIsOfferedOnlyWhenDevicesHaveTakenTheDistributionInForce(t *testing.T) {
	now := time.Now()
	ready := func() interceptionAuthorityRotationReadiness {
		return measureInterceptionAuthorityRotationExcluding("org", "old", "new", []string{"mac", "win"},
			map[string][]string{"mac": {"new"}, "win": {"new"}}, nil)
	}
	out := ready()
	if !out.MayPromote {
		t.Fatal("the case does not start ready; the test would prove nothing")
	}
	requireTheDistributionInForce(&out, 42, map[string]observedExclusionEntry{
		"mac": {DeviceIdentity: "mac", AdoptedTrustSerial: 0, ReportedAt: now},
		"win": {DeviceIdentity: "win", AdoptedTrustSerial: 42, ReportedAt: now},
	}, now)
	if out.MayPromote || len(out.NotAdopted) != 1 || out.NotAdopted[0] != "mac" {
		t.Fatalf("a device that has not taken the distribution was not waited for: %+v", out)
	}

	out = ready()
	requireTheDistributionInForce(&out, 42, map[string]observedExclusionEntry{
		"mac": {DeviceIdentity: "mac", AdoptedTrustSerial: 42, ReportedAt: now.Add(-10 * time.Minute)},
		"win": {DeviceIdentity: "win", AdoptedTrustSerial: 42, ReportedAt: now},
	}, now)
	if out.MayPromote || len(out.NotAdopted) != 1 {
		t.Fatalf("a report older than the switch accepts was taken: %+v", out)
	}

	out = ready()
	requireTheDistributionInForce(&out, 42, map[string]observedExclusionEntry{
		"mac": {DeviceIdentity: "mac", AdoptedTrustSerial: 42, ReportedAt: now},
		"win": {DeviceIdentity: "win", AdoptedTrustSerial: 42, ReportedAt: now},
	}, now)
	if !out.MayPromote || len(out.NotAdopted) != 0 {
		t.Fatalf("devices that took the distribution were held back: %+v", out)
	}

	// No distribution served here: nothing to compare, and the measurement stands as it was.
	out = ready()
	requireTheDistributionInForce(&out, 0, nil, now)
	if !out.MayPromote {
		t.Fatal("an Edge that serves no distribution held the switch back")
	}
}

// The route asks it, of the distribution this Edge serves the organization.
func TestTheReadinessRouteAsksForTheDistributionItServes(t *testing.T) {
	previous := installTrustBundleFor
	t.Cleanup(func() { installTrustBundleFor = previous })
	payload, _ := json.Marshal(agentpolicy.TrustBundlePayload{TenantID: "org", Serial: 42})
	installTrustBundleFor = func(tenant string) (any, bool) {
		if tenant != "org" {
			return nil, false
		}
		return agentpolicy.Envelope{PayloadB64: base64.StdEncoding.EncodeToString(payload)}, true
	}
	if got := distributionSerialServedFor("org"); got != 42 {
		t.Fatalf("the serial served was read as %d", got)
	}
	if got := distributionSerialServedFor("other"); got != 0 {
		t.Fatalf("an organization served nothing was read as %d", got)
	}
	source, err := os.ReadFile("interception_authority_rotation_readiness.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(source), "requireTheDistributionInForce(&out, distributionSerialFor(config, tenant), latest, time.Now())") {
		t.Fatal("the readiness route no longer asks whether devices took the distribution it serves")
	}
}

// E8 of 2026-12-05: an Edge saw only the devices that reported to it, and no Edge said every device was ready. The
// control plane answers from every Edge's reports and its authority's roots.
func TestTheControlPlaneAnswersTheReadinessFromItsAuthority(t *testing.T) {
	// A control plane serves no distribution of its own here; another test's Edge may have left one registered.
	previous := installTrustBundleFor
	installTrustBundleFor = nil
	t.Cleanup(func() { installTrustBundleFor = previous })
	a, root, _, _, _, now, _ := crlRouteFixture(t)
	nextRootPEM, nextIssuingPEM, nextKeyPEM, nextCRL := stagedCRLAuthorityForTest(t, now)
	if _, err := a.Import("tenant_customer", nextRootPEM, nextIssuingPEM, nextKeyPEM, nextCRL); err != nil {
		t.Fatal(err)
	}
	next, _ := parseFirstCertificatePEM([]byte(nextRootPEM))
	current, incoming := interceptionRootsOfTheAuthority(a, "tenant_customer")
	if current != certFingerprint(root) || incoming != certFingerprint(next) {
		t.Fatalf("the authority's roots were read as %q, %q", current, incoming)
	}

	ledger := enrolledinventory.NewLedger()
	for _, id := range []string{"mac", "win"} {
		if _, err := ledger.Enroll(id, "tenant_customer", "", now.Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	reports := newObservedExclusionStore(10)
	for _, id := range []string{"mac", "win"} { // reported to two different Edges, gathered on the control plane
		if err := reports.Record(observedExclusionEntry{TenantID: "tenant_customer", DeviceIdentity: id, ReportedAt: time.Now(),
			PinnedInterceptionRootSHA256: []string{current, incoming}}); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	passThrough := func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }
	registerInterceptionAuthorityRotationRoute(mux, passThrough, serverConfig{TenantInterceptionAuthority: a,
		EnrolledLedger: ledger, ObservedExclusions: reports})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, requestWithAdminIdentity(httptest.NewRequest(http.MethodGet, "/admin/interception-authority-rotation", nil),
		adminIdentity{PrincipalID: "admin-1", TenantID: "tenant_customer", Roles: []string{"admin"}}))
	var got interceptionAuthorityRotationReadiness
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if !got.Rotating || !got.MayPromote || len(got.Holds) != 2 {
		t.Fatalf("the control plane did not see both devices ready: %+v", got)
	}
}
