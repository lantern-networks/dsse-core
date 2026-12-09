package main

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/deviceca"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// 2026-12-06, a lab walked 75 days on: on a door that admits every registered organization, the recovery path was
// bound to the node's own tenant, so every device of another organization was refused as cross-tenant — 15 days
// past expiry, well inside the window — and stayed fail-closed until it was installed again. On such a door the
// recovery binds to the enrolled record instead: the certificate must chain to the organization the ledger names.
func TestADeviceOfAnyOrganizationRecoversOnADoorThatServesThemAll(t *testing.T) {
	caA, keyA, _ := graceTestCA(t)
	caB, keyB, _ := graceTestCA(t)
	reg := graceTenantRegistry(t, caA, caB)
	ledger := enrolledinventory.NewLedger()
	now := time.Now()
	for identity, tenant := range map[string]string{"laptop-of-a": "tenant-a", "laptop-of-b": "tenant-b"} {
		if _, err := ledger.Enroll(identity, tenant, "seeded", now.UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	cfg := enrollRenewGraceConfig{Ledger: ledger, Window: 30 * 24 * time.Hour, TenantRegistry: reg,
		Tenant: recoveryExpectedTenant(reg, true, "tenant_default")}
	if cfg.Tenant != "" {
		t.Fatalf("a door that serves every organization bound recovery to %q", cfg.Tenant)
	}
	expired := func(ca *x509.Certificate, key *ecdsa.PrivateKey, cn string) *x509.Certificate {
		return graceTestDeviceCert(t, ca, key, cn, now.Add(-75*24*time.Hour), now.Add(-15*24*time.Hour))
	}
	for _, tc := range []struct {
		cert *x509.Certificate
		want string
	}{
		{expired(caA, keyA, "laptop-of-a"), "laptop-of-a"},
		{expired(caB, keyB, "laptop-of-b"), "laptop-of-b"},
	} {
		got, err := verifyRecoveringClient(tc.cert, nil, reg.Pool, cfg, now)
		if err != nil || got != tc.want {
			t.Fatalf("%s could not recover on a door that serves its organization: %q %v", tc.want, got, err)
		}
	}
	// And one organization's certificate still cannot bring back another's identity.
	if _, err := verifyRecoveringClient(expired(caB, keyB, "laptop-of-a"), nil, reg.Pool, cfg, now); err == nil ||
		!strings.Contains(err.Error(), "cross-tenant") {
		t.Fatalf("tenant-b's certificate recovered tenant-a's identity: %v", err)
	}
}

func TestADoorBoundToOneOrganizationStillBindsRecoveryToIt(t *testing.T) {
	caA, _, _ := graceTestCA(t)
	caB, _, _ := graceTestCA(t)
	reg := graceTenantRegistry(t, caA, caB)
	if got := recoveryExpectedTenant(reg, false, "tenant-a"); got != "tenant-a" {
		t.Fatalf("a single-organization door bound recovery to %q", got)
	}
	if got := recoveryExpectedTenant(nil, false, "tenant-a"); got != "" {
		t.Fatalf("a node with no registry bound recovery to %q", got)
	}
}

// 2026-12-06 evening, the same lab shape again, no clock moved: two devices of "Example Customer" were stopped until
// their 10-minute certificates ran out and started again — and were refused on the agent door as "cross-tenant
// (… != tenant_default)", after the morning's fix. That fix asked the (T) listener's -transport-multi-tenant-admission
// flag, which no generated deployment sets, while the devices recover through the agent door, which admits every
// registered organization with no flag at all. This drives the path main wires — enableRenewalRecoveryOnMainPort —
// with the node's own tenant passed in, the shape that failed.
func TestTheAgentDoorsRecoveryTakesTheAgentDoorsRule(t *testing.T) {
	caA, keyA, _ := graceTestCA(t)
	caB, keyB, _ := graceTestCA(t)
	reg := graceTenantRegistry(t, caA, caB)
	ledger := enrolledinventory.NewLedger()
	now := time.Now()
	for identity, tenant := range map[string]string{"laptop-of-a": "tenant-a", "laptop-of-b": "tenant-b"} {
		if _, err := ledger.Enroll(identity, tenant, "seeded", now.UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	previousRecovery, previousPool := renewalRecoveryMainPort.Load(), transportClientCAPool.Load()
	t.Cleanup(func() {
		renewalRecoveryMainPort.Store(previousRecovery)
		transportClientCAPool.Store(previousPool)
	})
	transportClientCAPool.Store(reg.Pool)
	cfg := enrollRenewGraceConfig{Ledger: ledger, Window: 30 * 24 * time.Hour, TenantRegistry: reg,
		Signer: deviceca.NewSigner(caA, keyA), Tenant: "tenant_default"}
	enableRenewalRecoveryOnMainPort("recovery.region-a.example.test", cfg, reg.Pool)
	door := renewalRecoveryMainPort.Load()
	if door == nil {
		t.Fatal("the recovery on the agent door was not enabled")
	}
	if got := recoveryOnTheAgentDoor(cfg); got.Tenant != "" || got.IssuesFor != "tenant_default" {
		t.Fatalf("the agent door's recovery pins %q and falls back to %q", got.Tenant, got.IssuesFor)
	}
	expired := func(ca *x509.Certificate, key *ecdsa.PrivateKey, cn string) tls.ConnectionState {
		return tls.ConnectionState{ServerName: "recovery.region-a.example.test",
			PeerCertificates: []*x509.Certificate{graceTestDeviceCert(t, ca, key, cn, now.Add(-2*time.Hour), now.Add(-time.Hour))}}
	}
	if err := door.verify(expired(caA, keyA, "laptop-of-a")); err != nil {
		t.Fatalf("a device of tenant-a could not recover on the agent door: %v", err)
	}
	if err := door.verify(expired(caB, keyB, "laptop-of-b")); err != nil {
		t.Fatalf("a device of tenant-b could not recover on the agent door: %v", err)
	}
	if err := door.verify(expired(caB, keyB, "laptop-of-a")); err == nil || !strings.Contains(err.Error(), "cross-tenant") {
		t.Fatalf("tenant-b's certificate recovered tenant-a's identity on the agent door: %v", err)
	}
}
