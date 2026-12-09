package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/inspectioncrl"
)

// An organization that brought its own root lets that root's revocation list lapse. Its own lists stop being
// signed; every other organization's go on being signed and saved, on the same timer.
func TestOneOrganizationsLapsedRootListStopsOnlyThatOrganization(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	now := start
	saves := 0
	a := newTenantInterceptionAuthority(nil, func([]byte) error { saves++; return nil }, func() time.Time { return now })
	bring := func(tenant string, rootListLife time.Duration) {
		root, rootKey := interceptionTestCA(t, tenant+" Root", nil, nil, start)
		issuing, key := interceptionTestCA(t, tenant+" Issuing", root, rootKey, start)
		template := *issuing
		points, err := inspectioncrl.URLs([]string{"http://192.0.2.1:80"}, tenant, root)
		if err != nil {
			t.Fatal(err)
		}
		template.CRLDistributionPoints = points
		der, err := x509.CreateCertificate(rand.Reader, &template, root, &key.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		if issuing, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		list, err := inspectioncrl.Sign(root, rootKey, big.NewInt(1), nil, start, rootListLife)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = a.Import(tenant, certPEMForTest(root), certPEMForTest(issuing), ecKeyPEMForTest(t, key), list); err != nil {
			t.Fatal(err)
		}
	}
	// "tenant_a…" sorts first and "tenant_z…" last, so the healthy organizations stand on both sides of the one
	// that fails: signed before it (and once thrown away) and after it (and once never reached).
	bring("tenant_a_healthy", 24*time.Hour)
	bring("tenant_m_lapsing", time.Hour)
	bring("tenant_z_healthy", 24*time.Hour)
	nextUpdate := func(tenant string) time.Time {
		t.Helper()
		a.mu.Lock()
		defer a.mu.Unlock()
		// what is COMMITTED, which is what Edges are served and what issuance checks
		row := restoreAuthoritySnapshot(a.snapshot, interceptionAuthorityRowKey)[tenant]
		if row == nil || len(row.IssuingCRL) == 0 {
			t.Fatalf("%s has no committed issuing list", tenant)
		}
		list, err := x509.ParseRevocationList(row.IssuingCRL)
		if err != nil {
			t.Fatal(err)
		}
		return list.NextUpdate
	}
	if err := a.refreshIssuingCRLs(context.Background()); err != nil {
		t.Fatalf("while every list is in date: %v", err)
	}

	// An hour and a minute on: the lapsing organization's root list has ended. The timer fires as it does, every
	// 30 seconds, for seven minutes — longer than an issuing list lives.
	now = start.Add(time.Hour + time.Minute)
	var last error
	for i := 0; i < 14; i++ {
		last = a.refreshIssuingCRLs(context.Background())
		now = now.Add(30 * time.Second)
	}
	if last == nil || !strings.Contains(last.Error(), `"tenant_m_lapsing"`) {
		t.Fatalf("the refresh does not name the organization whose list lapsed: %v", last)
	}
	if strings.Contains(last.Error(), "healthy") {
		t.Fatalf("the refresh blames a healthy organization: %v", last)
	}
	for _, tenant := range []string{"tenant_a_healthy", "tenant_z_healthy"} {
		if end := nextUpdate(tenant); !end.After(now) {
			t.Fatalf("%s's committed issuing list ended at %s (now %s): another organization's lapsed list stopped its refresh",
				tenant, end.Format(time.RFC3339), now.Format(time.RFC3339))
		}
	}
	// Nothing expired was accepted for the organization that lapsed: its list is the one from before, ended.
	if end := nextUpdate("tenant_m_lapsing"); end.After(start.Add(time.Hour + time.Minute)) {
		t.Fatalf("a list was signed for the lapsed organization under a root list that had ended (next update %s)", end)
	}
	if saves == 0 {
		t.Fatal("nothing was saved")
	}
}
