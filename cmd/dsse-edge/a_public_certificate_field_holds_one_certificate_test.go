package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/inspectioncrl"
	"github.com/lantern-networks/dsse-core/logs"
)

// The root of an organization's inspection authority is handed out: to device configurations, to Edges, and to
// whoever downloads it to put on devices. An import verified the first certificate of each field and stored the
// whole text, so a file holding the certificate and its private key — how such files are often kept — had the
// key handed out with the root.
func TestAnAuthoritysPublicFieldsHoldOneCertificateAndNothingElse(t *testing.T) {
	now := time.Now().UTC()
	root, issuing, key, err := mintTenantInterceptionAuthority("tenant-a", "Brought", now)
	if err != nil {
		t.Fatal(err)
	}
	other, _, _, _ := mintTenantInterceptionAuthority("tenant-a", "Other", now)
	authority := newTenantInterceptionAuthority(nil, func([]byte) error { return nil }, nil)
	for name, fields := range map[string][2]string{
		"the root with a key after it":           {root + key, issuing},
		"the issuing certificate with its key":   {root, issuing + key},
		"the root with another certificate":      {root + other, issuing},
		"the root with text after it":            {root + "and some notes\n", issuing},
		"the issuing certificate, then the root": {root, issuing + root},
	} {
		if _, err := authority.Import("tenant-a", fields[0], fields[1], key); err == nil {
			t.Fatalf("%s: imported", name)
		}
		if authority.Has("tenant-a") {
			t.Fatalf("%s: refused, and kept all the same", name)
		}
	}
	// A key in a public field is named for what it is.
	if _, err := authority.Import("tenant-a", root+key, issuing, key); err == nil || !strings.Contains(err.Error(), "private key must never be put here") {
		t.Fatalf("the refusal does not say a key was put where a certificate goes: %v", err)
	}
	// Each alone is accepted, with whitespace around it, and what is kept is the certificate itself.
	row, err := authority.Import("tenant-a", "\n  "+root+"\n\n", issuing, key)
	if err != nil {
		t.Fatalf("one certificate in each field was refused: %v", err)
	}
	if strings.TrimSpace(row.RootPEM) != strings.TrimSpace(root) || strings.Count(row.RootPEM, "BEGIN") != 1 {
		t.Fatalf("what was kept is not the certificate: %q", row.RootPEM)
	}
}

// An authority stored before imports refused this is still in the store. Nothing but the certificate leaves it:
// not through the read a screen asks, not in what an Edge is handed, not in the root a download offers.
func TestNothingButTheCertificateLeavesAnAuthorityStoredWithMore(t *testing.T) {
	now := time.Now().UTC()
	tenant := testEvaluator().PolicyBundle.TenantID
	root, issuing, key, err := mintTenantInterceptionAuthority(tenant, "Old", now)
	if err != nil {
		t.Fatal(err)
	}
	nextRoot, nextIssuing, nextKey, _ := mintTenantInterceptionAuthority(tenant, "Next", now)
	// As it was stored: the root field holds the certificate and a private key.
	stored := []storedTenantInterceptionIssuer{{
		TenantID: tenant, RootPEM: root + key, IssuingCertPEM: issuing + key, IssuingKeyPEM: key, ImportedAt: now.Format(time.RFC3339),
		Incoming: &storedTenantInterceptionIssuer{TenantID: tenant, RootPEM: nextRoot + nextKey, IssuingCertPEM: nextIssuing, IssuingKeyPEM: nextKey, ImportedAt: now.Format(time.RFC3339)},
	}}
	seed, _ := json.Marshal(stored)
	authority := newTenantInterceptionAuthority(seed, func([]byte) error { return nil }, nil)

	row, ok := authority.Row(tenant)
	if !ok {
		t.Fatal("the stored authority was not read")
	}
	for name, public := range map[string]string{"root": row.RootPEM, "issuing certificate": row.IssuingCertPEM, "incoming root": row.Incoming.RootPEM} {
		if strings.Contains(public, "PRIVATE KEY") || strings.Count(public, "BEGIN CERTIFICATE") != 1 {
			t.Fatalf("the %s handed out is not one certificate alone", name)
		}
	}
	if strings.TrimSpace(row.RootPEM) != strings.TrimSpace(root) || strings.TrimSpace(row.Incoming.RootPEM) != strings.TrimSpace(nextRoot) {
		t.Fatal("the certificate handed out is not the one that was stored")
	}

	// What an Edge is handed to inspect with: its own short-lived certificate and key, and above them certificates
	// only — the authority in force, and the root that is being moved to.
	material, err := authority.IssueFor(tenant, "edge-1", time.Hour)
	if err != nil {
		t.Fatalf("an Edge is not handed material from the stored authority: %v", err)
	}
	for name, public := range map[string]string{"root": material.RootPEM, "chain": material.ChainPEM, "incoming root": material.IncomingRootPEM} {
		if strings.Contains(public, "PRIVATE KEY") {
			t.Fatalf("the %s handed to an Edge carries a private key stored beside a certificate", name)
		}
	}
	if strings.TrimSpace(material.IncomingRootPEM) != strings.TrimSpace(nextRoot) || strings.Count(material.ChainPEM, "BEGIN CERTIFICATE") != 2 {
		t.Fatal("the certificates handed to an Edge are not the ones that were stored")
	}

	// The read a screen asks, which the download is taken from.
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: "reader", TenantID: tenant, Roles: []string{"admin", "super_admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: "reader_token", TenantID: tenant, TokenHash: adminTokenHash(testTenantCABearer), Roles: []string{"admin", "super_admin"}, Scopes: []string{"*"}, CreatedByAdminPrincipalID: "reader", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Status: "active"})
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tenants := newOperatorAwareAdminTenantModelStore(testEvaluator().PolicyBundle, now, "", tenant)
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, AdminAuth: auth, OperatorTenantID: tenant, TenantModelStore: tenants, TenantInterceptionAuthority: authority})
	read := doTenantCARequest(t, handler, http.MethodGet, "/admin/tenant-interception-authority", nil)
	if read.Code != http.StatusOK {
		t.Fatalf("read: %d %s", read.Code, read.Body.String())
	}
	if strings.Contains(read.Body.String(), "PRIVATE KEY") {
		t.Fatal("the read a screen asks hands out a private key stored beside the incoming root")
	}
	var shown map[string]any
	_ = json.Unmarshal(read.Body.Bytes(), &shown)
	if strings.TrimSpace(shown["incoming_root_pem"].(string)) != strings.TrimSpace(nextRoot) {
		t.Fatal("the root offered for download is not the staged certificate alone")
	}
}

// The answer every operating Edge is given about an authority's revocation lists carries the issuer and its
// chain. Built from the stored text, an authority stored with its private key beside the certificate handed each
// Edge the organization's long-lived key — which the per-Edge delegation exists to keep off them.
func TestTheRevocationStatusAnEdgeIsGivenCarriesCertificatesOnly(t *testing.T) {
	const tenant = "tenant-legacy"
	now := time.Now().UTC()
	origins := []string{"http://crl.example.test"}
	rootPEM, issuingPEM, keyPEM, sealed, err := mintTenantInterceptionAuthorityPublishingAt(tenant, "Legacy", now, origins)
	if err != nil {
		t.Fatal(err)
	}
	authority := &tenantInterceptionAuthority{issuers: map[string]*storedTenantInterceptionIssuer{}, now: time.Now}
	if _, err := authority.ImportMadeHere(tenant, rootPEM, issuingPEM, keyPEM, sealed); err != nil {
		t.Fatal(err)
	}
	// As an earlier version stored a brought authority: the key in the public fields, beside the certificate.
	authority.issuers[tenant].RootPEM += keyPEM
	authority.issuers[tenant].IssuingCertPEM += keyPEM

	root, _ := parseFirstCertificatePEM([]byte(rootPEM))
	issuing, _ := parseFirstCertificatePEM([]byte(issuingPEM))
	for name, fp := range map[string]string{"root": inspectioncrl.Fingerprint(root), "issuing": inspectioncrl.Fingerprint(issuing)} {
		status, err := authority.crlStatus(context.Background(), tenant, fp)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for field, value := range map[string]string{"issuer": status.IssuerPEM, "chain": status.ChainPEM} {
			if strings.Contains(value, "PRIVATE KEY") {
				t.Fatalf("the %s list's %s, as handed to an Edge, carries a private key", name, field)
			}
			if value != "" && strings.Count(value, "BEGIN CERTIFICATE") != strings.Count(value, "BEGIN ") {
				t.Fatalf("the %s list's %s carries something that is not a certificate", name, field)
			}
		}
		if strings.TrimSpace(status.IssuerPEM) == "" {
			t.Fatalf("%s: no issuer in the answer", name)
		}
	}
}
