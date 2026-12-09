package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/inspectioncrl"
)

// 2026-12-06, decided on a lab day: an interception authority this deployment makes keeps its root's key, and the
// control plane signs the next issuing CA under the same root a year before the current one ends. Devices keep
// the root they hold for the root's whole life.

type keptRootLab struct {
	tenant    string
	origins   []string
	made      time.Time
	clock     time.Time
	authority *tenantInterceptionAuthority
	rows      *memoryPersister
	keys      *memoryPersister
	rootPEM   string
}

func newKeptRootLab(t *testing.T, keep bool) *keptRootLab {
	t.Helper()
	lab := &keptRootLab{tenant: "tenant_kept_root", origins: []string{"http://crl.example.test"},
		made: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC), rows: &memoryPersister{}, keys: &memoryPersister{}}
	lab.clock = lab.made
	now := func() time.Time { return lab.clock }
	lab.authority = newTenantInterceptionAuthorityWithReload(nil, lab.rows.Save, lab.rows.Load, now)
	lab.authority.rootKeys = newInterceptionRootKeys(lab.keys, now)
	minted, err := mintTenantInterceptionAuthorityKeepingRoot(lab.tenant, "Example Customer", lab.made, lab.origins)
	if err != nil {
		t.Fatal(err)
	}
	if keep {
		if err := lab.authority.rootKeys.Keep(lab.tenant, minted.RootPEM, minted.RootKeyPEM); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := lab.authority.ImportMadeHere(lab.tenant, minted.RootPEM, minted.IssuingPEM, minted.IssuingKeyPEM, minted.RootCRL); err != nil {
		t.Fatal(err)
	}
	lab.rootPEM = minted.RootPEM
	return lab
}

func (lab *keptRootLab) row(t *testing.T) storedTenantInterceptionIssuer {
	t.Helper()
	row, ok := lab.authority.Row(lab.tenant)
	if !ok {
		t.Fatal("the authority is gone")
	}
	return row
}

func TestTheRootOfAnAuthorityMadeHereLivesTenYearsAndItsKeyIsKeptOutsideTheRow(t *testing.T) {
	lab := newKeptRootLab(t, true)
	root, _ := parseFirstCertificatePEM([]byte(lab.rootPEM))
	if got := root.NotAfter.Sub(lab.made); got < 10*365*24*time.Hour-2*time.Minute {
		t.Fatalf("the root lives %s, want ten years", got)
	}
	key, held, err := lab.authority.rootKeys.KeyFor(lab.tenant, root)
	if err != nil || !held || !key.PublicKey.Equal(root.PublicKey) {
		t.Fatalf("the root's key is not kept: held=%t err=%v", held, err)
	}
	// Not in the row an earlier release rewrites: one private key there (the issuing CA's), none for the root.
	if n := bytes.Count(lab.rows.blob, []byte("PRIVATE KEY-----")); n != 2 {
		t.Fatalf("the authority's row holds %d private-key markers, want the issuing key's BEGIN and END only", n)
	}
	if !bytes.Contains(lab.keys.blob, []byte(interceptionRootSHA256(root))) {
		t.Fatal("the key store does not file the key under the root's fingerprint")
	}
}

func TestAYearBeforeTheIssuingCAEndsTheNextIsSignedUnderTheSameRoot(t *testing.T) {
	lab := newKeptRootLab(t, true)
	before := lab.row(t)
	oldIssuing, _ := parseFirstCertificatePEM([]byte(before.IssuingCertPEM))
	generation := lab.authority.Generation()

	// Not due: more than a year left.
	lab.clock = lab.made.Add(300 * 24 * time.Hour)
	if renewed, err := lab.authority.renewInterceptionIssuing(context.Background()); err != nil || len(renewed) != 0 {
		t.Fatalf("renewed %v (err %v) with more than a year left", renewed, err)
	}
	// Due.
	lab.clock = lab.made.Add(400 * 24 * time.Hour)
	renewed, err := lab.authority.renewInterceptionIssuing(context.Background())
	if err != nil || len(renewed) != 1 || renewed[0] != lab.tenant {
		t.Fatalf("renewed %v, err %v", renewed, err)
	}
	after := lab.row(t)
	if after.RootPEM != before.RootPEM {
		t.Fatal("the root changed; devices would have to be handed a new one")
	}
	root, _ := parseFirstCertificatePEM([]byte(after.RootPEM))
	issuing, _ := parseFirstCertificatePEM([]byte(after.IssuingCertPEM))
	if err := issuing.CheckSignatureFrom(root); err != nil {
		t.Fatalf("the new issuing CA does not chain to the root devices hold: %v", err)
	}
	if issuing.SerialNumber.Cmp(oldIssuing.SerialNumber) == 0 || !issuing.NotAfter.After(oldIssuing.NotAfter) {
		t.Fatal("the issuing CA was not replaced by a later one")
	}
	if want := lab.clock.Add(tenantInterceptionIssuingValidity); issuing.NotAfter.Sub(want).Abs() > time.Minute {
		t.Fatalf("the new issuing CA ends %s, want two years from now (%s)", issuing.NotAfter, want)
	}
	if issuing.Subject.CommonName != oldIssuing.Subject.CommonName || !issuing.IsCA || issuing.MaxPathLen != 1 {
		t.Fatalf("the new issuing CA is not the same kind of thing: %q ca=%t pathlen=%d", issuing.Subject.CommonName, issuing.IsCA, issuing.MaxPathLen)
	}
	want, _ := inspectioncrl.URLs(lab.origins, lab.tenant, root)
	if len(issuing.CRLDistributionPoints) != 1 || issuing.CRLDistributionPoints[0] != want[0] {
		t.Fatalf("the new issuing CA names %v, want %v", issuing.CRLDistributionPoints, want)
	}
	// The root's list covers the new CA, is newer, and is the shape an earlier release accepts.
	list, err := inspectioncrl.ParseAndValidateSealed(after.RootCRL, root, lab.clock)
	if err != nil {
		t.Fatalf("the root's new list is not accepted on the terms an earlier release reads it by: %v", err)
	}
	if list.Number.Int64() != 2 || !list.NextUpdate.Equal(issuing.NotAfter) {
		t.Fatalf("the root's list is number %v ending %s", list.Number, list.NextUpdate)
	}
	if lab.authority.Generation() == generation {
		t.Fatal("the authority's generation did not move, so no Edge would fetch material under the new CA")
	}
	// What an Edge is handed now chains to the same root through the new CA.
	material, err := lab.authority.IssueFor(lab.tenant, "edge-a", 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(material.ChainPEM, strings.TrimSpace(after.IssuingCertPEM)) {
		t.Fatal("the material handed to an Edge does not carry the new issuing CA")
	}
	// And the next look does nothing: the new CA has two years.
	if again, err := lab.authority.renewInterceptionIssuing(context.Background()); err != nil || len(again) != 0 {
		t.Fatalf("renewed again: %v %v", again, err)
	}
}

func TestAnAuthorityWhoseRootKeyIsNotHeldIsNotRenewed(t *testing.T) {
	lab := newKeptRootLab(t, false) // made before keys were kept, or brought by the organization
	before := lab.row(t)
	lab.clock = lab.made.Add(700 * 24 * time.Hour)
	if renewed, err := lab.authority.renewInterceptionIssuing(context.Background()); err != nil || len(renewed) != 0 {
		t.Fatalf("renewed %v (err %v) without the root's key", renewed, err)
	}
	if lab.row(t).IssuingCertPEM != before.IssuingCertPEM {
		t.Fatal("the issuing CA changed without the root's key")
	}
	if renews, _ := lab.authority.issuingRenewal(lab.tenant, before); renews {
		t.Fatal("the read says this deployment renews an authority it cannot")
	}
}

func TestTheReplacedIssuingCAsListsAreServedUntilWhatWasSignedUnderItHasEnded(t *testing.T) {
	lab := newKeptRootLab(t, true)
	lab.clock = lab.made.Add(400 * 24 * time.Hour)
	// The leader keeps the lists fresh every thirty seconds; a jump of the clock is followed by one refresh.
	if err := lab.authority.refreshIssuingCRLs(context.Background()); err != nil {
		t.Fatal(err)
	}
	// An Edge holds material under the CA about to be replaced.
	material, err := lab.authority.IssueFor(lab.tenant, "edge-a", 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	perEdge, _ := parseFirstCertificatePEM([]byte(material.ChainPEM))
	if err := lab.authority.recordDelegation(context.Background(), lab.tenant, "edge-a", interceptionCertPEM(perEdge)); err != nil {
		t.Fatal(err)
	}
	oldIssuing, _ := parseFirstCertificatePEM([]byte(lab.row(t).IssuingCertPEM))
	if _, err := lab.authority.renewInterceptionIssuing(context.Background()); err != nil {
		t.Fatal(err)
	}
	if lab.row(t).PreviousIssuing == nil {
		t.Fatal("the replaced issuing CA was not kept for its lists")
	}
	if status, err := lab.authority.crlStatus(context.Background(), lab.tenant, inspectioncrl.Fingerprint(oldIssuing)); err != nil || len(status.DER) == 0 {
		t.Fatalf("the replaced issuing CA's list is not served after renewal: %v", err)
	}
	// Revoking the Edge's tier under the replaced CA still works, in that CA's list.
	if err := lab.authority.revokeDelegation(context.Background(), lab.tenant, inspectioncrl.Fingerprint(perEdge)); err != nil {
		t.Fatalf("the Edge's tier under the replaced CA cannot be revoked: %v", err)
	}
	status, err := lab.authority.crlStatus(context.Background(), lab.tenant, inspectioncrl.Fingerprint(oldIssuing))
	if err != nil {
		t.Fatal(err)
	}
	list, _ := x509.ParseRevocationList(status.DER)
	if len(list.RevokedCertificateEntries) != 1 || list.RevokedCertificateEntries[0].SerialNumber.Cmp(perEdge.SerialNumber) != 0 {
		t.Fatal("the replaced CA's list does not name the revoked tier")
	}
	// Kept fresh while it is served…
	lab.clock = lab.clock.Add(time.Hour)
	if err := lab.authority.refreshIssuingCRLs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := lab.authority.crlStatus(context.Background(), lab.tenant, inspectioncrl.Fingerprint(oldIssuing)); err != nil {
		t.Fatalf("the replaced CA's list went stale while it is still served: %v", err)
	}
	// …and let go of once what was signed under it has ended.
	lab.clock = perEdge.NotAfter.Add(time.Minute)
	if err := lab.authority.refreshIssuingCRLs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if lab.row(t).PreviousIssuing != nil {
		t.Fatal("the replaced CA is still kept after everything signed under it has ended")
	}
}

func TestTheRootKeysOfAnErasedOrganizationGoWithIt(t *testing.T) {
	lab := newKeptRootLab(t, true)
	if n, _ := lab.authority.rootKeys.Count(lab.tenant); n != 1 {
		t.Fatalf("%d keys kept, want 1", n)
	}
	if n, err := lab.authority.rootKeys.LetGo(lab.tenant); err != nil || n != 1 {
		t.Fatalf("let go of %d (err %v)", n, err)
	}
	if bytes.Contains(lab.keys.blob, []byte("PRIVATE KEY")) {
		t.Fatal("the key is still in the store")
	}
}

func TestMakingAnAuthorityKeepsItsRootKeyFirstAndMakesNoneWithoutIt(t *testing.T) {
	const tenant = "tenant_route"
	rows := &memoryPersister{}
	authority := newTenantInterceptionAuthorityWithReload(nil, rows.Save, rows.Load, time.Now)
	keys := &memoryPersister{}
	authority.rootKeys = newInterceptionRootKeys(keys, time.Now)
	mux := http.NewServeMux()
	pass := func(_ string, next http.HandlerFunc) http.HandlerFunc { return next }
	registerTenantInterceptionAuthorityAdminRoute(mux, pass, authority, nil, "", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/tenant-interception-authority",
		strings.NewReader(`{"tenant_id":"`+tenant+`"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("making an authority: %d %s", rec.Code, rec.Body.String())
	}
	row, ok := authority.Row(tenant)
	if !ok {
		t.Fatal("no authority")
	}
	root, _ := parseFirstCertificatePEM([]byte(row.RootPEM))
	if _, held, err := authority.rootKeys.KeyFor(tenant, root); err != nil || !held {
		t.Fatalf("the made authority's root key is not kept: %v", err)
	}

	// A store that will not keep the key: no authority is made.
	broken := newTenantInterceptionAuthorityWithReload(nil, (&memoryPersister{}).Save, nil, time.Now)
	broken.rootKeys = newInterceptionRootKeys(failingPersister{}, time.Now)
	mux2 := http.NewServeMux()
	registerTenantInterceptionAuthorityAdminRoute(mux2, pass, broken, nil, "", nil)
	rec = httptest.NewRecorder()
	mux2.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/tenant-interception-authority",
		strings.NewReader(`{"tenant_id":"`+tenant+`"}`)))
	if rec.Code == http.StatusOK {
		t.Fatal("an authority was made whose root key could not be kept")
	}
	if broken.Has(tenant) {
		t.Fatal("the authority exists although its key was not kept")
	}
}

type failingPersister struct{}

func (failingPersister) Load() ([]byte, error) { return nil, nil }
func (failingPersister) Save([]byte) error     { return errFailingPersister }

var errFailingPersister = &persisterError{"the store refused the write"}

type persisterError struct{ s string }

func (e *persisterError) Error() string { return e.s }

func TestTheRootKeysLiveBesideTheAuthoritiesAndImportNothing(t *testing.T) {
	for in, want := range map[string]string{
		"":                                 "",
		"postgres":                         "postgres",
		"postgres+import:/cp-state/i.json": "postgres",
		"/var/lib/dsse/interception.json":  "/var/lib/dsse/interception.json.root-keys",
	} {
		if got := interceptionRootKeyStoreValue(in); got != want {
			t.Fatalf("authorities at %q: root keys at %q, want %q", in, got, want)
		}
	}
}

func TestAnEndingThatTheDeploymentShouldHaveRenewedSaysSo(t *testing.T) {
	lab := newKeptRootLab(t, true)
	at := lab.made.Add(tenantInterceptionIssuingValidity - 10*24*time.Hour) // renewal kept failing
	var said []string
	reportInspectionAuthoritiesEnding(lab.authority, at, func(format string, args ...any) {
		said = append(said, fmt.Sprintf(format, args...))
	})
	if len(said) != 1 || !strings.Contains(said[0], "has NOT managed to") {
		t.Fatalf("the notice of an authority this deployment renews: %q", said)
	}
	keyless := newKeptRootLab(t, false)
	said = nil
	reportInspectionAuthoritiesEnding(keyless.authority, at, func(format string, args ...any) {
		said = append(said, fmt.Sprintf(format, args...))
	})
	if len(said) != 1 || strings.Contains(said[0], "has NOT managed to") || !strings.Contains(said[0], "Make or load the next authority") {
		t.Fatalf("the notice of an authority whose root key is not held: %q", said)
	}
}

// An administrator may bring the renewal forward (-interception-issuing-renew-before); a lab does, to see one happen
// without walking a year. Bounded so it neither leaves no time to try again nor signs a new CA at every look.
func TestTheRenewalCanBeBroughtForwardWithinBounds(t *testing.T) {
	lab := newKeptRootLab(t, true)
	for _, bad := range []time.Duration{0, 59 * time.Minute, tenantInterceptionIssuingValidity, 3 * tenantInterceptionIssuingValidity} {
		if err := lab.authority.setIssuingRenewBefore(bad); err == nil {
			t.Fatalf("%s was accepted", bad)
		}
	}
	if err := lab.authority.setIssuingRenewBefore(tenantInterceptionIssuingValidity - time.Hour); err != nil {
		t.Fatal(err)
	}
	lab.clock = lab.made.Add(2 * time.Hour)
	if err := lab.authority.refreshIssuingCRLs(context.Background()); err != nil {
		t.Fatal(err)
	}
	renewed, err := lab.authority.renewInterceptionIssuing(context.Background())
	if err != nil || len(renewed) != 1 {
		t.Fatalf("brought forward, nothing was renewed two hours in: %v %v", renewed, err)
	}
	if renews, on := lab.authority.issuingRenewal(lab.tenant, lab.row(t)); !renews || !on.After(lab.clock) {
		t.Fatalf("the read says renews=%t on %s", renews, on)
	}
}
