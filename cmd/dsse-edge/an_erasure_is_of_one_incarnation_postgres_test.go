package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/model"
)

// tenantRegistryOnPostgresForTest is the organization registry this node authors, in PostgreSQL, importing from
// importFrom when it is named.
func tenantRegistryOnPostgresForTest(t *testing.T, ctx context.Context, importFrom string, tenants ...string) *postgresAdminTenantModelStore {
	t.Helper()
	db := stateRowTablesForTest(t)
	store, err := setupPostgresAdminTenantModelStore(ctx, postgresAdminAuthStore{DB: db}, filepath.Join("..", "..", "migrations"), true,
		model.PolicyBundle{TenantID: "tenant_lab_001", ID: "bundle_lab", Version: "v1"}, "", importFrom, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	clean := func() {
		for _, tenant := range tenants {
			_, _ = db.Exec(`DELETE FROM admin_tenant_models WHERE tenant_id = $1`, tenant)
			_, _ = db.Exec(`DELETE FROM admin_tenant_model_deletions WHERE tenant_id = $1`, tenant)
			_, _ = db.Exec(`DELETE FROM admin_tenant_model_purge_orders WHERE tenant_id = $1`, tenant)
		}
	}
	clean()
	t.Cleanup(clean)
	return store
}

// Eighteenth review of 2026-11-20, P1-1, on a real PostgreSQL, as the reviewer walked it: an organization deleted and
// erased; a claim taken after; the same deletion and erasure re-sent, the organization not made again. The re-sent
// deletion is of an organization the registry no longer holds, so it names no incarnation, and its erasure takes no
// claim. The organization made again is a new incarnation, and its deletion takes its claims and only its claims.
func TestAPurgeReSentAfterItCompletedTakesNoLaterClaimOnPostgres(t *testing.T) {
	ctx := context.Background()
	const tenant = "resent-deletion-org"
	store := tenantRegistryOnPostgresForTest(t, ctx, "", tenant)
	db := store.db
	claims := claimTableForTest(t, db)
	claims.lifetimes = store
	ledger := enrolledinventory.NewLedger()
	ledger.SetIdentityClaimer(claims)
	count := func(identity string) int {
		return countOf(t, db, `SELECT count(*) FROM enrolled_identity_claims WHERE tenant_id = $1 AND identity = $2`, tenant, identity)
	}
	deleteAndPurge := func() adminTenantPurgeResult {
		t.Helper()
		if err := store.Delete(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		deletions, err := store.DeletedTenantsChecked(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Ordered as the erasure route orders it, for the lifetime the deletion recorded.
		for _, d := range deletions {
			if d.TenantID == tenant {
				if err := store.OrderPurge(tenant, d.Incarnation, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
		}
		return purgeAdminTenantData(erasingTheRecordedDeletion(ctx, deletions, tenant), "test", tenant, db, nil, nil, ledger,
			nil, nil, "", nil, nil, adminTenantExtraStores{}, nil, time.Now())
	}

	made, err := store.Put(ctx, adminTenantModel{TenantID: tenant, Status: "active"}, time.Now().UTC())
	if err != nil || made.Incarnation == "" {
		t.Fatalf("the organization made has no incarnation: %+v %v", made, err)
	}
	if ok, _, err := claims.ClaimIdentity(ctx, tenant, "first-device", "", 0); !ok || err != nil {
		t.Fatalf("the premise: %v %v", ok, err)
	}
	if first := deleteAndPurge(); !first.Complete || count("first-device") != 0 {
		t.Fatalf("the first deletion and erasure: complete=%v failures=%v left=%d", first.Complete, first.Failures, count("first-device"))
	}
	// After the erasure completed, the organization not made again: its deletion is still recorded (nineteenth review
	// of 2026-11-20), so an issuer that reads the registry takes no claim in it; an issuer that holds no registry takes
	// one of no incarnation.
	if ok, _, err := claims.ClaimIdentity(ctx, tenant, "refused-device", "", 0); ok || err == nil {
		t.Fatalf("a claim was taken in an erased organization: %v %v", ok, err)
	}
	unregistered := postgresEnrolledIdentityClaims{db: db, nodeID: "an-issuer-of-no-registry"}
	if ok, _, err := unregistered.ClaimIdentity(ctx, tenant, "later-device", "", 0); !ok || err != nil {
		t.Fatalf("the premise: a claim after the erasure: %v %v", ok, err)
	}
	// The same deletion and erasure re-sent from the start.
	if again := deleteAndPurge(); !again.Complete || count("later-device") != 1 {
		t.Fatalf("the deletion and erasure re-sent took the later claim: complete=%v failures=%v left=%d",
			again.Complete, again.Failures, count("later-device"))
	}
	// Made again: another incarnation, whose deletion takes its own claims and not the earlier one.
	remade, err := store.Put(ctx, adminTenantModel{TenantID: tenant, Status: "active"}, time.Now().UTC())
	if err != nil || remade.Incarnation == "" || remade.Incarnation == made.Incarnation {
		t.Fatalf("the organization made again is not a new incarnation: %q then %q (%v)", made.Incarnation, remade.Incarnation, err)
	}
	if ok, _, err := claims.ClaimIdentity(ctx, tenant, "remade-device", "", 0); !ok || err != nil {
		t.Fatalf("the premise: %v %v", ok, err)
	}
	if third := deleteAndPurge(); !third.Complete || count("remade-device") != 0 || count("later-device") != 1 {
		t.Fatalf("the deletion of the organization made again: complete=%v remade=%d later=%d",
			third.Complete, count("remade-device"), count("later-device"))
	}
	// A deleted organization takes no claim.
	if err := store.Delete(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := claims.ClaimIdentity(ctx, tenant, "into-the-deleted", "", 0); ok || err == nil {
		t.Fatalf("a claim was taken in a deleted organization: %v %v", ok, err)
	}
}

// Eighteenth review of 2026-11-20, P2-6, on a real PostgreSQL: a claim written while an erasure counted read as
// nothing left, and then appeared. A claim holds its incarnation's row while it is written, and the erasure closes
// the row first: it waits for the claim, takes it, and every claim after it is refused.
func TestAClaimDuringAnErasureLandsBeforeItOrIsRefusedOnPostgres(t *testing.T) {
	ctx := context.Background()
	db := stateRowTablesForTest(t)
	claims := claimTableForTest(t, db)
	const tenant = "racing-org"
	claims.lifetimes = lifetimesForTest{tenant: {Incarnation: "first"}}
	// The incarnation's row stands already — a claim taken in it before — so only the claim's hold on it orders the two.
	if ok, _, err := claims.ClaimIdentity(ctx, tenant, "earlier", "", 0); !ok || err != nil {
		t.Fatalf("the premise: %v %v", ok, err)
	}
	// A claim — an offer at start, here — is being written, not yet committed.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := theIncarnationTakesClaims(ctx, tx, tenant, "first"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, enrolledIdentityClaimUpsert, tenant, "in-flight", 0, "offer (backfill)", "first"); err != nil {
		t.Fatal(err)
	}
	erased := make(chan error, 1)
	go func() { erased <- claims.ForgetTheClaimsOfAnIncarnation(ctx, tenant, "first") }()
	select {
	case err := <-erased:
		t.Fatalf("the erasure did not wait for the claim being written: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-erased; err != nil {
		t.Fatal(err)
	}
	if n, err := claims.ClaimsOfAnIncarnation(ctx, tenant, "first"); n != 0 || err != nil {
		t.Fatalf("the claim written during the erasure was left: %d %v", n, err)
	}
	if ok, _, err := claims.ClaimIdentity(ctx, tenant, "after", "", 0); ok || !errors.Is(err, errTheIncarnationIsClosed) {
		t.Fatalf("a claim after the erasure was taken in the erased incarnation: %v %v", ok, err)
	}
	if n, err := claims.BackfillClaims(ctx, []enrolledinventory.IdentityClaim{{TenantID: tenant, Identity: "offered-late"}}); n != 0 || err != nil {
		t.Fatalf("an offer after the erasure was written in the erased incarnation: %d %v", n, err)
	}
}

// Eighteenth review of 2026-11-20, P1-2, on a real PostgreSQL: the deletion carried from a file registry into
// PostgreSQL was identified by its time, and the fraction of a second changed on the way. An incarnation is a name,
// carried as it is — the organization's and the deletion's — and an organization the file never gave one is given one.
func TestAnIncarnationIsCarriedFromTheFileAsItIsOnPostgres(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	source := filepath.Join(dir, "tenant_models.json")
	created := "2026-11-01T00:00:00Z"
	snapshot := adminTenantModelSnapshot{
		Tenants: map[string]adminTenantModel{
			"carried-org": {TenantID: "carried-org", DisplayName: "carried-org", Status: "active", Incarnation: "from-the-file", CreatedAt: &created, UpdatedAt: &created},
			"unnamed-org": {TenantID: "unnamed-org", DisplayName: "unnamed-org", Status: "active", CreatedAt: &created, UpdatedAt: &created},
		},
		Deleted:             map[string]string{"carried-deleted-org": "2026-11-02T03:04:05.123456789Z"},
		DeletedIncarnations: map[string]string{"carried-deleted-org": "deleted-in-the-file"},
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store := tenantRegistryOnPostgresForTest(t, ctx, source, "carried-org", "unnamed-org", "carried-deleted-org")
	// The registry made above removed what an earlier run left; import again into the clean tables.
	if err := store.importFromFileSnapshot(ctx, source); err != nil {
		t.Fatal(err)
	}
	if l, err := store.OrganizationLifetime(ctx, "carried-org"); err != nil || l.Incarnation != "from-the-file" {
		t.Fatalf("the organization's incarnation was not carried as it was: %+v %v", l, err)
	}
	deletions, err := store.DeletedTenantsChecked(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range deletions {
		if d.TenantID == "carried-deleted-org" {
			found = d.Incarnation == "deleted-in-the-file"
		}
	}
	if !found {
		t.Fatalf("the deletion's incarnation was not carried as it was: %+v", deletions)
	}
	if l, err := store.OrganizationLifetime(ctx, "carried-deleted-org"); err != nil || !l.Deleted {
		t.Fatalf("the carried deletion is not a deletion: %+v %v", l, err)
	}
	// One the file never named is given one when the store is opened.
	if _, err := store.db.Exec(`UPDATE admin_tenant_models SET incarnation = NULL WHERE tenant_id = 'unnamed-org'`); err != nil {
		t.Fatal(err)
	}
	if _, err := setupPostgresAdminTenantModelStore(ctx, postgresAdminAuthStore{DB: store.db}, filepath.Join("..", "..", "migrations"), true,
		model.PolicyBundle{TenantID: "tenant_lab_001", ID: "bundle_lab", Version: "v1"}, "", "", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if l, err := store.OrganizationLifetime(ctx, "unnamed-org"); err != nil || l.Incarnation == "" {
		t.Fatalf("an organization with no incarnation was not given one: %+v %v", l, err)
	}
	// An administrator's request does not set it; the registry's own carried write does.
	kept, err := store.Put(ctx, adminTenantModel{TenantID: "carried-org", Status: "active", Incarnation: "from-a-request"}, time.Now().UTC())
	if err != nil || kept.Incarnation != "from-the-file" {
		t.Fatalf("a request set the incarnation: %+v %v", kept, err)
	}
	carried, err := store.Put(withTheIncarnationsCarried(ctx), adminTenantModel{TenantID: "carried-org", Status: "active", Incarnation: "the-authoritys"}, time.Now().UTC())
	if err != nil || carried.Incarnation != "the-authoritys" {
		t.Fatalf("the authoring registry's incarnation was not kept: %+v %v", carried, err)
	}
}

// The lifecycle design of 2026-11-20, on a real PostgreSQL: a deletion names the incarnation it deletes. Another
// incarnation — the organization made again under the id since — is refused and kept; the one named is deleted; the
// same deletion again changes nothing; and one of an organization this registry holds no record of names it.
func TestADeletionOfOneIncarnationOnPostgres(t *testing.T) {
	ctx := context.Background()
	const tenant, never = "named-deletion-org", "named-deletion-never-held"
	store := tenantRegistryOnPostgresForTest(t, ctx, "", tenant, never)
	made, err := store.Put(ctx, adminTenantModel{TenantID: tenant, Status: "active"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteTheIncarnation(ctx, tenant, "an-earlier-lifetime"); !errors.Is(err, errAnotherIncarnation) {
		t.Fatalf("a deletion of another incarnation was taken: %v", err)
	}
	if l, _ := store.OrganizationLifetime(ctx, tenant); l.Incarnation != made.Incarnation {
		t.Fatalf("a refused deletion changed the organization: %+v", l)
	}
	if err := store.DeleteTheIncarnation(ctx, tenant, made.Incarnation); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteTheIncarnation(ctx, tenant, made.Incarnation); err != nil {
		t.Fatalf("the same deletion again was refused: %v", err)
	}
	if err := store.DeleteTheIncarnation(ctx, tenant, "an-earlier-lifetime"); !errors.Is(err, errAnotherIncarnation) {
		t.Fatalf("a deletion naming another incarnation than the one deleted was taken: %v", err)
	}
	if err := store.DeleteTheIncarnation(ctx, never, "one-elsewhere"); err != nil {
		t.Fatal(err)
	}
	deletions, err := store.DeletedTenantsChecked(ctx)
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]string{}
	for _, d := range deletions {
		named[d.TenantID] = d.Incarnation
	}
	if named[tenant] != made.Incarnation || named[never] != "one-elsewhere" {
		t.Fatalf("the deletions do not name what they deleted: %v", named)
	}
}
