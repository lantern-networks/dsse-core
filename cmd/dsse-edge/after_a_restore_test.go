package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/delegatedgrant"
	"github.com/lantern-networks/dsse-core/grantstore"
	migrationstore "github.com/lantern-networks/dsse-core/migrations"
	"github.com/lantern-networks/dsse-core/model"
)

// A restored database is the deployment as it stood at the backup. What was revoked or spent since comes back
// with it; these tests put such state in a real PostgreSQL, record a restore, and check what the control plane
// closes before it serves.

func restoredDatabaseForTest(t *testing.T) *sql.DB {
	t.Helper()
	db := reviewAuthSitePostgresDB(t)
	ctx := context.Background()
	for _, stmt := range postgresAdminAuthSchemaSQL() {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	all, err := migrationstore.LoadDir("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	selected, err := migrationstore.SelectVersions(all, postgresMigrationLocalCredentials, "048", "049", postgresMigrationCredentialWriterProtocol,
		postgresMigrationAdminSites, postgresMigrationEnrolmentTokens, postgresMigrationEnrolmentTokenIssuerLabel, postgresMigrationEnrolmentTokenGroupID, postgresMigrationDeploymentRestores, postgresMigrationDeploymentBackup)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrationstore.Apply(ctx, db, selected); err != nil {
		t.Fatal(err)
	}
	return db
}

func seedWhatABackupBringsBack(t *testing.T, db *sql.DB, now time.Time) {
	t.Helper()
	ctx := context.Background()
	s := postgresAdminAuthStore{DB: db}
	p := adminPrincipal{ID: "admin-1", TenantID: "tenant_a", Subject: "a@example.test", Email: "a@example.test", IDPID: "first_party", Status: "active", CreatedAt: now.Format(time.RFC3339)}
	if err := s.PersistPrincipal(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateAPITokenForTenant(ctx, adminAPITokenCreateRequest{Name: "operator", Roles: []string{"auditor"}}, "tenant_a", p.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := s.PersistSession(ctx, adminSession{ID: "session-1", TenantID: "tenant_a", AdminPrincipalID: p.ID, Status: "active",
		CreatedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), LastActiveAt: now.Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO enrolment_tokens (id, token_hash, tenant_id, issued_by, issued_at, expires_at) VALUES ('unspent', 'h1', 'tenant_a', 'admin-1', now() - interval '1 hour', now() + interval '1 day')`,
		`INSERT INTO enrolment_tokens (id, token_hash, tenant_id, issued_by, issued_at, expires_at, used_at, used_by) VALUES ('spent', 'h2', 'tenant_a', 'admin-1', now() - interval '1 hour', now() + interval '1 day', now(), 'device-1')`,
		`INSERT INTO admin_sites (tenant_id, site_id, bootstrap_secret_hash, created_at, updated_at) VALUES ('tenant_a', 'site-1', 'secret-hash', now(), now())`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		`SET LOCAL dsse.credential_write_protocol = '1'`,
		`INSERT INTO admin_local_credentials (email, principal_id, tenant_id, status, totp_secret, totp_enrolled, recovery_code_hashes, activation_token_hash, last_totp_counter)
		 VALUES ('a@example.test', 'admin-1', 'tenant_a', 'active', 'secret', true, '["r1","r2"]', 'invite-hash', 5)`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func recordARestoreForTest(t *testing.T, db *sql.DB, id string, takenAt time.Time) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO deployment_restores (restore_id, backup_taken_at) VALUES ($1, $2)`, id, takenAt); err != nil {
		t.Fatal(err)
	}
}

func TestTheFirstStageOfARestoreClosesWhatTheBackupBroughtBack(t *testing.T) {
	db := restoredDatabaseForTest(t)
	now := time.Now().UTC().Truncate(time.Second)
	seedWhatABackupBringsBack(t, db, now)
	ctx := context.Background()

	// An ordinary start changes nothing.
	if ids, err := finishFirstStageOfRestores(ctx, db, now); err != nil || len(ids) != 0 {
		t.Fatalf("a start with no restore did something: %v %v", ids, err)
	}
	var active int
	if err := db.QueryRow(`SELECT count(*) FROM admin_sessions WHERE status = 'active'`).Scan(&active); err != nil || active != 1 {
		t.Fatalf("a start with no restore touched the sessions: %d %v", active, err)
	}

	recordARestoreForTest(t, db, "restore-1", now.Add(-time.Hour))
	// Two control planes start together: the stage is done once.
	var wg sync.WaitGroup
	results := make([][]string, 2)
	errs := make([]error, 2)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = finishFirstStageOfRestores(ctx, db, now)
		}(i)
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatal(errs)
	}
	if len(results[0])+len(results[1]) != 1 {
		t.Fatalf("the first stage ran %d times", len(results[0])+len(results[1]))
	}

	expect := func(what, query string, want any) {
		t.Helper()
		var got any
		if err := db.QueryRow(query).Scan(&got); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if g, ok := got.([]byte); ok {
			got = string(g)
		}
		if got != want {
			t.Fatalf("%s: got %v, want %v", what, got, want)
		}
	}
	expect("sessions", `SELECT count(*) FROM admin_sessions WHERE status <> 'revoked'`, int64(0))
	expect("session payloads", `SELECT count(*) FROM admin_sessions WHERE payload->>'status' <> 'revoked'`, int64(0))
	expect("API tokens", `SELECT count(*) FROM admin_api_tokens WHERE status <> 'revoked'`, int64(0))
	expect("unspent enrolment token", `SELECT revoked_by FROM enrolment_tokens WHERE id = 'unspent'`, "restore:restore-1")
	expect("spent enrolment token", `SELECT count(*) FROM enrolment_tokens WHERE id = 'spent' AND revoked_at IS NULL`, int64(1))
	expect("TOTP step", `SELECT last_totp_counter FROM admin_local_credentials`, now.Unix()/30+1)
	expect("recovery codes", `SELECT recovery_code_hashes::text FROM admin_local_credentials`, "[]")
	expect("invitation", `SELECT activation_token_hash FROM admin_local_credentials`, "")
	expect("Site secret", `SELECT bootstrap_secret_hash FROM admin_sites`, "")
	expect("recorded", `SELECT count(*) FROM deployment_restores WHERE first_stage_done_at IS NOT NULL AND completed_at IS NULL`, int64(1))

	// It is not done again: a session made after the restore survives the next start.
	if _, err := db.Exec(`UPDATE admin_sessions SET status = 'active', payload = payload || '{"status":"active"}'`); err != nil {
		t.Fatal(err)
	}
	if ids, err := finishFirstStageOfRestores(ctx, db, now.Add(time.Minute)); err != nil || len(ids) != 0 {
		t.Fatalf("the first stage ran again: %v %v", ids, err)
	}
	expect("a session made after the restore", `SELECT count(*) FROM admin_sessions WHERE status = 'active'`, int64(1))
}

func TestARestoreBeingFinishedIsNotServed(t *testing.T) {
	db := restoredDatabaseForTest(t)
	now := time.Now().UTC()
	saved := deploymentRestoreGate
	deploymentRestoreGate = &restoreGate{}
	t.Cleanup(func() { deploymentRestoreGate = saved })

	served := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	gated := deploymentRestoreGateMiddleware(served)
	ask := func(path string) int {
		rec := httptest.NewRecorder()
		gated.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code
	}
	if err := deploymentRestoreGate.arm(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if ask("/admin/tenants") != http.StatusTeapot {
		t.Fatal("a deployment that was never restored refuses its administrators")
	}

	recordARestoreForTest(t, db, "restore-1", now.Add(-time.Hour))
	if err := deploymentRestoreGate.arm(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/admin/tenants", "/admin/login", "/tenant-edge-material", "/authentication-grants/mint", "/grant-report-v2"} {
		if code := ask(path); code != http.StatusServiceUnavailable {
			t.Fatalf("%s answered %d while the restore is being finished", path, code)
		}
	}
	for _, path := range []string{"/healthz", "/readyz", "/enrolment-report", "/audit/ingest"} {
		if code := ask(path); code != http.StatusTeapot {
			t.Fatalf("%s was refused while the restore is being finished; leadership and reports must go on", path)
		}
	}
	if _, err := db.Exec(`UPDATE deployment_restores SET first_stage_done_at = now(), completed_at = now()`); err != nil {
		t.Fatal(err)
	}
	deploymentRestoreGate.reload()
	if ask("/admin/tenants") != http.StatusTeapot {
		t.Fatal("a finished restore still refuses its administrators")
	}
	if !strings.Contains(restoreMaterialPart(), "restore-1") {
		t.Fatal("a finished restore does not move the material number Edges compare")
	}
}

func TestTheSecondStageOfARestore(t *testing.T) {
	db := restoredDatabaseForTest(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	recordARestoreForTest(t, db, "restore-1", now.Add(-2*time.Hour))
	if _, err := finishFirstStageOfRestores(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	// The restore was recorded half an hour ago, so a sign-in after it is still in the past.
	recordedAt := now.Add(-30 * time.Minute)
	if _, err := db.Exec(`UPDATE deployment_restores SET recorded_at = $1`, recordedAt); err != nil {
		t.Fatal(err)
	}

	grants := grantstore.NewStore()
	signedIn := func(id, tenant string, at time.Time) grantstore.Grant {
		g := grantstore.Grant{GrantID: id, TenantID: tenant, UserID: "person", IdPID: "idp", Scope: "app", AMR: []string{"webauthn"},
			AuthTime: at.UTC().Format(time.RFC3339), IssuedAt: at.UTC().Format(time.RFC3339), ExpiresAt: now.Add(8 * time.Hour).Format(time.RFC3339)}
		out, err := grants.Mint(g, 8*time.Hour, at)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := signedIn("before", "tenant_a", recordedAt.Add(-time.Minute))
	otherOrganization := signedIn("other", "tenant_b", recordedAt.Add(-time.Minute))
	delegated := delegatedgrant.NewStore(0)
	if _, err := delegated.Upsert(model.DelegatedAccessGrant{ID: "delegation-1", TenantID: "tenant_a", SubjectUserID: "person", ActorNHIID: "agent-1",
		Status: "active", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	breakGlass := newBreakGlassRequestStore()
	for _, status := range []string{"requested", "approved", "session_issued"} {
		item := breakGlassAccessRequest{ID: status, TenantID: "tenant_a", UserID: "admin-1", Status: status}
		if status != "requested" {
			item.ApproverUserID = "admin-2"
		}
		if status == "session_issued" {
			item.SessionID = "sess_bg_1"
		}
		breakGlass.requests[status] = item
	}
	var resignedBelow, deploymentBelow int64
	stores := afterRestoreStores{db: db, grants: func() *grantstore.Store { return grants }, delegated: delegated, breakGlass: breakGlass,
		organizations:        func(context.Context) ([]string, error) { return []string{"tenant_a", "tenant_c"}, nil },
		resignTrust:          func(_ context.Context, below int64) error { resignedBelow = below; return nil },
		raiseDeploymentTrust: func(_ context.Context, below int64) error { deploymentBelow = below; return nil }}

	if err := finishSecondStageOfRestore(ctx, stores, now); err != nil {
		t.Fatal(err)
	}
	if grants.ValidForAuthorization(before.GrantID, now) || grants.ValidForAuthorization(otherOrganization.GrantID, now) {
		t.Fatal("a grant signed in before the restore is still honoured")
	}
	after := signedIn("after", "tenant_a", recordedAt.Add(time.Minute))
	if !grants.ValidForAuthorization(after.GrantID, now) {
		t.Fatal("a sign-in after the restore is refused")
	}
	if g := delegated.Snapshot(); len(g) != 1 || delegatedgrant.IsActive(g[0], now) {
		t.Fatal("a delegation survived the restore")
	}
	if _, open := breakGlass.requests["approved"]; open || len(breakGlass.requests) != 1 {
		t.Fatalf("break-glass requests that could still issue a session survived: %v", breakGlass.requests)
	}
	if resignedBelow < now.UnixMilli() {
		t.Fatal("the trust bundles were not signed again above the restore")
	}
	if deploymentBelow < now.UnixMilli() {
		t.Fatal("the deployment-wide trust bundle was not signed again above the restore")
	}
	var counts string
	if err := db.QueryRow(`SELECT completed_counts::text FROM deployment_restores WHERE completed_at IS NOT NULL`).Scan(&counts); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]int
	_ = json.Unmarshal([]byte(counts), &parsed)
	if parsed["organizations_signing_in_again"] != 3 || parsed["delegations_revoked"] != 1 || parsed["break_glass_requests_closed"] != 2 {
		t.Fatalf("completed counts %s", counts)
	}
	// Done once: the next leader finds nothing to do.
	resignedBelow = 0
	if err := finishSecondStageOfRestore(ctx, stores, now.Add(time.Minute)); err != nil || resignedBelow != 0 {
		t.Fatalf("the second stage ran again: %v", err)
	}
}

// The boundary reaches an Edge in the configuration, and closes a grant the Edge minted itself and the restored
// control plane never knew.
func TestTheRestoreBoundaryClosesAGrantOnlyAnEdgeHeld(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	restoredAt := now.Add(-time.Minute)
	cp, edge := grantstore.NewStore(), grantstore.NewStore()
	mint := func(s *grantstore.Store, id, tenant string, at time.Time) {
		t.Helper()
		g := grantstore.Grant{GrantID: id, TenantID: tenant, UserID: "person", IdPID: "idp", Scope: "app", AMR: []string{"webauthn"},
			AuthTime: at.Format(time.RFC3339), IssuedAt: at.Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
		if _, err := s.Mint(g, 3*time.Hour, at); err != nil { // long enough to be live now, so only the boundary decides
			t.Fatal(err)
		}
	}
	mint(edge, "edge-only", "tenant_a", restoredAt.Add(-time.Hour))
	mint(edge, "edge-after", "tenant_a", restoredAt.Add(30*time.Second))
	if _, err := cp.RequireReauthenticationForEveryoneContext(context.Background(), "tenant_a", restoredAt); err != nil {
		t.Fatal(err)
	}
	// A later call with an earlier time does not move the boundary back.
	if _, err := cp.RequireReauthenticationForEveryoneContext(context.Background(), "tenant_a", restoredAt.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := applyGrantBundleSectionChecked(edge, grantBundleSection(cp), now); err != nil {
		t.Fatal(err)
	}
	if edge.ValidForAuthorization("edge-only", now) {
		t.Fatal("a grant the restored control plane never knew is still honoured on the Edge")
	}
	if !edge.ValidForAuthorization("edge-after", now) {
		t.Fatal("a sign-in after the restore is refused on the Edge")
	}
}

func TestARestoreSignsEveryTrustBundleAgain(t *testing.T) {
	d, tr := trustDistributorFixture(t)
	first := publishTrustForTest(t, d, tr)
	held := trustPayloadForTest(t, d, first["tenant_a"])
	again := publishTrustForTest(t, d, tr)
	if trustPayloadForTest(t, d, again["tenant_a"]).Serial != held.Serial {
		t.Fatal("an unchanged bundle was signed again without being asked")
	}
	snapshot, err := tr.materialSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	below := held.Serial + 1 // devices hold a serial the restored bundle is below
	all, err := d.PublishContext(withTrustResignBelow(context.Background(), below), snapshot, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := trustPayloadForTest(t, d, all["tenant_a"]); got.Serial <= held.Serial {
		t.Fatalf("the bundle was not signed again above what devices hold: %d (was %d)", got.Serial, held.Serial)
	}
}

// The stages are only as good as where they are called from.
func TestARestoreIsClosedBeforeAnyStoreReadsTheDatabase(t *testing.T) {
	raw := interceptionSourceForTest(t, "main.go")
	first := strings.Index(raw, "finishFirstStageOfRestores(restoreCtx, cpStateBlobDB, time.Now())")
	opened := strings.Index(raw, "cpStateBlobDB, cpStateBlobDBErr = newCPStateBlobDB(")
	if first < 0 || opened < 0 || first < opened {
		t.Fatal("the first stage of a restore does not run right after the database is opened")
	}
	for _, reader := range []string{"cpLeaderElectorInstance, cpLeaderErr = newCPLeaderElector(", "enrolledLedger.SetPersisterChecked(",
		"cpLeaderElectorInstance.Start()"} {
		if at := strings.Index(raw, reader); at < 0 || at < first {
			t.Fatalf("%s comes before the first stage of a restore", reader)
		}
	}
	for _, wired := range []string{"deploymentRestoreGate.arm(restoreCtx, cpStateBlobDB)", "registerDeploymentRestoreRoute(mux, adminEndpoint)",
		"go finishRestoreWhenLeading(afterRestoreStoresFor(config), cpLeaderElectorInstance)",
		"return rememberingTheCaller(deploymentRestoreGateMiddleware("} {
		if !strings.Contains(raw, wired) {
			t.Fatalf("main.go does not wire %s", wired)
		}
	}
}

func TestTheSecondStageIsWiredToTheStoresTheControlPlaneServes(t *testing.T) {
	d, tr := trustDistributorFixture(t)
	config := serverConfig{TenantModelStore: newAdminTenantModelStore(model.PolicyBundle{TenantID: "tenant_a"}, time.Now()),
		TenantTrustDistributor: d, TenantTransportAuthority: tr, DelegatedGrants: delegatedgrant.NewStore(0), BreakGlassRequests: newBreakGlassRequestStore()}
	stores := afterRestoreStoresFor(config)
	if stores.organizations == nil || stores.resignTrust == nil || stores.raiseDeploymentTrust == nil || stores.delegated == nil || stores.breakGlass == nil || stores.grants == nil {
		t.Fatalf("the second stage is not wired to every store: %+v", stores)
	}
	names, err := stores.organizations(context.Background())
	if err != nil || len(names) == 0 {
		t.Fatalf("organizations: %v %v", names, err)
	}
	if err := stores.resignTrust(context.Background(), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
}

func TestAFinishedRestoreMovesTheMaterialNumber(t *testing.T) {
	saved, _ := completedRestores.Load().(string)
	t.Cleanup(func() { completedRestores.Store(saved) })
	completedRestores.Store("")
	before := materialGeneration(nil, nil, nil)
	completedRestores.Store("restore-1")
	if materialGeneration(nil, nil, nil) == before {
		t.Fatal("a finished restore does not move the number Edges compare, so none of them fetches the bundles signed again")
	}
}

// What was closed is counted across the whole deployment, so an organization's administrator reads that, and
// when, it was restored — not the counts. The operator reads the counts.
func TestTheRestoreCountsAreTheOperatorsOnly(t *testing.T) {
	previous, tenantless := operatorTenantConfigured(), operatorTenantlessMode.Load()
	operatorTenantAuthority.Store("tenant_operator")
	operatorTenantlessMode.Store(false)
	t.Cleanup(func() { operatorTenantAuthority.Store(previous); operatorTenantlessMode.Store(tenantless) })

	done := time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC)
	records := []deploymentRestoreRecord{{RestoreID: "restore-1", BackupTakenAt: done.Add(-time.Hour), RecordedAt: done,
		FirstStageDoneAt: &done, FirstStageCounts: json.RawMessage(`{"admin_sessions":3}`),
		CompletedAt: &done, CompletedCounts: json.RawMessage(`{"delegations":2}`)}}
	for _, c := range []struct {
		name     string
		identity adminIdentity
		counts   bool
	}{
		{"an organization's administrator", adminIdentity{TenantID: "tenant_customer", Roles: []string{"admin"}}, false},
		{"the operator", adminIdentity{TenantID: "tenant_operator", Roles: []string{"admin", "super_admin"}}, true},
	} {
		got := deploymentRestoresFor(records, adminIdentityIsTheOperators(c.identity))
		if len(got) != 1 || got[0].RestoreID != "restore-1" || got[0].CompletedAt == nil || !got[0].BackupTakenAt.Equal(done.Add(-time.Hour)) {
			t.Fatalf("%s: lost what the Console shows: %+v", c.name, got)
		}
		hasCounts := got[0].FirstStageCounts != nil || got[0].CompletedCounts != nil
		if hasCounts != c.counts {
			t.Fatalf("%s: counts shown %v, want %v", c.name, hasCounts, c.counts)
		}
	}
	if records[0].FirstStageCounts == nil {
		t.Fatal("the stored record was changed")
	}

	// And the route answers through it.
	src, err := os.ReadFile("after_a_restore.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "deploymentRestoresFor(records, ok && adminIdentityIsTheOperators(identity))") {
		t.Fatal("the route does not answer through deploymentRestoresFor")
	}
}
