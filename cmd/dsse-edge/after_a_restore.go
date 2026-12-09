package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lantern-networks/dsse-core/delegatedgrant"
	"github.com/lantern-networks/dsse-core/grantstore"
)

// after_a_restore.go — what a control plane does, once, after its database was restored from a backup.
//
// A restored database is the deployment as it stood when the backup was taken. Everything after that moment is
// gone from it, and some of what is gone was protection: a session or token revoked since, a one-time value
// spent since, a grant revoked since. They come back with the restore. So the control plane treats everything
// after the backup as unknown and closes it, in two stages (docs: the restore design of 2026-12-01).
//
// The FIRST stage runs as soon as the database is open, before any other store reads it, and changes only
// rows: every administrator session and API token, every unspent enrolment token, every administrator's
// one-time codes and invitations, and every connector Site's bootstrap secret. It runs in one transaction that
// holds the restore rows, so control planes that start together do it once.
//
// The SECOND stage needs leadership, because it writes the stores a leader owns: every organization's grants
// need a fresh sign-in, every delegation is revoked, every break-glass request that could still issue a session
// is closed, and every trust bundle is signed again under a serial above anything a device has seen. See
// finishSecondStageOfRestore.
//
// Until both are done, the control plane answers its administrators and its Edges that it is not ready
// (deploymentRestoreGate), so nothing half-closed is served.

// afterRestoreFirstStage is one table's part of the first stage. Tables a deployment does not hold — a store kept
// in a file, or one this release has not yet created — are skipped: there is nothing in them to close.
type afterRestoreFirstStage struct {
	name  string
	table string
	// local runs before the statement, in the same transaction (a trigger that requires a writer protocol).
	local     string
	statement string
	args      func(now time.Time, restoreID string) []any
}

func afterRestoreFirstStages() []afterRestoreFirstStage {
	return []afterRestoreFirstStage{
		{name: "admin_sessions", table: "admin_sessions",
			// The indexed status and the JSON payload change together, as RevokeAllForTenant does.
			statement: `UPDATE admin_sessions SET status = 'revoked', last_active_at = $1,
				payload = payload || jsonb_build_object('status', 'revoked', 'last_active_at', $2::text)
				WHERE status <> 'revoked'`,
			args: func(now time.Time, _ string) []any { return []any{now, now.Format(time.RFC3339)} }},
		{name: "admin_api_tokens", table: "admin_api_tokens",
			statement: `UPDATE admin_api_tokens SET status = 'revoked',
				payload = payload || jsonb_build_object('status', 'revoked', 'metadata',
				COALESCE(NULLIF(payload->'metadata', 'null'::jsonb), '{}'::jsonb) || jsonb_build_object('revoked_at', $1::text))
				WHERE status <> 'revoked'`,
			args: func(now time.Time, _ string) []any { return []any{now.Format(time.RFC3339)} }},
		{name: "enrolment_tokens", table: "enrolment_tokens",
			statement: `UPDATE enrolment_tokens SET revoked_at = $1, revoked_by = $2
				WHERE used_at IS NULL AND revoked_at IS NULL`,
			args: func(now time.Time, id string) []any { return []any{now, "restore:" + id} }},
		{name: "admin_local_credentials", table: "admin_local_credentials",
			// The credential table refuses a writer that does not speak its protocol, and every write takes a new
			// revision so a writer that read the row before this one cannot write over it.
			//
			// A code is refused when its step is not after the last one used, so the last used step is moved to
			// the step after now: every code valid before the restore is refused, and an administrator waits at
			// most a step or two. Recovery codes and invitations are one-time values spent since the backup
			// for all anyone knows; they are cleared, and made again once an administrator is signed in.
			local: `SET LOCAL dsse.credential_write_protocol = '1'`,
			statement: `UPDATE admin_local_credentials SET
				last_totp_counter = GREATEST(last_totp_counter, $1),
				recovery_code_hashes = '[]'::jsonb,
				activation_token_hash = '', activation_expires_at = NULL,
				revision = nextval('admin_local_credentials_revision_seq'),
				updated_at = $2`,
			args: func(now time.Time, _ string) []any { return []any{now.Unix()/30 + 1, now} }},
		{name: "admin_sites", table: "admin_sites",
			// An empty hash admits no connector by Site secret (connectorRegistrationSiteBootstrapAuthorized), so
			// a secret rotated away after the backup cannot be used again. An administrator issues a new one.
			statement: `UPDATE admin_sites SET bootstrap_secret_hash = '', updated_at = $1 WHERE bootstrap_secret_hash <> ''`,
			args:      func(now time.Time, _ string) []any { return []any{now} }},
	}
}

// finishFirstStageOfRestores runs the first stage for every restore recorded and not yet begun. It returns the
// ids it finished; none is not an error.
func finishFirstStageOfRestores(ctx context.Context, db *sql.DB, now time.Time) ([]string, error) {
	if db == nil {
		return nil, nil
	}
	now = now.UTC()
	// Read first, without a lock or a write: nearly every start has nothing to do, and a start whose
	// connection reached a replica must not fail on a restore that is not there.
	var waiting bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('deployment_restores') IS NOT NULL
		AND EXISTS (SELECT 1 FROM deployment_restores WHERE first_stage_done_at IS NULL)`).Scan(&waiting); err != nil {
		return nil, fmt.Errorf("after a restore: read: %w", err)
	}
	if !waiting {
		return nil, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("after a restore: begin: %w", err)
	}
	defer tx.Rollback()
	// FOR UPDATE is what makes control planes that start together do this once: the second waits for the
	// first's rows, and once the first commits they no longer match and it finds nothing to do.
	rows, err := tx.QueryContext(ctx, `SELECT restore_id FROM deployment_restores
		WHERE first_stage_done_at IS NULL ORDER BY recorded_at, restore_id FOR UPDATE`)
	if err != nil {
		return nil, fmt.Errorf("after a restore: read: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, tx.Commit()
	}
	counts := map[string]int64{}
	for _, stage := range afterRestoreFirstStages() {
		exists, err := tableExistsTx(ctx, tx, stage.table)
		if err != nil {
			return nil, err
		}
		if !exists {
			continue
		}
		if stage.local != "" {
			if _, err := tx.ExecContext(ctx, stage.local); err != nil {
				return nil, fmt.Errorf("after a restore: %s: %w", stage.name, err)
			}
		}
		result, err := tx.ExecContext(ctx, stage.statement, stage.args(now, ids[0])...)
		if err != nil {
			return nil, fmt.Errorf("after a restore: %s: %w", stage.name, err)
		}
		n, _ := result.RowsAffected()
		counts[stage.name] = n
	}
	encoded, _ := json.Marshal(counts)
	if _, err := tx.ExecContext(ctx, `UPDATE deployment_restores SET first_stage_done_at = $1, first_stage_counts = $2
		WHERE first_stage_done_at IS NULL`, now, string(encoded)); err != nil {
		return nil, fmt.Errorf("after a restore: record: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("after a restore: commit: %w", err)
	}
	log.Printf("★ after_restore first_stage_done restores=%s closed=%s — administrators sign in again, enrolment "+
		"tokens, recovery codes, invitations and Site secrets are issued again", strings.Join(ids, ","), string(encoded))
	return ids, nil
}

func tableExistsTx(ctx context.Context, tx *sql.Tx, table string) (bool, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
		return false, fmt.Errorf("after a restore: is there a %s table: %w", table, err)
	}
	return exists, nil
}

// deploymentRestoreRecord is one restore as the database holds it.
type deploymentRestoreRecord struct {
	RestoreID        string          `json:"restore_id"`
	BackupTakenAt    time.Time       `json:"backup_taken_at"`
	RecordedAt       time.Time       `json:"recorded_at"`
	FirstStageDoneAt *time.Time      `json:"first_stage_done_at,omitempty"`
	FirstStageCounts json.RawMessage `json:"first_stage_counts,omitempty"`
	CompletedAt      *time.Time      `json:"completed_at,omitempty"`
	CompletedCounts  json.RawMessage `json:"completed_counts,omitempty"`
}

func readDeploymentRestores(ctx context.Context, db *sql.DB) ([]deploymentRestoreRecord, error) {
	if db == nil {
		return nil, nil
	}
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('deployment_restores') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT restore_id, backup_taken_at, recorded_at, first_stage_done_at,
		first_stage_counts::text, completed_at, completed_counts::text FROM deployment_restores ORDER BY recorded_at, restore_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []deploymentRestoreRecord
	for rows.Next() {
		var r deploymentRestoreRecord
		var first, done sql.NullTime
		var firstCounts, doneCounts string
		if err := rows.Scan(&r.RestoreID, &r.BackupTakenAt, &r.RecordedAt, &first, &firstCounts, &done, &doneCounts); err != nil {
			return nil, err
		}
		if first.Valid {
			t := first.Time
			r.FirstStageDoneAt = &t
		}
		if done.Valid {
			t := done.Time
			r.CompletedAt = &t
		}
		r.FirstStageCounts, r.CompletedCounts = json.RawMessage(firstCounts), json.RawMessage(doneCounts)
		out = append(out, r)
	}
	return out, rows.Err()
}

// deploymentRestoreGate says whether a restore is still being finished. While it is, the control plane answers
// its administrators and its Edges that it is not ready. Once every restore is complete it stays open: it is
// asked on every request, so it reads the database at most once a second, and never again after it has opened.
type restoreGate struct {
	mu        sync.Mutex
	db        *sql.DB
	closed    atomic.Bool
	checkedAt time.Time
}

var deploymentRestoreGate = &restoreGate{}

// arm is called at start-up with the database the restore rows live in.
func (g *restoreGate) arm(ctx context.Context, db *sql.DB) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.db = db
	pending, err := restoreStillPending(ctx, db)
	if err != nil {
		// Unknown is not open: a control plane that cannot tell whether a restore is being finished does not
		// serve as though none were.
		g.closed.Store(true)
		return err
	}
	g.checkedAt = time.Now()
	// ★★★ THE HISTORY IS PART OF THE ANSWER (2026-12-07, review; reproduced with the second read timing out). "No
	// restore is being finished" was read, the read of which restores HAD finished failed, and the failure was
	// dropped: the gate opened with no restore windows at all, was never asked again, and handed every Edge an
	// empty set — which each Edge takes as the whole set, so the doors stopped holding certificates issued in a
	// restore window to their recorded key (restore_window_admission.go). A control plane that cannot read the
	// history does not serve as though there were none.
	if err := loadCompletedRestores(ctx, db); err != nil {
		g.closed.Store(true)
		return fmt.Errorf("the completed restores could not be read: %w", err)
	}
	g.closed.Store(pending)
	return nil
}

// Pending reports whether the control plane is still finishing a restore.
func (g *restoreGate) Pending() bool {
	if g == nil || !g.closed.Load() {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed.Load() {
		return false
	}
	if time.Since(g.checkedAt) < time.Second {
		return true
	}
	g.checkedAt = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pending, err := restoreStillPending(ctx, g.db)
	if err != nil {
		return true
	}
	if !pending {
		// Not open until the history is held: asked again in a second.
		if err := loadCompletedRestores(ctx, g.db); err != nil {
			log.Printf("after_restore: the restore is finished, and the completed restores could not be read (%v) "+
				"— this control plane stays not ready and asks again", err)
			return true
		}
	}
	g.closed.Store(pending)
	return pending
}

func restoreStillPending(ctx context.Context, db *sql.DB) (bool, error) {
	if db == nil {
		return false, nil
	}
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('deployment_restores') IS NOT NULL`).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	var pending bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM deployment_restores WHERE completed_at IS NULL)`).Scan(&pending)
	return pending, err
}

// restorePendingMessage is what a refused request is told.
const restorePendingMessage = "this deployment was restored from a backup and the control plane is still " +
	"closing what the restore brought back; try again in a moment"

// afterRestoreStores is what the second stage writes, each through its own store so that its own rules —
// compare-and-swap, the leader's term, what an Edge is sent — apply as they do to an administrator's act.
type afterRestoreStores struct {
	db         *sql.DB
	grants     func() *grantstore.Store
	delegated  *delegatedgrant.Store
	breakGlass *breakGlassRequestStore
	// organizations lists every organization the restored deployment holds.
	organizations func(context.Context) ([]string, error)
	// resignTrust signs every organization's trust bundle again under a serial of at least `below`.
	resignTrust func(ctx context.Context, below int64) error
	// raiseDeploymentTrust signs the deployment-wide trust bundle — what a device that cannot fetch its
	// organization's bundle is served — again under a serial of at least `below`.
	raiseDeploymentTrust func(ctx context.Context, below int64) error
}

// finishSecondStageOfRestore runs the second stage for every restore whose first stage is done. Every step can
// run again with the same result, so a leader that loses its term part-way leaves the rest to the next one.
func finishSecondStageOfRestore(ctx context.Context, stores afterRestoreStores, now time.Time) error {
	records, err := readDeploymentRestores(ctx, stores.db)
	if err != nil {
		return err
	}
	var pending []deploymentRestoreRecord
	var boundary time.Time
	for _, r := range records {
		if r.CompletedAt == nil && r.FirstStageDoneAt != nil {
			pending = append(pending, r)
			if r.RecordedAt.After(boundary) {
				boundary = r.RecordedAt
			}
		}
	}
	if len(pending) == 0 {
		return nil
	}
	now = now.UTC()
	counts := map[string]int{}

	// Every organization signs in again: a grant whose verified sign-in is not after the restore needs a fresh
	// one, on the control plane and on every Edge (the boundary travels to Edges as a protected grant). The
	// organizations named by grants are included, so none is missed because its record was not restored.
	if grants := stores.grants(); grants != nil {
		organizations := map[string]bool{}
		if stores.organizations != nil {
			names, err := stores.organizations(ctx)
			if err != nil {
				return fmt.Errorf("after a restore: list organizations: %w", err)
			}
			for _, name := range names {
				organizations[strings.TrimSpace(name)] = true
			}
		}
		rows, err := grants.ListAllChecked()
		if err != nil {
			return fmt.Errorf("after a restore: read grants: %w", err)
		}
		for _, g := range rows {
			organizations[strings.TrimSpace(g.TenantID)] = true
		}
		delete(organizations, "")
		for organization := range organizations {
			if _, err := grants.RequireReauthenticationForEveryoneContext(ctx, organization, boundary); err != nil {
				return fmt.Errorf("after a restore: %q signs in again: %w", organization, err)
			}
			counts["organizations_signing_in_again"]++
		}
	}
	if stores.delegated != nil {
		for _, g := range stores.delegated.Snapshot() {
			if !delegatedgrant.IsActive(g, now) {
				continue
			}
			if _, err := stores.delegated.RevokeForTenantContext(ctx, g.TenantID, g.ID, "the deployment was restored from a backup", now); err != nil {
				return fmt.Errorf("after a restore: revoke delegation %s: %w", g.ID, err)
			}
			counts["delegations_revoked"]++
		}
	}
	if stores.breakGlass != nil {
		closed, err := stores.breakGlass.CloseOpenRequestsContext(ctx)
		if err != nil {
			return fmt.Errorf("after a restore: close break-glass requests: %w", err)
		}
		counts["break_glass_requests_closed"] = closed
	}
	// The deployment-wide bundle first: every organization's bundle carries its transport set and serial.
	if stores.raiseDeploymentTrust != nil {
		if err := stores.raiseDeploymentTrust(ctx, now.UnixMilli()); err != nil {
			return fmt.Errorf("after a restore: sign the deployment's trust bundle again: %w", err)
		}
		counts["deployment_trust_bundle_signed_again"] = 1
	}
	if stores.resignTrust != nil {
		if err := stores.resignTrust(ctx, now.UnixMilli()); err != nil {
			return fmt.Errorf("after a restore: sign trust bundles again: %w", err)
		}
		counts["trust_bundles_signed_again"] = 1
	}

	encoded, _ := json.Marshal(counts)
	tx, finish, err := beginCPWriteTransaction(ctx, stores.db)
	if err != nil {
		return fmt.Errorf("after a restore: begin: %w", err)
	}
	defer finish()
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE deployment_restores SET completed_at = $1, completed_counts = $2
		WHERE completed_at IS NULL AND first_stage_done_at IS NOT NULL`, now, string(encoded)); err != nil {
		return fmt.Errorf("after a restore: record: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("after a restore: commit: %w", err)
	}
	log.Printf("★ after_restore completed boundary=%s closed=%s — every user signs in again; the control plane "+
		"serves its administrators and Edges again", boundary.Format(time.RFC3339), string(encoded))
	return nil
}

// finishRestoreWhenLeading runs the second stage on whichever control plane leads, retrying until it is done.
func finishRestoreWhenLeading(stores afterRestoreStores, elector *cpLeaderElector) {
	for deploymentRestoreGate.closed.Load() {
		if elector == nil || elector.IsLeader() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			err := finishSecondStageOfRestore(captureCPWriteLease(ctx), stores, time.Now())
			cancel()
			if err != nil {
				log.Printf("after_restore second stage not finished (%v) — retrying", err)
			} else {
				deploymentRestoreGate.reload()
			}
		}
		time.Sleep(2 * time.Second)
	}
}

// reload asks the database again at once, rather than waiting for the next second.
func (g *restoreGate) reload() {
	g.mu.Lock()
	g.checkedAt = time.Time{}
	g.mu.Unlock()
	g.Pending()
}

// deploymentRestoreGateMiddleware answers what a half-finished restore must not serve: the administrators' API,
// and what Edges are handed (configuration, material, grants). A control plane's own health, the peers'
// quorum and the Edges' reports are left alone, so leadership can form and the restore can finish.
func deploymentRestoreGateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if restoreGatedPath(r.URL.Path) && deploymentRestoreGate.Pending() {
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("%s", restorePendingMessage))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func restoreGatedPath(path string) bool {
	if strings.HasPrefix(path, "/admin/") {
		return true
	}
	for _, prefix := range []string{"/tenant-edge-material", "/authentication-grants/", "/grant-report"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// registerDeploymentRestoreRoute tells an administrator that the deployment was restored, and from when. The
// Console reads it to say so on every page.
//
// What was closed is counted across the whole deployment — every organization's sessions, tokens, connector
// secrets and delegations — so the counts go to the deployment's operator only. An organization's administrator
// learns that, and when, the deployment was restored, which is what they act on.
func registerDeploymentRestoreRoute(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("GET /admin/deployment-restore", adminEndpoint("admin.policy.read", func(w http.ResponseWriter, r *http.Request) {
		records, err := readDeploymentRestores(r.Context(), cpStateBlobDB)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("read the restore record: %w", err))
			return
		}
		identity, ok := adminIdentityFromRequest(r)
		writeJSON(w, http.StatusOK, map[string]any{"restores": deploymentRestoresFor(records, ok && adminIdentityIsTheOperators(identity))})
	}))
}

// deploymentRestoresFor is the restore record as one caller may read it: whole for the deployment's operator,
// without the deployment-wide counts for anyone else.
func deploymentRestoresFor(records []deploymentRestoreRecord, operator bool) []deploymentRestoreRecord {
	out := make([]deploymentRestoreRecord, 0, len(records))
	for _, record := range records {
		if !operator {
			record.FirstStageCounts, record.CompletedCounts = nil, nil
		}
		out = append(out, record)
	}
	return out
}

// afterRestoreStoresFor wires the second stage to the stores this control plane serves from.
func afterRestoreStoresFor(config serverConfig) afterRestoreStores {
	stores := afterRestoreStores{
		db:         cpStateBlobDB,
		grants:     theGrantStore.Load,
		delegated:  config.DelegatedGrants,
		breakGlass: config.BreakGlassRequests,
	}
	if lister, ok := config.TenantModelStore.(adminTenantModelAdminStore); ok {
		stores.organizations = func(ctx context.Context) ([]string, error) {
			models, err := lister.List(ctx)
			if err != nil {
				return nil, err
			}
			names := make([]string, 0, len(models))
			for _, m := range models {
				names = append(names, m.TenantID)
			}
			return names, nil
		}
	}
	stores.raiseDeploymentTrust = func(ctx context.Context, below int64) error {
		if transportTrust == nil {
			return nil // this node distributes no deployment-wide bundle
		}
		_, _, err := transportTrust.RaiseSerialToContext(captureCPWriteLease(ctx), below)
		return err
	}
	if config.TenantTrustDistributor != nil && config.TenantTransportAuthority != nil {
		stores.resignTrust = func(ctx context.Context, below int64) error {
			transport, err := config.TenantTransportAuthority.materialSnapshot()
			if err != nil {
				return err
			}
			var interception *tenantInterceptionAuthority
			if config.TenantInterceptionAuthority != nil {
				if interception, err = config.TenantInterceptionAuthority.materialSnapshot(); err != nil {
					return err
				}
			}
			_, err = config.TenantTrustDistributor.PublishContext(withTrustResignBelow(ctx, below), transport, interception)
			return err
		}
	}
	return stores
}

// completedRestores is every completed restore's id, so the material number Edges compare moves when one
// completes (materialGeneration). Read from the database, so every control plane says the same.
var completedRestores atomic.Value

func restoreMaterialPart() string {
	ids, _ := completedRestores.Load().(string)
	if ids == "" {
		return ""
	}
	return "restores\x1f" + ids
}

// readRestoreHistory is readDeploymentRestores, replaceable so that a read that fails can be tested without a
// database that fails on request.
var readRestoreHistory = readDeploymentRestores

func loadCompletedRestores(ctx context.Context, db *sql.DB) error {
	records, err := readRestoreHistory(ctx, db)
	if err != nil {
		return err
	}
	var ids []string
	for _, r := range records {
		if r.CompletedAt != nil {
			ids = append(ids, r.RestoreID)
		}
	}
	completedRestores.Store(strings.Join(ids, ","))
	windows := restoreWindowsFor(records)
	completedRestoreWindows.Store(&windows)
	return nil
}
