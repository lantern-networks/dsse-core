package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	migrationstore "github.com/lantern-networks/dsse-core/migrations"
)

// Durable persistence for first-party admin credentials (slice 2 of
// docs/admin_auth_centralization_design.md). The control plane is the admin auth authority; without a durable
// store a control-plane restart loses every SaaS-issued admin account (the operator can no longer sign in).
// Postgres-backed write-through: the in-memory store stays the hot path, each mutation mirrors to Postgres,
// and LoadAll repopulates on startup.

// postgresCredentialPersistence implements credentialPersistence over a *sql.DB.
type postgresCredentialPersistence struct{ db *sql.DB }

func (p postgresCredentialPersistence) LoadAll(ctx context.Context) ([]*localAdminCredential, error) {
	return p.loadCredentials(ctx, "")
}

func (p postgresCredentialPersistence) loadCredentials(ctx context.Context, suffix string, args ...any) ([]*localAdminCredential, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT email, principal_id, tenant_id, roles, status, password_hash, totp_secret, totp_enrolled,
		       recovery_code_hashes, failed_attempts, locked_until, activation_token_hash,
		       activation_expires_at, created_at, updated_at, last_totp_counter, revision, last_login_at
		FROM admin_local_credentials`+suffix, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*localAdminCredential
	for rows.Next() {
		c := &localAdminCredential{}
		var rolesJSON, recoveryJSON []byte
		var lockedUntil, activationExpiresAt, lastLoginAt sql.NullTime
		if err := rows.Scan(&c.Email, &c.PrincipalID, &c.TenantID, &rolesJSON, &c.Status, &c.PasswordHash,
			&c.TOTPSecret, &c.TOTPEnrolled, &recoveryJSON, &c.FailedAttempts, &lockedUntil,
			&c.ActivationTokenHash, &activationExpiresAt, &c.CreatedAt, &c.UpdatedAt, &c.LastTOTPCounter, &c.Revision, &lastLoginAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(rolesJSON, &c.Roles); err != nil {
			return nil, fmt.Errorf("decode administrator roles: %w", err)
		}
		if err := json.Unmarshal(recoveryJSON, &c.RecoveryCodeHashes); err != nil {
			return nil, fmt.Errorf("decode administrator recovery hashes: %w", err)
		}
		// Unseal the at-rest TOTP secret (no-op when stored as plaintext / no KEK). Fail-closed: a sealed
		// secret with no KEK aborts the load rather than silently dropping every operator's 2FA.
		if c.TOTPSecret, err = unsealTOTPSecretFromStore(c.TOTPSecret); err != nil {
			return nil, fmt.Errorf("unseal totp secret for %s: %w", c.Email, err)
		}
		if lockedUntil.Valid {
			c.LockedUntil = lockedUntil.Time.UTC()
		}
		if activationExpiresAt.Valid {
			c.ActivationExpiresAt = activationExpiresAt.Time.UTC()
		}
		c.LastLoginAt = lastLoginAt.Time.UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p postgresCredentialPersistence) Upsert(ctx context.Context, c *localAdminCredential) error {
	roles, err := json.Marshal(c.Roles)
	if err != nil {
		return err
	}
	recovery, err := json.Marshal(c.RecoveryCodeHashes)
	if err != nil {
		return err
	}
	// Seal the TOTP secret at rest (no-op when no KEK is configured). The in-memory store keeps the plaintext;
	// only the durable column gets the sealed value.
	sealedTOTP, err := sealTOTPSecretForStore(c.TOTPSecret)
	if err != nil {
		return err
	}
	args := []any{c.Email, c.PrincipalID, c.TenantID, roles, c.Status, c.PasswordHash, sealedTOTP, c.TOTPEnrolled,
		recovery, c.FailedAttempts, nullTime(c.LockedUntil), c.ActivationTokenHash,
		nullTime(c.ActivationExpiresAt), c.CreatedAt, c.UpdatedAt, c.LastTOTPCounter}
	query := `INSERT INTO admin_local_credentials (
 email, principal_id, tenant_id, roles, status, password_hash, totp_secret, totp_enrolled,
 recovery_code_hashes, failed_attempts, locked_until, activation_token_hash,
 activation_expires_at, created_at, updated_at, last_totp_counter)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
 ON CONFLICT (email) DO NOTHING RETURNING revision`
	if c.Revision != 0 {
		args = append(args, c.Revision)
		query = `UPDATE admin_local_credentials SET
 principal_id=$2, tenant_id=$3, roles=$4, status=$5, password_hash=$6, totp_secret=$7,
 totp_enrolled=$8, recovery_code_hashes=$9, failed_attempts=$10, locked_until=$11,
 activation_token_hash=$12, activation_expires_at=$13, created_at=$14, updated_at=$15,
 last_totp_counter=$16, revision=nextval('admin_local_credentials_revision_seq')
 WHERE email=$1 AND tenant_id=$3 AND revision=$17 RETURNING revision`
	}
	tx, err := p.beginCredentialWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var revision int64
	err = tx.QueryRowContext(ctx, query, args...).Scan(&revision)
	if err == sql.ErrNoRows {
		return errCredentialConflict
	}
	if err == nil {
		err = tx.Commit()
	}
	if err == nil {
		c.Revision = revision
	}
	return err
}

// Change only the reporting field. A concurrent login or role change must keep
// its own credential revision and an older session must not move the time back.
func (p postgresCredentialPersistence) recordSignIn(ctx context.Context, c *localAdminCredential, at time.Time) (time.Time, error) {
	tx, err := p.beginCredentialWrite(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer tx.Rollback()
	var latest time.Time
	err = tx.QueryRowContext(ctx, `UPDATE admin_local_credentials SET last_login_at=GREATEST(last_login_at,$4)
 WHERE email=$1 AND tenant_id=$2 AND principal_id=$3 RETURNING last_login_at`, c.Email, c.TenantID, c.PrincipalID, at).Scan(&latest)
	if err != nil {
		return time.Time{}, err
	}
	return latest, tx.Commit()
}

// Read the tenant's public account fields from the shared store, including
// sign-ins completed on another control plane before a leadership change.
func (p postgresCredentialPersistence) listAccounts(ctx context.Context, tenant string) ([]adminAccountSummary, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT principal_id,email,roles,status,created_at,last_login_at,totp_enrolled
 FROM admin_local_credentials WHERE tenant_id=$1 ORDER BY email`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []adminAccountSummary{}
	for rows.Next() {
		var c localAdminCredential
		var roles []byte
		var lastLoginAt sql.NullTime
		if err := rows.Scan(&c.PrincipalID, &c.Email, &roles, &c.Status, &c.CreatedAt, &lastLoginAt, &c.TOTPEnrolled); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(roles, &c.Roles); err != nil {
			return nil, err
		}
		c.LastLoginAt = lastLoginAt.Time
		out = append(out, adminAccountSummaryOf(&c))
	}
	return out, rows.Err()
}

// Delete removes a credential durably. The (email, tenant_id) predicate keeps the delete tenant-scoped so an
// account can never be removed across tenants even though email is the table's primary key.
func (p postgresCredentialPersistence) Delete(ctx context.Context, tenantID, email string, revision int64) error {
	if revision <= 0 {
		return errCredentialConflict
	}
	tx, err := p.beginCredentialWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var deleted int64
	err = tx.QueryRowContext(ctx,
		`DELETE FROM admin_local_credentials WHERE email=$1 AND tenant_id=$2 AND revision=$3 RETURNING revision`,
		credentialEmailKey(email), tenantID, revision).Scan(&deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return errCredentialConflict
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteTenantCredentials removes every account of one organization and names them. It serves the
// organization's deletion and erasure, which take all of its accounts whichever control plane created them, so
// it is scoped by tenant rather than by the revisions one process has cached.
func (p postgresCredentialPersistence) DeleteTenantCredentials(ctx context.Context, tenantID string) ([]string, error) {
	tx, err := p.beginCredentialWrite(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `DELETE FROM admin_local_credentials WHERE tenant_id=$1 RETURNING email`, tenantID)
	if err != nil {
		return nil, err
	}
	removed := []string{}
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			rows.Close()
			return nil, err
		}
		removed = append(removed, email)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return removed, nil
}

// Transaction-local state cannot authorize a later borrower of this pooled connection.
func (p postgresCredentialPersistence) beginCredentialWrite(ctx context.Context) (*sql.Tx, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL dsse.credential_write_protocol = '1'`); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func nullTime(t time.Time) sql.NullTime {
	if t.IsZero() {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t, Valid: true}
}

// setupLocalCredentialPersistence returns a durable credential persistence for the given mode. "memory" (or
// empty) => nil (in-memory only). "postgres" => a write-through Postgres store (migrations applied first).
func setupLocalCredentialPersistence(ctx context.Context, mode, dsn, migrationDir string, runMigrations bool) (credentialPersistence, func() error, error) {
	switch storeBackend(strings.TrimSpace(strings.ToLower(mode))) {
	case "", "memory", "inmemory", "in-memory":
		return nil, func() error { return nil }, nil
	case "postgres":
		if strings.TrimSpace(dsn) == "" {
			return nil, nil, fmt.Errorf("first-party-store-postgres-dsn is required")
		}
		db, err := openPostgresBounded(dsn)
		if err != nil {
			return nil, nil, err
		}
		if err := db.PingContext(ctx); err != nil {
			db.Close()
			return nil, nil, err
		}
		if runMigrations {
			migrations, err := migrationstore.LoadDir(migrationDir)
			if err != nil {
				db.Close()
				return nil, nil, fmt.Errorf("load local-credential migrations: %w", err)
			}
			migrations, err = selectPostgresComponentMigrations(migrations, "admin local credentials", postgresMigrationLocalCredentials, postgresMigrationCredentialTOTP, postgresMigrationCredentialRevision, postgresMigrationCredentialWriterProtocol, postgresMigrationCredentialLastLogin)
			if err != nil {
				db.Close()
				return nil, nil, err
			}
			if err := migrationstore.Apply(ctx, db, migrations); err != nil {
				db.Close()
				return nil, nil, fmt.Errorf("apply local-credential migrations: %w", err)
			}
		}
		return postgresCredentialPersistence{db: db}, db.Close, nil
	default:
		// A FILE PATH — the durable option for the reference, zero-DB Edge. Postgres is durable but the
		// enforcement Edge never reads the CP's database, so it would be durable-and-unread here; a local
		// snapshot file survives a restart and keeps SaaS-issued admin accounts alive. Same shape as
		// -connector-registry-store's file backend.
		//
		// Use the RAW mode value (not lowercased): a path is case-sensitive. looksLikeStorePath is defined in
		// connector_registry_postgres_mode.go — reused so a typo ("postgress") fails loudly instead of quietly
		// persisting to a file named after the typo, which for admin credentials is worse than refusing to start.
		path := strings.TrimSpace(mode)
		if !looksLikeStorePath(path) {
			return nil, nil, fmt.Errorf("unsupported first-party store mode %q (want \"memory\", \"postgres\", or a file path)", mode)
		}
		return newFileCredentialPersistence(path), func() error { return nil }, nil
	}
}

func (p postgresCredentialPersistence) LoadCredential(ctx context.Context, email string) (*localAdminCredential, error) {
	rows, err := p.loadCredentials(ctx, " WHERE lower(btrim(email))=$1", email)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	if len(rows) != 1 {
		return nil, fmt.Errorf("ambiguous administrator credential")
	}
	return rows[0], nil
}

// LoadCredentialForPrincipal reads one organization's account by its principal id, for account management on a
// control plane that has not yet cached it (an account invited or activated before a leadership change).
func (p postgresCredentialPersistence) LoadCredentialForPrincipal(ctx context.Context, tenant, principal string) (*localAdminCredential, error) {
	rows, err := p.loadCredentials(ctx, " WHERE tenant_id=$1 AND principal_id=$2", tenant, principal)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	if len(rows) != 1 {
		return nil, fmt.Errorf("ambiguous administrator credential")
	}
	return rows[0], nil
}

func (p postgresCredentialPersistence) LookupAuthority(ctx context.Context, tenant, principal, email string) (credentialAuthorityRecord, bool, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT email,status,roles FROM admin_local_credentials
 WHERE tenant_id=$1 AND (principal_id=$2 OR ($3<>'' AND lower(btrim(email))=$3)) LIMIT 2`, tenant, principal, email)
	if err != nil {
		return credentialAuthorityRecord{}, false, err
	}
	defer rows.Close()
	var record credentialAuthorityRecord
	count := 0
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&record.Email, &record.Status, &raw); err != nil {
			return credentialAuthorityRecord{}, false, err
		}
		if err := json.Unmarshal(raw, &record.Roles); err != nil {
			return credentialAuthorityRecord{}, false, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return credentialAuthorityRecord{}, false, err
	}
	if count > 1 {
		return credentialAuthorityRecord{}, false, fmt.Errorf("ambiguous administrator authority")
	}
	return record, count == 1, nil
}
