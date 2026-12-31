package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"time"
)

// last_backup.go — when the deployment was last backed up, for the operator's Overview.
//
// dsse-install -backup records the time once its file is whole. The record is written after the dump, so a
// restored database does not hold the backup it came from; the restore's own record names it, and the later of
// the two is the answer. It says that a backup was made, not that its file still exists.

func lastDeploymentBackup(ctx context.Context, db *sql.DB) (*time.Time, error) {
	if db == nil {
		return nil, nil
	}
	var last sql.NullTime
	for _, table := range []struct{ name, query string }{
		{"deployment_backup", `SELECT max(taken_at) FROM deployment_backup`},
		{"deployment_restores", `SELECT max(backup_taken_at) FROM deployment_restores`},
	} {
		var exists bool
		if err := db.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, table.name).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			continue
		}
		var at sql.NullTime
		if err := db.QueryRowContext(ctx, table.query).Scan(&at); err != nil {
			return nil, err
		}
		if at.Valid && (!last.Valid || at.Time.After(last.Time)) {
			last = at
		}
	}
	if !last.Valid {
		return nil, nil
	}
	at := last.Time.UTC()
	return &at, nil
}

// registerDeploymentBackupRoute answers the deployment's operator only: a backup is of the whole deployment, and
// an organization's administrator can neither take one nor act on its age.
func registerDeploymentBackupRoute(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("GET /admin/deployment-backup", adminEndpoint("admin.policy.read", func(w http.ResponseWriter, r *http.Request) {
		if identity, ok := adminIdentityFromRequest(r); !ok || !adminIdentityIsTheOperators(identity) {
			writeError(w, http.StatusForbidden, fmt.Errorf("only the deployment's operator can see when it was backed up"))
			return
		}
		at, err := lastDeploymentBackup(r.Context(), cpStateBlobDB)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("read the backup record: %w", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"last_backup_at": at})
	}))
}
