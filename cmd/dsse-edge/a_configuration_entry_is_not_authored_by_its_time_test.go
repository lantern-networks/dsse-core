package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/appcatalog"
	"github.com/lantern-networks/dsse-core/edgeplane"
)

// The old file holds the configuration entries with the times of the boot that wrote them. An entry that differs
// from this boot's configuration only in its times is not an administrator's, so the import carries nothing and
// retires the file without touching the shared store. The store here cannot be reached: an import that decided
// otherwise would try to open a transaction and fail.
func TestAnImportDoesNotCarryAConfigurationEntryThatDiffersOnlyInItsTimes(t *testing.T) {
	const tenant = "tenant_operator"
	unreachable := unreachableApplicationCatalogStore(t)
	for _, tc := range []struct {
		name        string
		edit        func(*appcatalog.Entry)
		wantCarried bool
	}{
		{name: "saved and probed at other times", edit: func(e *appcatalog.Entry) {
			saved, probed := "2026-01-02T03:04:05Z", "2026-01-02T03:05:00Z"
			e.UpdatedAt, e.LastProbeAt = &saved, &probed
		}},
		{name: "renamed by an administrator", edit: func(e *appcatalog.Entry) { e.Name = "Renamed by an administrator" }, wantCarried: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := newAdminApplicationCatalogStore(tenant, map[string]edgeplane.ApplicationRouteProfile{"app_seed": {}}, nil)
			snapshot := seed.Snapshot()
			entry, ok := snapshot[tenant]["app_seed"]
			if !ok || entry.UpdatedAt == nil {
				t.Fatalf("the configuration entry was not built: %+v", snapshot)
			}
			tc.edit(&entry)
			snapshot[tenant]["app_seed"] = entry
			data, err := json.Marshal(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "application_catalog.json")
			if err := os.WriteFile(file, data, 0o600); err != nil {
				t.Fatal(err)
			}
			err = importAuthoredApplicationsOnce(context.Background(), unreachable, seed, file)
			if tc.wantCarried {
				if err == nil || !strings.Contains(err.Error(), "begin") {
					t.Fatalf("an entry an administrator changed was not carried: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("an entry that differs only in its times was carried as an administrator's: %v", err)
			}
			if _, err := os.Stat(file); !os.IsNotExist(err) {
				t.Fatalf("the file holding only configuration entries was not retired: %v", err)
			}
		})
	}
}

// unreachableApplicationCatalogStore is a shared store whose database cannot be reached, so any write fails.
func unreachableApplicationCatalogStore(t *testing.T) *postgresApplicationCatalogStore {
	t.Helper()
	db, err := sql.Open("postgres", "host="+filepath.Join(t.TempDir(), "no-socket")+" port=1 user=none dbname=none sslmode=disable connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &postgresApplicationCatalogStore{db: db}
}
