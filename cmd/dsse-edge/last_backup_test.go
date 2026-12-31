package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTheLastBackupIsTheOperatorsToSee(t *testing.T) {
	previous, tenantless := operatorTenantConfigured(), operatorTenantlessMode.Load()
	operatorTenantAuthority.Store("operator")
	operatorTenantlessMode.Store(false)
	t.Cleanup(func() { operatorTenantAuthority.Store(previous); operatorTenantlessMode.Store(tenantless) })
	mux := http.NewServeMux()
	registerDeploymentBackupRoute(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h })
	ask := func(id adminIdentity) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, requestWithAdminIdentity(httptest.NewRequest(http.MethodGet, "/admin/deployment-backup", nil), id))
		return w
	}
	if w := ask(adminIdentity{PrincipalID: "a", TenantID: "customer", Roles: []string{"admin"}, AuthMethod: "admin_session"}); w.Code != http.StatusForbidden {
		t.Fatalf("an organization's administrator: %d %s", w.Code, w.Body)
	}
	if w := ask(adminIdentity{PrincipalID: "o", TenantID: "operator", Roles: []string{"super_admin"}, AuthMethod: "admin_session"}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"last_backup_at":null`) {
		t.Fatalf("the operator, with nothing recorded: %d %s", w.Code, w.Body)
	}
}

// The restore's record counts too: a restored database does not hold the record of the backup it came from.
func TestTheLastBackupIsTheLaterOfTheBackupAndTheRestore(t *testing.T) {
	db := restoredDatabaseForTest(t)
	ctx := context.Background()
	at := func(want time.Time) {
		t.Helper()
		got, err := lastDeploymentBackup(ctx, db)
		if err != nil || (got == nil) != want.IsZero() || (got != nil && !got.Equal(want)) {
			t.Fatalf("last backup %v (%v), want %v", got, err, want)
		}
	}
	at(time.Time{})
	first := time.Now().UTC().Truncate(time.Second).Add(-3 * time.Hour)
	if _, err := db.Exec(`INSERT INTO deployment_backup (taken_at) VALUES ($1)`, first); err != nil {
		t.Fatal(err)
	}
	at(first)
	recordARestoreForTest(t, db, "r1", first.Add(time.Hour))
	at(first.Add(time.Hour))
	if _, err := db.Exec(`UPDATE deployment_backup SET taken_at = $1`, first.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	at(first.Add(2 * time.Hour))
}
