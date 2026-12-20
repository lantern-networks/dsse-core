package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/logs"
)

// postgresLikeExportJobs answers an empty list the way the Postgres store does: a nil slice.
type postgresLikeExportJobs struct{ *adminExportJobStore }

func (s postgresLikeExportJobs) GetByTenant(ctx context.Context, tenantID, jobID string) (adminExportJob, bool, error) {
	return adminExportJob{}, false, nil
}
func (s postgresLikeExportJobs) ListByTenant(ctx context.Context, tenantID string, limit int) ([]adminExportJob, error) {
	return nil, nil
}

// An organization that had never exported was answered {"jobs":null}, which the Console reads as a malformed
// answer: its Export tab showed only an error and the first export could never be started (0.5.2 walk,
// 2026-12-11). The empty list is [].
func TestAnOrganizationWithNoExportsIsAnsweredAnEmptyList(t *testing.T) {
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: "customer", TenantID: "customer", Roles: []string{"admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: "customer", TenantID: "customer", TokenHash: adminTokenHash("synthetic-customer"),
		Roles: []string{"admin"}, Scopes: []string{"*"}, CreatedByAdminPrincipalID: "customer", Status: "active",
		ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)})
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, AdminAuth: auth,
		AdminExportJobs: postgresLikeExportJobs{newAdminExportJobStore()}, AdminExportWorker: localQueuedAdminExportWorker{Queue: newLocalAdminExportTaskQueue()}})
	req := httptest.NewRequest(http.MethodGet, "/admin/export-jobs", nil)
	req.Header.Set("Authorization", "Bearer synthetic-customer")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/export-jobs: %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(body["jobs"])); got != "[]" {
		t.Fatalf("an organization with no exports was answered jobs=%s, not []", got)
	}
}
