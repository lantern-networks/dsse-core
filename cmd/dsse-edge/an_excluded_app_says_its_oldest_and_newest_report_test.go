package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
)

// Each excluded app in the fleet-wide aggregate says the earliest and the latest of the reports it is counted from
// (0.5.2): "applied on 3 devices" read the same whether those reports were a minute or a week old.
func TestAnExcludedAppSaysItsOldestAndNewestReport(t *testing.T) {
	s := newObservedExclusionStore(0)
	now := time.Now().UTC().Truncate(time.Second)
	weekAgo, hourAgo := now.Add(-7*24*time.Hour), now.Add(-time.Hour)
	seedObserved(s, "t1", "mac-1", "", []string{"com.admin.app"}, []string{"com.admin.app"}, nil, weekAgo)
	seedObserved(s, "t1", "mac-2", "", []string{"com.admin.app", "com.rogue.app"}, []string{"com.admin.app"}, []string{"com.rogue.app"}, now)
	seedObserved(s, "t1", "win-1", "", []string{"com.admin.app"}, []string{"com.admin.app"}, nil, hourAgo)
	seedObserved(s, "t2", "mac-9", "", []string{"com.admin.app"}, []string{"com.admin.app"}, nil, now.Add(-30*24*time.Hour))
	byID := map[string]observedByAppEntry{}
	for _, a := range s.ByApp("t1", 50).Apps {
		byID[a.AppID] = a
	}
	admin := byID["com.admin.app"]
	if admin.OldestReportAt == nil || !admin.OldestReportAt.Equal(weekAgo) || admin.NewestReportAt == nil || !admin.NewestReportAt.Equal(now) {
		t.Fatalf("com.admin.app reports: oldest %v newest %v, want %v and %v (another organization's device not counted)", admin.OldestReportAt, admin.NewestReportAt, weekAgo, now)
	}
	rogue := byID["com.rogue.app"]
	if rogue.OldestReportAt == nil || !rogue.OldestReportAt.Equal(now) || !rogue.NewestReportAt.Equal(now) {
		t.Fatalf("com.rogue.app reports: oldest %v newest %v, want both %v", rogue.OldestReportAt, rogue.NewestReportAt, now)
	}

	// The route carries them.
	mux := http.NewServeMux()
	registerSteerExclusionObservedRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, serverConfig{ObservedExclusions: s}, decision.Evaluator{}, nil)
	r := httptest.NewRequest(http.MethodGet, "/admin/steer-exclusions/observed/by-app", nil)
	r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{}, adminIdentity{PrincipalID: "adm_t1", TenantID: "t1", Roles: []string{"admin"}, AuthMethod: "admin_session"}))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("by-app: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Apps []struct {
			AppID          string    `json:"app_id"`
			OldestReportAt time.Time `json:"oldest_report_at"`
			NewestReportAt time.Time `json:"newest_report_at"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range body.Apps {
		if a.AppID == "com.admin.app" {
			found = true
			if !a.OldestReportAt.Equal(weekAgo) || !a.NewestReportAt.Equal(now) {
				t.Fatalf("the route's com.admin.app: %+v", a)
			}
		}
	}
	if !found {
		t.Fatalf("the route did not list com.admin.app: %s", rec.Body.String())
	}
}
