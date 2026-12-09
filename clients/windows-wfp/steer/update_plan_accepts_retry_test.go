package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lantern-networks/dsse-core/agentupdate"
)

// The plan request names `accepts=retry`, because the Updater in this package passes a plan's retry to Run; the
// manifest request does not, because a manifest has no such field. An Edge puts `retry` in a plan only for a
// device that named it, so without this an administrator's "try again" never reaches a Windows device.
func TestOnlyThePlanRequestSaysItReadsARetry(t *testing.T) {
	seen := map[string]url.Values{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = r.URL.Query()
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	rec := &manifestCourierRec{}
	_ = rec.planSync(srv.URL).refreshOnce(context.Background())
	_ = rec.sync(srv.URL).refreshOnce(context.Background())

	plan, ok := seen[updatePlanPath]
	if !ok {
		t.Fatal("the plan was never requested")
	}
	if !agentupdate.PlanAccepts(plan.Get(agentupdate.PlanAcceptsParam), agentupdate.PlanAcceptsRetry) {
		t.Fatalf("the plan request %v does not say it reads a retry", plan)
	}
	if plan.Get("platform") == "" || plan.Get("arch") == "" {
		t.Fatalf("the plan request lost its platform or arch: %v", plan)
	}
	man, ok := seen[updateManifestPath]
	if !ok {
		t.Fatal("the manifest was never requested")
	}
	if man.Has(agentupdate.PlanAcceptsParam) {
		t.Fatalf("the manifest request names %q: %v", agentupdate.PlanAcceptsParam, man)
	}
}
