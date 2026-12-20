package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/model"
	steerexclusion "github.com/lantern-networks/dsse-core/steerexclusion"
)

// The "Resolved for a device" preview read the device's group from the device store's metadata, which a heartbeat
// clears, so it never included an exclusion scoped to the device's group. It reads the enrolment's group now, as
// the route that serves the device does.
func TestTheDevicePreviewShowsItsGroupsExclusions(t *testing.T) {
	ledger := enrolledinventory.NewLedger()
	stamp := time.Now().UTC().Format(time.RFC3339)
	if _, err := ledger.EnrollGroup("mac-dev-1", "t1", "QA", "", stamp); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.EnrollGroup("foreign-dev", "t2", "QA", "", stamp); err != nil {
		t.Fatal(err)
	}
	store := steerexclusion.NewStore()
	now := time.Now().UTC()
	for _, p := range []steerexclusion.Policy{
		{TenantID: "t1", ScopeType: "tenant", ExcludedAppSigningIDs: []string{"com.tenant.wide"}},
		{TenantID: "t1", ScopeType: "device_group", ScopeID: "QA", ExcludedAppSigningIDs: []string{"com.qa.only"}},
	} {
		if _, err := store.Upsert(p, now); err != nil {
			t.Fatal(err)
		}
	}
	handler := newServerWithConfig(serverConfig{
		Evaluator:          decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: "t1"}},
		EnrolledLedger:     ledger,
		Registry:           connector.NewRegistry(),
		AdminAuth:          newAdminAuthStore(),
		SteerExclusions:    store,
		ObservedExclusions: newObservedExclusionStore(0),
	})
	resolve := func(device string) (string, map[string]bool) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/steer-exclusions/resolved?device="+device, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("resolved %s = %d, body=%s", device, rec.Code, rec.Body.String())
		}
		var resp struct {
			DeviceGroup string   `json:"device_group"`
			Resolved    []string `json:"resolved_app_signing_ids"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		set := map[string]bool{}
		for _, id := range resp.Resolved {
			set[id] = true
		}
		return resp.DeviceGroup, set
	}

	group, ids := resolve("mac-dev-1")
	if group != "QA" || !ids["com.tenant.wide"] || !ids["com.qa.only"] || len(ids) != 2 {
		t.Fatalf("preview for a device in QA = group %q, %v; want QA with the tenant and the group exclusion", group, ids)
	}
	// Another organization's device: its group is not named, and no group exclusion is resolved for it.
	group, ids = resolve("foreign-dev")
	if group != "" || ids["com.qa.only"] {
		t.Fatalf("preview for another organization's device = group %q, %v; want no group", group, ids)
	}
}
