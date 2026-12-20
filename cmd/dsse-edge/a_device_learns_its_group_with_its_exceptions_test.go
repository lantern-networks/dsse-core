package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/policy"
)

// The device's export names the groups the ledger puts the asking device in, so the agent can apply exceptions
// naming its group without deciding its group itself; the administrator's export carries no such field.
func TestADeviceLearnsItsGroupWithItsExceptions(t *testing.T) {
	tenant := testEvaluator().PolicyBundle.TenantID
	s := policy.NewStore(nil)
	ledger := enrolledinventory.NewLedger()
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := ledger.EnrollGroup("finance-pc", tenant, "Finance", "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Enroll("loose-pc", tenant, "", now); err != nil {
		t.Fatal(err)
	}
	h := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), PolicyStore: s, EnrolledLedger: ledger, AdminAuth: newAdminAuthStore()})
	groupsOf := func(device string) *[]string {
		t.Helper()
		r := asVerifiedDevice(t, h, device, "/steer/server-initiated-export")
		if r.Code != 200 {
			t.Fatalf("%s: %d %s", device, r.Code, r.Body)
		}
		var exp serverInitiatedExport
		if err := json.Unmarshal(r.Body.Bytes(), &exp); err != nil {
			t.Fatal(err)
		}
		return exp.DeviceGroups
	}
	if g := groupsOf("finance-pc"); g == nil || len(*g) != 1 || (*g)[0] != "Finance" {
		t.Fatalf("a device in Finance was told %v", g)
	}
	if g := groupsOf("loose-pc"); g == nil || len(*g) != 0 {
		t.Fatalf("a device in no group must be told an empty list, not nothing: %v", g)
	}
	a := httptest.NewRecorder()
	h.ServeHTTP(a, httptest.NewRequest("GET", "/admin/legacy-exceptions/export", nil))
	var raw map[string]any
	if err := json.Unmarshal(a.Body.Bytes(), &raw); err != nil {
		t.Fatalf("%d %s", a.Code, a.Body)
	}
	if _, present := raw["device_groups"]; present {
		t.Fatal("the administrator's export names a device's groups")
	}
}
