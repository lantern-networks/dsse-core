package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
)

// auditHeldForTest says the node holds an audit file of tenantID under dir.
func auditHeldForTest(dir, tenantID string) bool {
	_, err := os.Stat(filepath.Join(dir, "tenants", logs.SafeTenantSegment(tenantID), "access.log.jsonl"))
	return err == nil
}

func writeAuditForTest(t *testing.T, dir, tenantID string) {
	t.Helper()
	partition := filepath.Join(dir, "tenants", logs.SafeTenantSegment(tenantID))
	if err := os.MkdirAll(partition, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partition, "access.log.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// controlPlaneConfigurationForTest is the organizations section a control plane serves now, signed.
func controlPlaneConfigurationForTest(t *testing.T, cp *adminTenantModelStore) configBundlePayload {
	t.Helper()
	tenants, err := cp.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return configBundlePayload{signatureVerified: true, Tenants: &tenantModelBundle{Tenants: tenants, Deleted: cp.DeletedTenants(), PurgeOrders: cp.PurgeOrders()}}
}

// Final review of 2026-11-20, P1, as the review's end condition: an organization's id is used again — A is deleted
// and erased, B is made under the same id, and B is later deleted without an erasure. The control plane serves B's
// deletion with A's erasure order still standing, and an Edge erases nothing of B: its audit and its device stay.
// Only when the operator approves B's erasure is B erased. The Edge held A when B came, and A — whose erasure was
// approved — was erased before B was taken up.
func TestOnlyAnErasureApprovedForALifetimeErasesIt(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	const id = "tenant_gone"
	cp, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "cp.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cp.Put(ctx, adminTenantModel{TenantID: id, Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	edge, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "edge.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := edge.Put(withTheIncarnationsCarried(ctx), a, now); err != nil {
		t.Fatal(err)
	}
	targets, dir := purgeTargetsForTest(t, "operator")
	targets.tenantModels, targets.policyStore = edge, policy.NewStore(nil)
	apply := func(payload configBundlePayload) {
		t.Helper()
		_, _ = (configBundleSource{}).apply(payload, targets)
	}

	// A is deleted and its erasure approved; then B is made under the same id. The Edge, holding A, takes up B only
	// after erasing A, as the order of A approves.
	if err := cp.DeleteTheIncarnation(ctx, id, a.Incarnation); err != nil {
		t.Fatal(err)
	}
	if err := cp.OrderPurge(id, a.Incarnation, now); err != nil {
		t.Fatal(err)
	}
	b, err := cp.Put(ctx, adminTenantModel{TenantID: id, Status: "active"}, now)
	if err != nil || b.Incarnation == a.Incarnation {
		t.Fatalf("B was not made as another lifetime: %v", err)
	}
	// The configuration that takes B up carries B's registered device too (final re-review of 2026-11-20): it is
	// admitted once A is erased, not erased with A.
	takingUp := controlPlaneConfigurationForTest(t, cp)
	takingUp.Enrolled = &enrolledInventoryBundle{Entries: []enrolledinventory.Entry{{Identity: "device-of-b", Enabled: true, TenantID: id}}}
	apply(takingUp)
	if l, _ := edge.OrganizationLifetime(ctx, id); l.Incarnation != b.Incarnation {
		t.Fatalf("B was not taken up after A's approved erasure: %+v", l)
	}
	if auditHeldForTest(dir, id) || targets.enrolled.IsAdmitted("device-gone") {
		t.Fatal("A's records were taken up as B's")
	}
	if !targets.enrolled.IsAdmitted("device-of-b") {
		t.Fatal("B's device, carried with B, was erased with A")
	}
	// B's audit.
	writeAuditForTest(t, dir, id)

	// B is deleted, without an erasure. The control plane serves B's deletion and A's order together.
	if err := cp.DeleteTheIncarnation(ctx, id, b.Incarnation); err != nil {
		t.Fatal(err)
	}
	deleted := controlPlaneConfigurationForTest(t, cp)
	if len(deleted.Tenants.PurgeOrders) != 1 || deleted.Tenants.PurgeOrders[0].Incarnation != a.Incarnation {
		t.Fatalf("the control plane serves %+v, not A's order alone", deleted.Tenants.PurgeOrders)
	}
	for round := 0; round < 2; round++ {
		apply(deleted)
		if l, _ := edge.OrganizationLifetime(ctx, id); !l.Deleted || l.DeletedIncarnation != b.Incarnation {
			t.Fatalf("round %d: B's deletion was not applied: %+v", round, l)
		}
		if !auditHeldForTest(dir, id) || !targets.enrolled.IsAdmitted("device-of-b") {
			t.Fatalf("round %d: A's erasure order erased B, which was only deleted", round)
		}
	}

	// The node answers A's order clean: what it holds is B's, kept until B's erasure is approved.
	targets.erasureOrders = &tenantErasureOrders{}
	targets.erasureOrders.remember(deleted.Tenants.PurgeOrders)
	if answer := answerForAnErasureOrder(ctx, targets, id); !answer.Clean || answer.Remaining != 0 {
		t.Fatalf("B's kept records were reported as what A's erasure left: %+v", answer)
	}

	// The operator approves B's erasure: then it is erased.
	if err := cp.OrderPurge(id, b.Incarnation, now); err != nil {
		t.Fatal(err)
	}
	apply(controlPlaneConfigurationForTest(t, cp))
	if auditHeldForTest(dir, id) || targets.enrolled.IsAdmitted("device-of-b") {
		t.Fatal("B's approved erasure did not erase it")
	}
	if !auditHeldForTest(dir, "tenant_stays") {
		t.Fatal("another organization's audit went with the erasure")
	}
	targets.erasureOrders.remember(controlPlaneConfigurationForTest(t, cp).Tenants.PurgeOrders)
	if answer := answerForAnErasureOrder(ctx, targets, id); !answer.Clean {
		t.Fatalf("after B's erasure the node does not answer clean: %+v", answer)
	}
	// Records of B written again after its erasure are what B's erasure left, and are answered so.
	writeAuditForTest(t, dir, id)
	if answer := answerForAnErasureOrder(ctx, targets, id); answer.Clean {
		t.Fatal("records of the erased lifetime written again were not reported")
	}
}

// Final review of 2026-11-20: where the control plane sends another lifetime of an organization and no erasure of the
// lifetime held here is approved, the Edge keeps that lifetime's records, stops it — it is no longer live here — and
// does not take up the later one. An erasure order of it that is not signed changes nothing; a signed one erases it,
// and the later lifetime is then taken up.
func TestAnotherLifetimeWaitsForTheErasureOfTheOneHeld(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	const id = "tenant_gone"
	edge, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "edge.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	earlier := adminTenantModel{TenantID: id, DisplayName: id, Status: "active", Incarnation: "the-earlier"}
	if _, err := edge.Put(withTheIncarnationsCarried(ctx), earlier, now); err != nil {
		t.Fatal(err)
	}
	targets, dir := purgeTargetsForTest(t, "operator")
	targets.tenantModels, targets.policyStore = edge, policy.NewStore(nil)
	later := adminTenantModel{TenantID: id, DisplayName: id, Status: "active", Incarnation: "the-later"}
	stays := adminTenantModel{TenantID: "tenant_stays", DisplayName: "tenant_stays", Status: "active", Incarnation: "stays"}
	orderOfTheEarlier := []tenantPurgeOrder{{TenantID: id, Incarnation: "the-earlier"}}

	laterDevice := &enrolledInventoryBundle{Entries: []enrolledinventory.Entry{{Identity: "device-of-the-later", Enabled: true, TenantID: id},
		{Identity: "device-gone", Enabled: true, TenantID: id}, {Identity: "device-stays", Enabled: true, TenantID: "tenant_stays"}}}
	for _, payload := range []configBundlePayload{
		{signatureVerified: true, Tenants: &tenantModelBundle{Tenants: []adminTenantModel{later, stays}}, Enrolled: laterDevice},
		{signatureVerified: true, Tenants: &tenantModelBundle{Tenants: []adminTenantModel{later, stays}, PurgeOrders: []tenantPurgeOrder{{TenantID: id}}}},
		{signatureVerified: false, Tenants: &tenantModelBundle{Tenants: []adminTenantModel{later, stays}, PurgeOrders: orderOfTheEarlier}},
	} {
		_, _ = (configBundleSource{}).apply(payload, targets)
		l, _ := edge.OrganizationLifetime(ctx, id)
		if l.Incarnation != "" || !l.Deleted || l.DeletedIncarnation != "the-earlier" {
			t.Fatalf("signed=%v orders=%v: the earlier lifetime was not stopped, or the later one was taken up: %+v",
				payload.signatureVerified, payload.Tenants.PurgeOrders, l)
		}
		if !auditHeldForTest(dir, id) || !targets.enrolled.IsAdmitted("device-gone") {
			t.Fatalf("signed=%v orders=%v: the earlier lifetime's records were erased without an approved erasure",
				payload.signatureVerified, payload.Tenants.PurgeOrders)
		}
		if live, _ := edge.OrganizationLifetime(ctx, "tenant_stays"); live.Incarnation != "stays" {
			t.Fatal("another organization waited with this one")
		}
		if payload.Enrolled != nil && (targets.enrolled.IsAdmitted("device-of-the-later") || !targets.enrolled.IsAdmitted("device-stays")) {
			t.Fatal("the waiting organization's device was applied, or another organization's was not")
		}
	}

	_, _ = (configBundleSource{}).apply(configBundlePayload{signatureVerified: true,
		Tenants: &tenantModelBundle{Tenants: []adminTenantModel{later, stays}, PurgeOrders: orderOfTheEarlier},
		Enrolled: &enrolledInventoryBundle{Entries: []enrolledinventory.Entry{{Identity: "device-of-the-later", Enabled: true, TenantID: id},
			{Identity: "device-stays", Enabled: true, TenantID: "tenant_stays"}}}}, targets)
	if l, _ := edge.OrganizationLifetime(ctx, id); l.Incarnation != "the-later" {
		t.Fatalf("the later lifetime was not taken up once the earlier one's erasure was approved: %+v", l)
	}
	if auditHeldForTest(dir, id) || targets.enrolled.IsAdmitted("device-gone") {
		t.Fatal("the earlier lifetime's approved erasure did not erase it")
	}
	if !targets.enrolled.IsAdmitted("device-of-the-later") {
		t.Fatal("the later lifetime's device, carried with it, was not applied")
	}
}

// Final re-review of 2026-11-20: an Edge that holds no record of an organization — it never served it — takes the
// lifetime the control plane recorded deleted as the one what it was sent belongs to: B's device, sent with B's
// deletion, is not erased by A's order.
func TestAnOrderOfAnotherLifetimeLeavesWhatAFreshEdgeWasSent(t *testing.T) {
	now := time.Now()
	const id = "tenant_gone"
	edge, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "edge.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	targets, _ := purgeTargetsForTest(t, "operator")
	targets.tenantModels, targets.policyStore = edge, policy.NewStore(nil)
	_, _ = (configBundleSource{}).apply(configBundlePayload{signatureVerified: true, Tenants: &tenantModelBundle{
		Deleted:     []tenantDeletion{{TenantID: id, Incarnation: "lifetime-b"}},
		PurgeOrders: []tenantPurgeOrder{{TenantID: id, Incarnation: "lifetime-a"}}},
		Enrolled: &enrolledInventoryBundle{Entries: []enrolledinventory.Entry{{Identity: "device-of-b", Enabled: true, TenantID: id}}}}, targets)
	if !targets.enrolled.IsAdmitted("device-of-b") {
		t.Fatal("A's order erased what this Edge was sent of B")
	}
}

// Final review of 2026-11-20, on a real PostgreSQL: an erasure order is kept for each lifetime of an organization —
// the order of A stays when B is made, deleted and erased under the same id — and ordering one lifetime again is the
// same order.
func TestAnErasureOrderIsKeptForEachLifetimeOnPostgres(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	const id = "order-per-lifetime"
	cp := tenantRegistryOnPostgresForTest(t, ctx, "", id)
	a, err := cp.Put(ctx, adminTenantModel{TenantID: id, Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.DeleteTheIncarnation(ctx, id, a.Incarnation); err != nil {
		t.Fatal(err)
	}
	// Not made again while A's records are kept (final re-review of 2026-11-20).
	if _, err := cp.Put(ctx, adminTenantModel{TenantID: id, Status: "active"}, now); !errors.Is(err, errEarlierLifetimeNotErased) {
		t.Fatalf("the id was made again while A's records are kept: %v", err)
	}
	if err := cp.seedBundleTenant(ctx, model.PolicyBundle{TenantID: id}, now); err != nil {
		t.Fatalf("a start-up stopped on an organization deleted with its records kept: %v", err)
	}
	if l, _ := cp.OrganizationLifetime(ctx, id); l.Incarnation != "" {
		t.Fatalf("the start-up made the deleted organization again: %+v", l)
	}
	if err := cp.OrderPurge(id, a.Incarnation, now); err != nil {
		t.Fatal(err)
	}
	b, err := cp.Put(ctx, adminTenantModel{TenantID: id, Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.DeleteTheIncarnation(ctx, id, b.Incarnation); err != nil {
		t.Fatal(err)
	}
	ordersOf := func() ([]tenantPurgeOrder, error) {
		all, err := cp.PurgeOrdersChecked(ctx)
		var mine []tenantPurgeOrder
		for _, o := range all {
			if o.TenantID == id {
				mine = append(mine, o)
			}
		}
		return mine, err
	}
	if orders, err := ordersOf(); err != nil || len(orders) != 1 || orders[0].Incarnation != a.Incarnation {
		t.Fatalf("after B's deletion, the orders are %+v (%v), not A's alone", orders, err)
	}
	// A control plane node's own registry says the lifetime it holds deleted is B's: A's order does not reach B's
	// records kept in the shared database.
	if held, live, _, judged, err := theLifetimeHeldHere(ctx, cp, id); err != nil || !judged || live || held != b.Incarnation {
		t.Fatalf("the registry says it holds %q (live %v, judged %v, %v), not B deleted", held, live, judged, err)
	}
	if anOrderIsOfTheLifetimeHeldHere(a.Incarnation, b.Incarnation) {
		t.Fatal("A's order is read as an order of B")
	}
	for range 2 {
		if err := cp.OrderPurge(id, b.Incarnation, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	orders, err := ordersOf()
	if err != nil || len(orders) != 2 {
		t.Fatalf("the orders are %+v (%v), not one for each lifetime", orders, err)
	}
	named := map[string]bool{}
	for _, o := range orders {
		named[o.Incarnation] = o.TenantID == id
	}
	if !named[a.Incarnation] || !named[b.Incarnation] {
		t.Fatalf("the orders %+v are not of A and B", orders)
	}
	if !tenantPurgeOrderOfTheLifetimeStands(cp, id, b.Incarnation) || tenantPurgeOrderOfTheLifetimeStands(cp, id, "another") {
		t.Fatal("the order of a lifetime is not read back as that lifetime's")
	}
}

// Final re-review of 2026-11-20, P1: an erasure names the lifetime that was deleted. A is deleted and erased, B is
// made under the same id and only deleted. An erasure sent again for A — naming no lifetime (428), or naming A's
// (412) — orders nothing for B, and B's records are kept; the footprint of the deleted organization shows the
// lifetime an erasure names. The id is not made again while B's records are kept (409).
func TestAnErasureSentAgainForAnEarlierLifetimeApprovesNothingOfTheLater(t *testing.T) {
	const operator, token, id = "tenant_operator_001", "an-operators-token", "tenant_reused"
	now := time.Now().UTC()
	auth := newAdminAuthStore()
	auth.UpsertPrincipal(adminPrincipal{ID: "op", TenantID: operator, Roles: []string{"super_admin"}, Status: "active"})
	auth.UpsertAPIToken(adminAPIToken{ID: "op-token", TokenHash: adminTokenHash(token), CreatedByAdminPrincipalID: "op", TenantID: operator,
		Roles: []string{"super_admin"}, Scopes: []string{"*"}, Status: "active", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)})
	tenants, err := openAdminTenantModelStore(model.PolicyBundle{}, now, filepath.Join(t.TempDir(), "tenants.json"), operator)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writer, err := logs.NewWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	cp := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), AdminAuth: auth, TenantModelStore: tenants, OperatorTenantID: operator, Writer: writer})
	call := func(method, path string, body any) (int, []byte) {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		cp.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}
	a, err := tenants.Put(context.Background(), adminTenantModel{TenantID: id, Status: "active"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if code, raw := call(http.MethodDelete, deletePathForTest(t, tenants, id), nil); code != http.StatusOK {
		t.Fatalf("delete A: %d %s", code, raw)
	}
	if code, raw := call(http.MethodPost, "/admin/tenants/"+id+"/purge", map[string]string{"confirm_tenant_id": id, "incarnation": a.Incarnation}); code != http.StatusOK {
		t.Fatalf("erase A: %d %s", code, raw)
	}
	b, err := tenants.Put(context.Background(), adminTenantModel{TenantID: id, Status: "active"}, now)
	if err != nil {
		t.Fatalf("B was not made once A's erasure was ordered: %v", err)
	}
	if code, raw := call(http.MethodDelete, deletePathForTest(t, tenants, id), nil); code != http.StatusOK {
		t.Fatalf("delete B: %d %s", code, raw)
	}
	writeAuditForTest(t, dir, id)

	for _, sent := range []struct {
		body map[string]string
		want int
	}{
		{map[string]string{"confirm_tenant_id": id}, http.StatusPreconditionRequired},
		{map[string]string{"confirm_tenant_id": id, "incarnation": a.Incarnation}, http.StatusPreconditionFailed},
	} {
		if code, raw := call(http.MethodPost, "/admin/tenants/"+id+"/purge", sent.body); code != sent.want {
			t.Fatalf("an erasure sent again for A (%v): %d %s", sent.body, code, raw)
		}
		if tenantPurgeOrderOfTheLifetimeStands(tenants, id, b.Incarnation) {
			t.Fatalf("an erasure sent again for A (%v) ordered B's", sent.body)
		}
		if !auditHeldForTest(dir, id) {
			t.Fatalf("an erasure sent again for A (%v) erased B's records", sent.body)
		}
	}
	// The footprint of the deleted organization shows the lifetime an erasure of it names.
	code, raw := call(http.MethodGet, "/admin/tenants/"+id+"/data-footprint", nil)
	var footprint adminTenantFootprint
	if err := json.Unmarshal(raw, &footprint); err != nil || code != http.StatusOK || footprint.DeletedIncarnation != b.Incarnation {
		t.Fatalf("the footprint does not show B's lifetime: %d %s", code, raw)
	}
	// The id is not made again while B's records are kept.
	if _, err := tenants.Put(context.Background(), adminTenantModel{TenantID: id, Status: "active"}, now); !errors.Is(err, errEarlierLifetimeNotErased) {
		t.Fatalf("the id was made again while B's records are kept: %v", err)
	}
	// Named, B's erasure is ordered, and the id can be made again.
	if code, raw := call(http.MethodPost, "/admin/tenants/"+id+"/purge", map[string]string{"confirm_tenant_id": id, "incarnation": b.Incarnation}); code != http.StatusOK {
		t.Fatalf("erase B: %d %s", code, raw)
	}
	if auditHeldForTest(dir, id) {
		t.Fatal("B's approved erasure left its records")
	}
	if _, err := tenants.Put(context.Background(), adminTenantModel{TenantID: id, Status: "active"}, now); err != nil {
		t.Fatalf("the id was not made again once B's erasure was ordered: %v", err)
	}
}
