package main

import (
	"io"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/model"
)

// Review R3-3 and R3-4 (2026-12-18). Ways a device group's allow or block still reached the wrong devices after
// R2-4: an editor opened from a list read before a rename, two renames of one group at once, a group an earlier
// version let take the name "*", and an enrolment-token form opened before a rename.

func TestAnExceptionListedBeforeARenameIsNotSavedOntoTheNewGroupOfTheOldName(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	if err := f.incoming.SetServerInitiatedEnabledConfirmed(namedGroupTenant, true); err != nil {
		t.Fatal(err)
	}
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_allow", SourceServer: "10.0.9.9", DeviceGroup: "Finance", Mode: "allow", Protocol: "tcp", Port: 3389,
		BusinessOwner: "facilities", ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)})
	// The list is read: the exception is on Finance. Then, elsewhere, Finance becomes Accounting and a new Finance is made.
	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"}); code != 200 {
		t.Fatalf("rename: %d %v", code, body)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	newFinance, err := f.ledger.CreateGroup("Finance", namedGroupTenant, "", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ledger.EnrollGroup("laptop-newfin", namedGroupTenant, "Finance", "", now); err != nil {
		t.Fatal(err)
	}
	// The editor is opened from the old list: its group list is fresh, so the row's "Finance" is the NEW group's id.
	exception := map[string]any{"id": "in_allow", "source_server": "10.0.9.9", "device_group": "Finance", "device_group_id": newFinance.ID,
		"previous_device_group": "Finance", "business_owner": "it", "mode": "allow", "protocol": "tcp", "port": 3389,
		"expires_at": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 409 || body["code"] != incomingDeviceGroupStaleCode {
		t.Fatalf("a save from a list read before the rename: %d %v", code, body)
	}
	if got := f.incomingGroup(t, namedGroupTenant, "in_allow"); got != "Accounting" {
		t.Fatalf("a refused save moved the exception to %q", got)
	}
	if got := rulesFor(f.deviceExport(t, "laptop-newfin")); len(got) != 0 {
		t.Fatalf("the new group of the old name received %v", got)
	}
	if got := rulesFor(f.deviceExport(t, "laptop-fin")); len(got) != 1 {
		t.Fatalf("the renamed group's device lost its allow: %v", got)
	}
	// The list reloaded: the exception is listed on Accounting, and saving it there is accepted.
	exception["device_group"], exception["device_group_id"], exception["previous_device_group"] = "Accounting", f.finance.ID, "Accounting"
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 200 {
		t.Fatalf("a save from the reloaded list: %d %v", code, body)
	}
	// Moving it to the new Finance on purpose, from a list that shows where it is, is a choice and is accepted.
	exception["device_group"], exception["device_group_id"] = "Finance", newFinance.ID
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 200 {
		t.Fatalf("a deliberate move: %d %v", code, body)
	}
	if got := f.incomingGroup(t, namedGroupTenant, "in_allow"); got != "Finance" {
		t.Fatalf("the deliberate move left the exception on %q", got)
	}
}

func TestAGroupCalledStarFromBeforeIsNotEveryDevice(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	if err := f.incoming.SetServerInitiatedEnabledConfirmed(namedGroupTenant, true); err != nil {
		t.Fatal(err)
	}
	// An earlier version let a group take the name "*"; the registry still holds it.
	now := time.Now().UTC().Format(time.RFC3339)
	groups := append(f.ledger.ListGroups(), enrolledinventory.Group{ID: "dg_legacy_star", TenantID: namedGroupTenant, Name: "*", CreatedAt: now})
	f.ledger.ReplaceAllGroups(groups, now)
	exception := map[string]any{"id": "in_star", "source_server": "10.0.7.7", "device_group": "*", "device_group_id": "dg_legacy_star",
		"business_owner": "it", "mode": "allow", "protocol": "tcp", "port": 3389,
		"expires_at": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 409 || body["code"] != incomingDeviceGroupStaleCode {
		t.Fatalf("the old \"*\" group chosen by its id: %d %v", code, body)
	}
	if got := rulesFor(f.deviceExport(t, "laptop-fin")); len(got) != 0 {
		t.Fatalf("a Finance device received %v", got)
	}
	// Every device is chosen without an id, as before.
	delete(exception, "device_group_id")
	if code, body := call("POST", "/admin/legacy-exceptions", exception); code != 200 {
		t.Fatalf("every device, chosen without an id: %d %v", code, body)
	}
	// No token can name it either.
	if code, body := call("POST", "/admin/enrolment-tokens", map[string]any{"label": "kit", "group": "*", "group_id": "dg_legacy_star", "expires_in_hours": 24}); code != 409 || body["code"] != "device_group_reserved" {
		t.Fatalf("a token for the old \"*\" group: %d %v", code, body)
	}
}

func TestTwoRenamesAtOnceLeaveNothingOnTheMiddleName(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_allow", SourceServer: "10.0.9.9", DeviceGroup: "Finance", Mode: "allow", Protocol: "tcp", Port: 3389})
	h := f.server(t)

	// The first rename's body is still arriving when the second rename completes.
	pr, pw := io.Pipe()
	req := httptest.NewRequest("PATCH", "/admin/device-groups/"+f.finance.ID, pr)
	req.Header.Set("Authorization", "Bearer steering-review-token")
	req.Header.Set("Content-Type", "application/json")
	first := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { h.ServeHTTP(first, req); close(done) }()
	// Let the first request read the group and start on its body.
	if _, err := pw.Write([]byte(`{"name":`)); err != nil {
		t.Fatal(err)
	}
	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"}); code != 200 {
		t.Fatalf("the second rename: %d %v", code, body)
	}
	if _, err := pw.Write([]byte(`"Budget"}`)); err != nil {
		t.Fatal(err)
	}
	pw.Close()
	<-done
	if first.Code != 200 {
		t.Fatalf("the first rename: %d %s", first.Code, first.Body.String())
	}
	g, ok := f.ledger.GroupByID(f.finance.ID)
	if !ok || g.Name != "Budget" {
		t.Fatalf("the group is %+v", g)
	}
	if got := f.incomingGroup(t, namedGroupTenant, "in_allow"); got != "Budget" {
		t.Fatalf("the exception was left on %q, a name the group no longer has", got)
	}
	if got := f.scopeOf(t, "sx_fin", namedGroupTenant); got != "Budget" {
		t.Fatalf("the exclusion was left on %q", got)
	}
}

func TestATokenFormOpenedBeforeARenameIssuesNothingForTheOldName(t *testing.T) {
	f, call := newNamedGroupFixture(t)
	if code, body := call("PATCH", "/admin/device-groups/"+f.finance.ID, map[string]any{"name": "Accounting"}); code != 200 {
		t.Fatalf("rename: %d %v", code, body)
	}
	// The form was opened before the rename: Finance, by its id.
	stale := map[string]any{"label": "kit", "group": "Finance", "group_id": f.finance.ID, "expires_in_hours": 24}
	if code, body := call("POST", "/admin/enrolment-tokens", stale); code != 409 || body["code"] != "device_group_changed" {
		t.Fatalf("a token from a form opened before the rename: %d %v", code, body)
	}
	// A newer group given the old name does not make the old form's choice right.
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := f.ledger.CreateGroup("Finance", namedGroupTenant, "", "", now); err != nil {
		t.Fatal(err)
	}
	if code, body := call("POST", "/admin/enrolment-tokens", stale); code != 409 || body["code"] != "device_group_changed" {
		t.Fatalf("a token from the old form after a new group took the name: %d %v", code, body)
	}
	if n := len(f.tokens.List(namedGroupTenant)); n != 0 {
		t.Fatalf("%d tokens were issued", n)
	}
	// The API, naming a group nobody has.
	if code, body := call("POST", "/admin/enrolment-tokens", map[string]any{"label": "kit", "group": "Nope", "expires_in_hours": 24}); code != 409 || body["code"] != "device_group_unknown" {
		t.Fatalf("a token for a group nobody has: %d %v", code, body)
	}
	// A form opened after the rename: the token names the group as the registry spells it.
	if code, body := call("POST", "/admin/enrolment-tokens", map[string]any{"label": "kit", "group": "accounting", "group_id": f.finance.ID, "expires_in_hours": 24}); code != 200 {
		t.Fatalf("a token from a form opened after the rename: %d %v", code, body)
	}
	toks := f.tokens.List(namedGroupTenant)
	if len(toks) != 1 || toks[0].Group != "Accounting" {
		t.Fatalf("tokens: %+v", toks)
	}
}

func TestADeleteWaitingOnARenameChecksTheNewName(t *testing.T) {
	f, _ := newNamedGroupFixture(t)
	f.addIncoming(t, namedGroupTenant, model.LegacyException{ID: "in_allow", SourceServer: "10.0.9.9", DeviceGroup: "Finance", Mode: "allow", Protocol: "tcp", Port: 3389})
	h := f.server(t)

	// A rename holds the lock while the delete arrives. Forced, so the group's device is not what refuses it. The
	// test knows the delete has reached the lock (it does not wait a while and hope): the handlers take the lock
	// through deviceGroupNamesLock, which here says so before it waits on the same mutex.
	deviceGroupNamesMu.Lock()
	arrived := make(chan struct{})
	previous := deviceGroupNamesLock
	deviceGroupNamesLock = &aLockThatSaysWhenItIsReached{inner: &deviceGroupNamesMu, reached: arrived}
	t.Cleanup(func() { deviceGroupNamesLock = previous })
	req := httptest.NewRequest("DELETE", "/admin/device-groups/"+f.finance.ID+"?force=true", nil)
	req.Header.Set("Authorization", "Bearer steering-review-token")
	res := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { h.ServeHTTP(res, req); close(done) }()
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		deviceGroupNamesMu.Unlock()
		t.Fatal("the delete never reached the lock")
	}
	ctx, now := t.Context(), time.Now().UTC()
	if _, _, err := f.exclusions.RenameDeviceGroup(namedGroupTenant, "Finance", "Accounting", now); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.rollout.RenameWaveGroupContext(ctx, namedGroupTenant, "Finance", "Accounting", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.incoming.RenameLegacyExceptionDeviceGroupContext(ctx, namedGroupTenant, "Finance", "Accounting"); err != nil {
		t.Fatal(err)
	}
	name := "Accounting"
	if _, _, err := f.ledger.UpdateGroupContext(ctx, f.finance.ID, namedGroupTenant, &name, nil, nil, now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	deviceGroupNamesMu.Unlock()
	<-done

	if res.Code != 409 {
		t.Fatalf("a delete that waited on a rename: %d %s", res.Code, res.Body.String())
	}
	if _, ok := f.ledger.GroupByID(f.finance.ID); !ok {
		t.Fatal("the renamed group was deleted while its exception, exclusions and wave still name it")
	}
}

// Review R4-3: the device settings screen offered groups by name only, so the tokens it issued and the bundles it
// made named the group by name, and a new group given an old name took the device. Each group now comes with its
// id, which the screen sends back with the name (the issuance checks both, TestATokenFormOpenedBeforeARename…).
func TestTheDeviceSettingsOfferEachGroupWithItsID(t *testing.T) {
	ledger := enrolledinventory.NewLedger()
	now := time.Now().UTC().Format(time.RFC3339)
	finance, err := ledger.CreateGroup("Finance", namedGroupTenant, "", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.CreateGroup("Elsewhere", "tenant_other", "", "", now); err != nil {
		t.Fatal(err)
	}
	got := agentProfileGroups(serverConfig{EnrolledLedger: ledger}, namedGroupTenant)
	if len(got) != 1 || got[0]["id"] != finance.ID || got[0]["name"] != "Finance" {
		t.Fatalf("groups offered: %v, want Finance with id %s only", got, finance.ID)
	}
}

// aLockThatSaysWhenItIsReached closes reached the first time a handler asks for the lock, then waits on the same
// mutex as every other handler.
type aLockThatSaysWhenItIsReached struct {
	inner   sync.Locker
	reached chan struct{}
	once    sync.Once
}

func (l *aLockThatSaysWhenItIsReached) Lock() {
	l.once.Do(func() { close(l.reached) })
	l.inner.Lock()
}

func (l *aLockThatSaysWhenItIsReached) Unlock() { l.inner.Unlock() }
