package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/idpregistry"
	"github.com/lantern-networks/dsse-core/model"
)

// Review R2-3 (2026-12-18). Two providers of one organization listed the subject tanaka for two people, Eng's and
// Ops's. Deleting the Ops provider left Ops's tanaka on the list as active, read like a person added by hand, and
// Eng's tanaka took on Ops as a department. The owner chose that a deleted provider's people leave the list with it.
func TestADeletedIdPsPeopleLeaveTheList(t *testing.T) {
	eng, ops := "Eng", "Ops"
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "e-tanaka", Source: "idp-e", Subject: "tanaka", Department: &eng, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "o-tanaka", Source: "idp-o", Subject: "tanaka", Department: &ops, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "o-sato", Source: "idp-o", Subject: "sato", Department: &ops, Status: "active"},
		model.HumanIdentity{TenantID: "tenant_other", ID: "x-tanaka", Source: "idp-o", Subject: "tanaka", Department: &ops, Status: "active"},
	)
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-eng", "tanaka", "idp-e")
	authTestAssign(t, reg, personTestTenant, "dev-ops", "tanaka", "idp-o")
	ask := func(device string) model.DecisionRequest {
		return newSteeredPersonResolver(reg, directory).enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant}, personTestTenant, device, testAuthPrincipal, time.Now())
	}
	// Both providers list tanaka: each tanaka is their own provider's, in their own department only.
	for device, want := range map[string][]string{"dev-eng": {"Eng"}, "dev-ops": {"Ops"}} {
		if got := ask(device); got.SteeredPersonUnknown || !slices.Equal(got.UserGroups, want) {
			t.Fatalf("%s while both providers list tanaka: unknown=%t groups=%v", device, got.SteeredPersonUnknown, got.UserGroups)
		}
	}

	mux := http.NewServeMux()
	registerIdPConnectionsAdmin(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, reg, "", func(*http.Request, string, string, string) {}, nil, directory)
	w := libraryRequest(mux, "DELETE", "/admin/idp-connections/idp-o", "", personTestTenant)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != 200 || body["removed_people"] != float64(2) {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	rows, err := directory.List(context.Background(), personTestTenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rows {
		if want := map[string]string{"e-tanaka": "active", "o-tanaka": "deleted", "o-sato": "deleted"}[p.ID]; p.Status != want {
			t.Fatalf("%s is %q, want %q", p.ID, p.Status, want)
		}
	}
	if others, _ := directory.List(context.Background(), "tenant_other"); len(others) != 1 || others[0].Status != "active" {
		t.Fatalf("another organization's person of that provider id was touched: %+v", others)
	}
	// Eng's tanaka is their own person again, in Eng only.
	if got := ask("dev-eng"); got.SteeredPersonUnknown || got.SteeredPersonSubject != "tanaka" || !slices.Equal(got.UserGroups, []string{"Eng"}) {
		t.Fatalf("Eng's tanaka after the delete: %q unknown=%t groups=%v", got.SteeredPersonSubject, got.SteeredPersonUnknown, got.UserGroups)
	}
	// The deleted provider's assignment went with it.
	if got := ask("dev-ops"); !got.SteeredPersonUnknown {
		t.Fatalf("the deleted provider's device still has a person: %q %v", got.SteeredPersonSubject, got.UserGroups)
	}
}

// When its people cannot be taken off the list, the connection stays.
func TestAnIdPWhosePeopleCannotLeaveIsNotDeleted(t *testing.T) {
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-ops", "tanaka", "idp-o")
	mux := http.NewServeMux()
	registerIdPConnectionsAdmin(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, reg, "", func(*http.Request, string, string, string) {}, nil, aDirectoryThatCannotBeRead{})
	if w := libraryRequest(mux, "DELETE", "/admin/idp-connections/idp-o", "", personTestTenant); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("delete with an unreadable list: %d %s", w.Code, w.Body)
	}
	if _, ok := reg.Get(personTestTenant, "idp-o"); !ok {
		t.Fatal("the connection was deleted with its people still on the list")
	}
}

type aDirectoryThatCannotBeRead struct {
	humanidentity.HumanIdentityDirectoryRuntimeStore
}

func (aDirectoryThatCannotBeRead) List(context.Context, string, ...humanidentity.HumanIdentityDirectoryListOptions) ([]model.HumanIdentity, error) {
	return nil, errors.New("directory unavailable")
}

// Review R3-2 (2026-12-18). A delete the registry refuses, or cannot save, leaves the provider's people where they were.
func TestARefusedIdPDeleteLeavesItsPeopleOnTheList(t *testing.T) {
	ops := "Ops"
	directory := &aDirectoryThatCountsWrites{HumanIdentityDirectoryStore: humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "o-tanaka", Source: "idp-o", Subject: "tanaka", Department: &ops, Status: "active"},
	)}
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-eng", "tanaka", "idp-e")
	authTestAssign(t, reg, personTestTenant, "dev-ops", "tanaka", "idp-o")
	if err := reg.SetDefault(personTestTenant, "idp-o"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerIdPConnectionsAdmin(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, reg, "", func(*http.Request, string, string, string) {}, nil, directory)
	// The default, while another connection remains.
	if w := libraryRequest(mux, "DELETE", "/admin/idp-connections/idp-o", "", personTestTenant); w.Code != http.StatusBadRequest {
		t.Fatalf("delete of the default: %d %s", w.Code, w.Body)
	}
	if p, ok := personByID(t, directory, "o-tanaka"); !ok || p.Status != "active" {
		t.Fatalf("a refused delete took its person off the list: %+v", p)
	}
	if directory.writes != 0 {
		t.Fatalf("a delete refused for being the default wrote to the list %d times", directory.writes)
	}
	if _, ok := reg.Get(personTestTenant, "idp-o"); !ok {
		t.Fatal("the default connection was deleted")
	}
}

func TestAnIdPThatCannotBeSavedAsDeletedGetsItsPeopleBack(t *testing.T) {
	ops := "Ops"
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "o-tanaka", Source: "idp-o", Subject: "tanaka", Department: &ops, Status: "active"},
	)
	reg := idpregistry.NewStore()
	saved := &aPersisterThatCanStop{}
	if err := reg.SetPersister(saved); err != nil {
		t.Fatal(err)
	}
	authTestAssign(t, reg, personTestTenant, "dev-ops", "tanaka", "idp-o")
	saved.stopped = true
	mux := http.NewServeMux()
	registerIdPConnectionsAdmin(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, reg, "", func(*http.Request, string, string, string) {}, nil, directory)
	if w := libraryRequest(mux, "DELETE", "/admin/idp-connections/idp-o", "", personTestTenant); w.Code == http.StatusOK {
		t.Fatalf("a delete that could not be saved: %d %s", w.Code, w.Body)
	}
	if _, ok := reg.Get(personTestTenant, "idp-o"); !ok {
		t.Fatal("the connection is gone")
	}
	if p, ok := personByID(t, directory, "o-tanaka"); !ok || p.Status != "active" {
		t.Fatalf("the kept connection's person stayed off the list: %+v", p)
	}
}

type aPersisterThatCanStop struct {
	data    []byte
	stopped bool
}

func (p *aPersisterThatCanStop) Load() ([]byte, error) { return p.data, nil }
func (p *aPersisterThatCanStop) Save(b []byte) error {
	if p.stopped {
		return errors.New("storage unavailable")
	}
	p.data = append([]byte(nil), b...)
	return nil
}

func personByID(t *testing.T, directory humanidentity.HumanIdentityDirectoryRuntimeStore, id string) (model.HumanIdentity, bool) {
	t.Helper()
	rows, err := directory.List(context.Background(), personTestTenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rows {
		if p.ID == id {
			return p, true
		}
	}
	return model.HumanIdentity{}, false
}

type aDirectoryThatCountsWrites struct {
	*humanidentity.HumanIdentityDirectoryStore
	writes int
}

func (d *aDirectoryThatCountsWrites) Upsert(ctx context.Context, p model.HumanIdentity, tenant string, now time.Time) (model.HumanIdentity, error) {
	d.writes++
	return d.HumanIdentityDirectoryStore.Upsert(ctx, p, tenant, now)
}

// Review R3-2 (2026-12-18), the reviewer's table: an allow written for IdP A's kim, while only A listed kim. IdP B then
// lists another kim, and A is deleted. B's kim never takes A's kim's allow.
func TestAnAllowForOneIdPsPersonNeverPassesToAnothers(t *testing.T) {
	eng := "Eng"
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "a-kim", Source: "idp-a", Subject: "kim", Department: &eng, Status: "active"},
	)
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-a", "kim", "idp-a")
	allow := decision.EastWestRule{ID: "allow-a-kim", SourcePeople: []model.PersonRef{{Source: "idp-a", Subject: "kim"}}, Destinations: []string{"db.internal"}, Mode: "allow"}
	admitted := func(device string) bool {
		req := newSteeredPersonResolver(reg, directory).enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant, Destination: "db.internal"}, personTestTenant, device, testAuthPrincipal, time.Now())
		_, ok := decision.MatchedEastWestRule([]decision.EastWestRule{allow}, req)
		return ok
	}
	if !admitted("dev-a") {
		t.Fatal("A's kim, whom the rule names, was not admitted")
	}
	// B lists another kim.
	if _, err := directory.Upsert(context.Background(), model.HumanIdentity{TenantID: personTestTenant, ID: "b-kim", Source: "idp-b", Subject: "kim", Department: &eng, Status: "active"}, personTestTenant, time.Now()); err != nil {
		t.Fatal(err)
	}
	authTestAssign(t, reg, personTestTenant, "dev-b", "kim", "idp-b")
	if !admitted("dev-a") || admitted("dev-b") {
		t.Fatalf("with both kims listed: A's admitted=%t, B's admitted=%t", admitted("dev-a"), admitted("dev-b"))
	}
	// B becomes the default and A is deleted.
	if err := reg.SetDefault(personTestTenant, "idp-b"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerIdPConnectionsAdmin(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, reg, "", func(*http.Request, string, string, string) {}, nil, directory)
	if w := libraryRequest(mux, "DELETE", "/admin/idp-connections/idp-a", "", personTestTenant); w.Code != 200 {
		t.Fatalf("delete A: %d %s", w.Code, w.Body)
	}
	if admitted("dev-b") {
		t.Fatal("B's kim took the allow written for A's kim")
	}
}
