package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	humanidentity "github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	nhi "github.com/lantern-networks/dsse-core/nhi"
)

// peopleDirectoryThatCanFail is the in-memory directory, with a switch that makes every read fail.
type peopleDirectoryThatCanFail struct {
	*humanidentity.HumanIdentityDirectoryStore
	failing bool
}

func (d *peopleDirectoryThatCanFail) List(ctx context.Context, tenantID string, options ...humanidentity.HumanIdentityDirectoryListOptions) ([]model.HumanIdentity, error) {
	if d.failing {
		return nil, errors.New("directory storage is down")
	}
	return d.HumanIdentityDirectoryStore.List(ctx, tenantID, options...)
}

// The two places a person is named: a service account's owner and the person a delegation acts for.
type personReferenceRoute struct {
	name    string
	path    string
	field   string
	stopped string
	body    func(id, person, status string) string
	stored  func(t *testing.T, handler http.Handler, id string) (person string, found bool)
}

var personReferenceRoutes = []personReferenceRoute{
	{
		name: "service account owner", path: "/admin/non-human-identities", field: "owner_user_id", stopped: "suspended",
		body: func(id, person, status string) string {
			return fmt.Sprintf(`{"id":%q,"name":"Build bot","nhi_type":"service_account","owner_user_id":%q,"status":%q}`, id, person, status)
		},
		stored: func(t *testing.T, handler http.Handler, id string) (string, bool) {
			t.Helper()
			rec := doAdmin(t, handler, http.MethodGet, "/admin/non-human-identities", "")
			if rec.Code != http.StatusOK {
				t.Fatalf("list accounts status = %d, body=%s", rec.Code, rec.Body.String())
			}
			var list nhi.ListResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
				t.Fatalf("decode accounts: %v", err)
			}
			for _, account := range list.Identities {
				if account.ID == id {
					return account.OwnerUserID, true
				}
			}
			return "", false
		},
	},
	{
		name: "delegation subject", path: "/admin/delegated-grants", field: "subject_user_id", stopped: "revoked",
		body: func(id, person, status string) string {
			return fmt.Sprintf(`{"id":%q,"subject_user_id":%q,"actor_nhi_id":"nhi_build_bot","tool_ids":["read_repo"],"status":%q}`, id, person, status)
		},
		stored: func(t *testing.T, handler http.Handler, id string) (string, bool) {
			t.Helper()
			rec := doAdmin(t, handler, http.MethodGet, "/admin/delegated-grants/"+id, "")
			if rec.Code == http.StatusNotFound {
				return "", false
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("read delegation status = %d, body=%s", rec.Code, rec.Body.String())
			}
			var grant adminDelegatedAccessGrant
			if err := json.Unmarshal(rec.Body.Bytes(), &grant); err != nil {
				t.Fatalf("decode delegation: %v", err)
			}
			return grant.SubjectUserID, true
		},
	},
}

func newPersonReferenceServer(t *testing.T, directory *peopleDirectoryThatCanFail) http.Handler {
	t.Helper()
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatalf("NewWriter returned error: %v", err)
	}
	t.Cleanup(func() { writer.Close() })
	return newServerWithConfig(serverConfig{
		Evaluator:       testEvaluator(),
		Writer:          writer,
		Registry:        connector.NewRegistry(),
		AdminAuth:       newAdminAuthStore(),
		HumanIdentities: directory,
		// The delegations here name this account; a delegation's account is checked too.
		NonHumanIdentities: serviceAccountsForTest(t, map[string][]string{testEvaluator().PolicyBundle.TenantID: {"nhi_build_bot"}}),
	})
}

func emptyPeopleDirectory() *peopleDirectoryThatCanFail {
	return &peopleDirectoryThatCanFail{HumanIdentityDirectoryStore: humanidentity.NewHumanIdentityDirectoryStore()}
}

// filledPeopleDirectory holds one active person, one suspended, one whose entry has expired, and an active person
// of another tenant.
func filledPeopleDirectory(t *testing.T) *peopleDirectoryThatCanFail {
	t.Helper()
	directory := emptyPeopleDirectory()
	fillPeopleDirectory(t, directory)
	return directory
}

func fillPeopleDirectory(t *testing.T, directory *peopleDirectoryThatCanFail) {
	t.Helper()
	now := time.Now().UTC()
	email := "alice@example.test"
	expired := now.Add(-time.Hour).Format(time.RFC3339)
	for _, person := range []model.HumanIdentity{
		{ID: "human_alice", TenantID: "tenant_lab_001", Subject: "alice", Email: &email, Source: "idp", Status: "active"},
		{ID: "human_carol", TenantID: "tenant_lab_001", Subject: "carol", Source: "idp", Status: "suspended"},
		{ID: "human_dave", TenantID: "tenant_lab_001", Subject: "dave", Source: "idp", Status: "active", ExpiresAt: &expired},
		{ID: "human_erin", TenantID: "tenant_other_001", Subject: "erin", Source: "idp", Status: "active"},
	} {
		if _, err := directory.HumanIdentityDirectoryStore.Upsert(context.Background(), person, person.TenantID, now); err != nil {
			t.Fatalf("seed directory %s: %v", person.ID, err)
		}
	}
}

func decodeSaveAnswer(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var answer map[string]any
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatalf("decode answer: %v; body=%s", err, body)
	}
	return answer
}

func TestAPersonNamedOnASaveIsAnActiveEntryOfThePeopleDirectory(t *testing.T) {
	for _, route := range personReferenceRoutes {
		t.Run(route.name, func(t *testing.T) {
			handler := newPersonReferenceServer(t, filledPeopleDirectory(t))
			// The directory id, the subject and the email all name the same active person.
			for i, person := range []string{"alice", "human_alice", "alice@example.test"} {
				id := fmt.Sprintf("record_known_%d", i)
				rec := doAdmin(t, handler, http.MethodPost, route.path, route.body(id, person, "active"))
				if rec.Code != http.StatusOK {
					t.Fatalf("save naming %q status = %d, want 200; body=%s", person, rec.Code, rec.Body.String())
				}
				if answer := decodeSaveAnswer(t, rec.Body.Bytes()); answer["person_unverified"] != nil {
					t.Fatalf("a checked person is reported unverified: %s", rec.Body.String())
				}
				if stored, found := route.stored(t, handler, id); !found || stored != person {
					t.Fatalf("stored person = %q (found %v), want %q", stored, found, person)
				}
			}
		})
	}
}

func TestAPersonWhoIsNotAnActiveEntryOfThePeopleDirectoryIsRefused(t *testing.T) {
	for _, route := range personReferenceRoutes {
		t.Run(route.name, func(t *testing.T) {
			handler := newPersonReferenceServer(t, filledPeopleDirectory(t))
			// Unknown, suspended, expired, and a person of another tenant.
			for i, person := range []string{"bob", "carol", "dave", "erin"} {
				id := fmt.Sprintf("record_unknown_%d", i)
				rec := doAdmin(t, handler, http.MethodPost, route.path, route.body(id, person, "active"))
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("save naming %q status = %d, want 400; body=%s", person, rec.Code, rec.Body.String())
				}
				answer := decodeSaveAnswer(t, rec.Body.Bytes())
				message, _ := answer["error"].(string)
				if answer["code"] != "person_not_in_directory" || answer["field"] != route.field || answer["value"] != person || !strings.Contains(message, `"`+person+`"`) {
					t.Fatalf("refusal does not name what was not found: %s", rec.Body.String())
				}
				if _, found := route.stored(t, handler, id); found {
					t.Fatalf("a refused save of %q was stored", person)
				}
			}
		})
	}
}

func TestAnEmptyPeopleDirectoryAcceptsTheSaveAndSaysThePersonWasNotChecked(t *testing.T) {
	for _, route := range personReferenceRoutes {
		t.Run(route.name, func(t *testing.T) {
			handler := newPersonReferenceServer(t, emptyPeopleDirectory())
			rec := doAdmin(t, handler, http.MethodPost, route.path, route.body("record_unchecked", "bob", "active"))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			if answer := decodeSaveAnswer(t, rec.Body.Bytes()); answer["person_unverified"] != true {
				t.Fatalf("answer does not say the person was not checked: %s", rec.Body.String())
			}
			if stored, found := route.stored(t, handler, "record_unchecked"); !found || stored != "bob" {
				t.Fatalf("stored person = %q (found %v), want bob", stored, found)
			}
		})
	}
}

func TestAPeopleDirectoryThatCannotBeReadRefusesTheSaveWith503AndSavesNothing(t *testing.T) {
	for _, route := range personReferenceRoutes {
		t.Run(route.name, func(t *testing.T) {
			directory := filledPeopleDirectory(t)
			handler := newPersonReferenceServer(t, directory)
			directory.failing = true
			rec := doAdmin(t, handler, http.MethodPost, route.path, route.body("record_outage", "alice", "active"))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503; body=%s", rec.Code, rec.Body.String())
			}
			if answer := decodeSaveAnswer(t, rec.Body.Bytes()); answer["code"] != "people_directory_unavailable" {
				t.Fatalf("answer = %s, want code people_directory_unavailable", rec.Body.String())
			}
			directory.failing = false
			if _, found := route.stored(t, handler, "record_outage"); found {
				t.Fatal("a save the directory could not check was stored")
			}
		})
	}
}

// A record saved before its person could be checked is not rewritten, and it can still be stopped once the
// directory has filled up without that person, or while the directory cannot be read. Naming a new person on it
// is checked like any other save.
func TestAStoredRecordWhosePersonIsUnchangedIsNotCheckedAgain(t *testing.T) {
	for _, route := range personReferenceRoutes {
		t.Run(route.name, func(t *testing.T) {
			directory := emptyPeopleDirectory()
			handler := newPersonReferenceServer(t, directory)
			if rec := doAdmin(t, handler, http.MethodPost, route.path, route.body("record_kept", "bob", "active")); rec.Code != http.StatusOK {
				t.Fatalf("first save status = %d; body=%s", rec.Code, rec.Body.String())
			}
			fillPeopleDirectory(t, directory)
			if stored, found := route.stored(t, handler, "record_kept"); !found || stored != "bob" {
				t.Fatalf("stored person after the directory filled = %q (found %v), want bob", stored, found)
			}
			if rec := doAdmin(t, handler, http.MethodPost, route.path, route.body("record_kept", "mallory", "active")); rec.Code != http.StatusBadRequest {
				t.Fatalf("naming a new unknown person status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			directory.failing = true
			rec := doAdmin(t, handler, http.MethodPost, route.path, route.body("record_kept", "bob", route.stopped))
			directory.failing = false
			if rec.Code != http.StatusOK {
				t.Fatalf("stopping the record status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			if stored, found := route.stored(t, handler, "record_kept"); !found || stored != "bob" {
				t.Fatalf("stored person after stopping = %q (found %v), want bob", stored, found)
			}
		})
	}
}
