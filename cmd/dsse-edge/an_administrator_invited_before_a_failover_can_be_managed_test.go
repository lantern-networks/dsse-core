package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// With a shared credential store, the Administrators and Operators screens list accounts from the database,
// but suspend, role change and delete looked the account up only in this control plane's cache, and the
// last-administrator guard counted that cache. After a leadership change, an account invited or activated on
// the previous control plane was listed and then answered "admin account is absent", and the guard counted a
// list the database no longer agreed with: it refused a safe change, and allowed the one that left the
// organization with nobody able to manage it.

const failoverTenantForTest = "tenant_lab_001"

// sharedCredentialDatabaseForTest stands in for the PostgreSQL credential table every control plane reads:
// rows carry a revision, a write or delete of a moved revision is refused, and the account list and the
// per-account reads come from the rows, as postgresCredentialPersistence serves them.
type sharedCredentialDatabaseForTest struct {
	mu         sync.Mutex
	rows       map[string]*localAdminCredential
	revision   int64
	failReads  bool
	failWrites bool
}

func newSharedCredentialDatabaseForTest() *sharedCredentialDatabaseForTest {
	return &sharedCredentialDatabaseForTest{rows: map[string]*localAdminCredential{}}
}

var (
	errSharedCredentialReadForTest  = errors.New("credential database is unreachable")
	errSharedCredentialWriteForTest = errors.New("credential database refused the write")
)

func (d *sharedCredentialDatabaseForTest) LoadAll(context.Context) ([]*localAdminCredential, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]*localAdminCredential, 0, len(d.rows))
	for _, row := range d.rows {
		out = append(out, cloneCredential(row))
	}
	return out, nil
}

func (d *sharedCredentialDatabaseForTest) Upsert(_ context.Context, c *localAdminCredential) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failWrites {
		return errSharedCredentialWriteForTest
	}
	key := credentialEmailKey(c.Email)
	current := d.rows[key]
	if c.Revision == 0 && current != nil {
		return errCredentialConflict
	}
	if c.Revision != 0 && (current == nil || current.TenantID != c.TenantID || current.Revision != c.Revision) {
		return errCredentialConflict
	}
	d.revision++
	row := cloneCredential(c)
	row.Revision = d.revision
	d.rows[key] = row
	c.Revision = d.revision
	return nil
}

func (d *sharedCredentialDatabaseForTest) Delete(_ context.Context, tenantID, email string, revision int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failWrites {
		return errSharedCredentialWriteForTest
	}
	key := credentialEmailKey(email)
	current := d.rows[key]
	if revision <= 0 || current == nil || current.TenantID != tenantID || current.Revision != revision {
		return errCredentialConflict
	}
	delete(d.rows, key)
	return nil
}

func (d *sharedCredentialDatabaseForTest) DeleteTenantCredentials(_ context.Context, tenantID string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failWrites {
		return nil, errSharedCredentialWriteForTest
	}
	removed := []string{}
	for key, row := range d.rows {
		if row.TenantID == tenantID {
			removed = append(removed, row.Email)
			delete(d.rows, key)
		}
	}
	return removed, nil
}

func (d *sharedCredentialDatabaseForTest) recordSignIn(_ context.Context, c *localAdminCredential, at time.Time) (time.Time, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	row := d.rows[credentialEmailKey(c.Email)]
	if row == nil || row.TenantID != c.TenantID || row.PrincipalID != c.PrincipalID {
		return time.Time{}, errAdminAccountNotFound
	}
	if at.After(row.LastLoginAt) {
		row.LastLoginAt = at.UTC()
	}
	return row.LastLoginAt, nil
}

func (d *sharedCredentialDatabaseForTest) listAccounts(_ context.Context, tenantID string) ([]adminAccountSummary, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failReads {
		return nil, errSharedCredentialReadForTest
	}
	out := []adminAccountSummary{}
	for _, row := range d.rows {
		if row.TenantID == tenantID {
			out = append(out, adminAccountSummaryOf(row))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out, nil
}

func (d *sharedCredentialDatabaseForTest) LoadCredential(_ context.Context, email string) (*localAdminCredential, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failReads {
		return nil, errSharedCredentialReadForTest
	}
	return cloneCredential(d.rows[credentialEmailKey(email)]), nil
}

func (d *sharedCredentialDatabaseForTest) LoadCredentialForPrincipal(_ context.Context, tenantID, principalID string) (*localAdminCredential, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failReads {
		return nil, errSharedCredentialReadForTest
	}
	for _, row := range d.rows {
		if row.TenantID == tenantID && row.PrincipalID == principalID {
			return cloneCredential(row), nil
		}
	}
	return nil, nil
}

func controlPlaneOverSharedCredentialsForTest(t *testing.T, open func() credentialPersistence) *localAdminCredentialStore {
	t.Helper()
	store, err := newLocalAdminCredentialStoreWithPersistence("Lantern DSSE", open())
	if err != nil {
		t.Fatal(err)
	}
	return store
}

type adminAccountsScreenForTest struct {
	t       *testing.T
	handler http.Handler
	bearer  string
}

func adminAccountsScreenOnForTest(t *testing.T, store *localAdminCredentialStore) adminAccountsScreenForTest {
	t.Helper()
	handler, raw := newAdminAccountTestServer(t, store)
	return adminAccountsScreenForTest{t: t, handler: handler, bearer: raw["admin"]}
}

func (s adminAccountsScreenForTest) do(method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("authorization", "Bearer "+s.bearer)
	if body != "" {
		req.Header.Set("content-type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func (s adminAccountsScreenForTest) expect(method, path, body string, want int) {
	s.t.Helper()
	if rec := s.do(method, path, body); rec.Code != want {
		s.t.Fatalf("%s %s %s: want %d, got %d body=%s", method, path, body, want, rec.Code, rec.Body.String())
	}
}

func (s adminAccountsScreenForTest) listed() []string {
	s.t.Helper()
	rec := s.do(http.MethodGet, "/admin/admins", "")
	if rec.Code != http.StatusOK {
		s.t.Fatalf("list: want 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Admins []adminAccountSummary `json:"admins"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		s.t.Fatal(err)
	}
	out := []string{}
	for _, account := range body.Admins {
		out = append(out, account.PrincipalID)
	}
	sort.Strings(out)
	return out
}

func expectOnlyActiveAdministratorForTest(t *testing.T, store *localAdminCredentialStore, principalID string) {
	t.Helper()
	accounts, err := store.listAccounts(context.Background(), failoverTenantForTest)
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 || accounts[0].PrincipalID != principalID || accounts[0].Status != credentialStatusActive ||
		len(accounts[0].Roles) != 1 || accounts[0].Roles[0] != "admin" {
		t.Fatalf("stored accounts = %+v, want only %s as an active admin", accounts, principalID)
	}
}

// The new leader never cached the accounts made on the previous one: they can be managed, and the guard counts
// them.
func exerciseAnAdministratorTheNewLeaderNeverCached(t *testing.T, open func() credentialPersistence) {
	now := time.Now().UTC()
	previous := controlPlaneOverSharedCredentialsForTest(t, open)
	seedActiveAdminAccount(t, previous, "keeper@lab.example", failoverTenantForTest, "adm_keeper", []string{"admin"}, now)
	leader := controlPlaneOverSharedCredentialsForTest(t, open)
	seedActiveAdminAccount(t, previous, "late@lab.example", failoverTenantForTest, "adm_late", []string{"admin"}, now)
	if _, err := previous.Invite("pending@lab.example", failoverTenantForTest, "adm_pending", []string{"admin"}, now); err != nil {
		t.Fatal(err)
	}
	if cached := leader.List(failoverTenantForTest); len(cached) != 1 || cached[0].PrincipalID != "adm_keeper" {
		t.Fatalf("the new leader must start without the later accounts, cached %+v", cached)
	}

	screen := adminAccountsScreenOnForTest(t, leader)
	if got := strings.Join(screen.listed(), ","); got != "adm_keeper,adm_late,adm_pending" {
		t.Fatalf("listed %s", got)
	}
	// adm_late is an active administrator this control plane never cached, so suspending adm_keeper is safe.
	screen.expect(http.MethodPost, "/admin/admins/adm_keeper/suspend", "", http.StatusOK)
	// adm_late is now the only one able to manage administrators.
	screen.expect(http.MethodPost, "/admin/admins/adm_late/suspend", "", http.StatusConflict)
	screen.expect(http.MethodPost, "/admin/admins/adm_late/roles", `{"roles":["auditor"]}`, http.StatusConflict)
	screen.expect(http.MethodDelete, "/admin/admins/adm_late", "", http.StatusConflict)
	// Every account the screen lists can be managed.
	screen.expect(http.MethodDelete, "/admin/admins/adm_pending", "", http.StatusOK)
	screen.expect(http.MethodPost, "/admin/admins/adm_keeper/reactivate", "", http.StatusOK)
	screen.expect(http.MethodPost, "/admin/admins/adm_late/roles", `{"roles":["auditor"]}`, http.StatusOK)
	screen.expect(http.MethodPost, "/admin/admins/adm_late/suspend", "", http.StatusOK)
	screen.expect(http.MethodDelete, "/admin/admins/adm_late", "", http.StatusOK)

	expectOnlyActiveAdministratorForTest(t, controlPlaneOverSharedCredentialsForTest(t, open), "adm_keeper")
}

// The new leader still caches an administrator the previous one removed: the guard does not count it.
func exerciseAnAdministratorRemovedOnThePreviousLeader(t *testing.T, open func() credentialPersistence) {
	now := time.Now().UTC()
	previous := controlPlaneOverSharedCredentialsForTest(t, open)
	seedActiveAdminAccount(t, previous, "keeper@lab.example", failoverTenantForTest, "adm_keeper", []string{"admin"}, now)
	seedActiveAdminAccount(t, previous, "gone@lab.example", failoverTenantForTest, "adm_gone", []string{"admin"}, now)
	leader := controlPlaneOverSharedCredentialsForTest(t, open)
	if _, err := previous.Delete(failoverTenantForTest, "adm_gone", now); err != nil {
		t.Fatal(err)
	}
	if cached := leader.List(failoverTenantForTest); len(cached) != 2 {
		t.Fatalf("the new leader must still cache the removed administrator, cached %+v", cached)
	}

	screen := adminAccountsScreenOnForTest(t, leader)
	if got := strings.Join(screen.listed(), ","); got != "adm_keeper" {
		t.Fatalf("listed %s", got)
	}
	screen.expect(http.MethodPost, "/admin/admins/adm_keeper/suspend", "", http.StatusConflict)
	screen.expect(http.MethodPost, "/admin/admins/adm_keeper/roles", `{"roles":["auditor"]}`, http.StatusConflict)
	screen.expect(http.MethodDelete, "/admin/admins/adm_keeper", "", http.StatusConflict)
	// The removed account is not written back. The stale cached copy is refused by its revision and the
	// next request reads the database again.
	if rec := screen.do(http.MethodPost, "/admin/admins/adm_gone/suspend", ""); rec.Code == http.StatusOK {
		t.Fatalf("a removed administrator was suspended: %s", rec.Body.String())
	}
	screen.expect(http.MethodPost, "/admin/admins/adm_gone/suspend", "", http.StatusNotFound)

	expectOnlyActiveAdministratorForTest(t, controlPlaneOverSharedCredentialsForTest(t, open), "adm_keeper")
}

func TestAnAdministratorTheNewLeaderNeverCachedCanBeManaged(t *testing.T) {
	db := newSharedCredentialDatabaseForTest()
	exerciseAnAdministratorTheNewLeaderNeverCached(t, func() credentialPersistence { return db })
}

func TestAnAdministratorRemovedOnThePreviousLeaderIsNotCounted(t *testing.T) {
	db := newSharedCredentialDatabaseForTest()
	exerciseAnAdministratorRemovedOnThePreviousLeader(t, func() credentialPersistence { return db })
}

// The reload keeps the organization boundary, and an unreadable database is not reported as an absent account
// or as a count the guard can trust.
func TestAnAccountReadAgainOnAMissKeepsItsOrganizationAndFailsClosed(t *testing.T) {
	db := newSharedCredentialDatabaseForTest()
	open := func() credentialPersistence { return db }
	now := time.Now().UTC()
	previous := controlPlaneOverSharedCredentialsForTest(t, open)
	seedActiveAdminAccount(t, previous, "keeper@lab.example", failoverTenantForTest, "adm_keeper", []string{"admin"}, now)
	leader := controlPlaneOverSharedCredentialsForTest(t, open)
	seedActiveAdminAccount(t, previous, "late@lab.example", failoverTenantForTest, "adm_late", []string{"admin"}, now)

	if _, err := leader.SetStatus("tenant_other", "adm_late", credentialStatusSuspended, now); !errors.Is(err, errAdminAccountNotFound) {
		t.Fatalf("another organization's account: %v", err)
	}
	if _, err := leader.SetRoles("tenant_other", "adm_late", []string{"auditor"}, now); !errors.Is(err, errAdminAccountNotFound) {
		t.Fatalf("another organization's account: %v", err)
	}
	if _, err := leader.Delete("tenant_other", "adm_late", now); !errors.Is(err, errAdminAccountNotFound) {
		t.Fatalf("another organization's account: %v", err)
	}

	db.mu.Lock()
	db.failReads = true
	db.mu.Unlock()
	if _, err := leader.SetStatus(failoverTenantForTest, "adm_late", credentialStatusSuspended, now); !errors.Is(err, errCredentialPersistence) {
		t.Fatalf("unreadable database: %v", err)
	}
	if _, err := leader.Delete(failoverTenantForTest, "adm_late", now); !errors.Is(err, errCredentialPersistence) {
		t.Fatalf("unreadable database: %v", err)
	}
	screen := adminAccountsScreenOnForTest(t, leader)
	screen.expect(http.MethodPost, "/admin/admins/adm_keeper/suspend", "", http.StatusServiceUnavailable)
	screen.expect(http.MethodPost, "/admin/admins/adm_keeper/roles", `{"roles":["auditor"]}`, http.StatusServiceUnavailable)
	screen.expect(http.MethodDelete, "/admin/admins/adm_keeper", "", http.StatusServiceUnavailable)
	db.mu.Lock()
	db.failReads = false
	db.mu.Unlock()

	if _, err := leader.SetRoles(failoverTenantForTest, "adm_late", []string{"auditor"}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := leader.Delete(failoverTenantForTest, "adm_late", now); err != nil {
		t.Fatal(err)
	}
	expectOnlyActiveAdministratorForTest(t, controlPlaneOverSharedCredentialsForTest(t, open), "adm_keeper")
}
