package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
)

// Deleting or erasing an organization removed only the administrators this control plane had cached, so after a
// leadership change the accounts invited on the previous one stayed in the shared database. Asking whether an
// organization has an administrator, and the setup screen's count, read the same cache: an invitation made on
// the previous control plane read as "nobody", which is the answer that lets an operator without a delegation
// seat an administrator in the organization.

// The leader starts before the previous control plane invites two more administrators of the organization.
func controlPlanesAfterAFailoverForTest(t *testing.T, open func() credentialPersistence, now time.Time) (previous, leader *localAdminCredentialStore) {
	t.Helper()
	previous = controlPlaneOverSharedCredentialsForTest(t, open)
	seedActiveAdminAccount(t, previous, "keeper@lab.example", failoverTenantForTest, "adm_keeper", []string{"admin"}, now)
	seedActiveAdminAccount(t, previous, "other@other.example", "tenant_other", "adm_other", []string{"admin"}, now)
	leader = controlPlaneOverSharedCredentialsForTest(t, open)
	seedActiveAdminAccount(t, previous, "late@lab.example", failoverTenantForTest, "adm_late", []string{"admin"}, now)
	if _, err := previous.Invite("pending@lab.example", failoverTenantForTest, "adm_pending", []string{"admin"}, now); err != nil {
		t.Fatal(err)
	}
	if cached := leader.List(failoverTenantForTest); len(cached) != 1 {
		t.Fatalf("the new leader must start without the later accounts, cached %+v", cached)
	}
	return previous, leader
}

func storedAccountCountForTest(t *testing.T, open func() credentialPersistence, tenantID string) int {
	t.Helper()
	accounts, err := controlPlaneOverSharedCredentialsForTest(t, open).listAccounts(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return len(accounts)
}

// adminAccountsLeftForTest is the erasure footprint's admin_accounts row as this node counts it.
func adminAccountsLeftForTest(t *testing.T, footprint adminTenantFootprint) int64 {
	t.Helper()
	for _, row := range footprint.Stores {
		if row.Store == "admin_accounts" {
			return row.Count
		}
	}
	t.Fatalf("the footprint has no admin_accounts row: %+v", footprint.Stores)
	return 0
}

func adminAccountsFootprintForTest(t *testing.T, store *localAdminCredentialStore, tenantID string) int64 {
	t.Helper()
	return adminAccountsLeftForTest(t, countAdminTenantFootprint(context.Background(), "node", tenantID, nil, nil, store, nil, nil, nil, nil, adminTenantExtraStores{}, time.Now()))
}

// refuseWrites makes the shared store refuse (true) or accept (false) credential writes.
func exerciseAnOrganizationDeletedAfterAFailover(t *testing.T, open func() credentialPersistence, refuseWrites func(bool)) {
	now := time.Now().UTC()
	_, leader := controlPlanesAfterAFailoverForTest(t, open, now)

	// A deletion the store refuses fails the erasure step and leaves the accounts as the store holds them.
	refuseWrites(true)
	if removed, err := leader.DeleteAllForTenant(failoverTenantForTest); !errors.Is(err, errCredentialPersistence) || len(removed) != 0 {
		t.Fatalf("refused organization deletion: removed=%v err=%v", removed, err)
	}
	purge := purgeAdminTenantData(context.Background(), "node", failoverTenantForTest, nil, nil, leader, nil, nil, nil, "", nil, nil, adminTenantExtraStores{}, nil, now)
	if purge.Complete || !strings.Contains(strings.Join(purge.Failures, "\n"), "admin_accounts: credential deletion incomplete") {
		t.Fatalf("refused credential deletion was not reported by the erasure: complete=%v failures=%v", purge.Complete, purge.Failures)
	}
	// What the erasure says is left is what the store holds, not the one account this node had cached.
	if left := adminAccountsLeftForTest(t, purge.Remaining); left != 3 {
		t.Fatalf("the erasure reported %d administrator account(s) left, want the 3 the store holds", left)
	}
	refuseWrites(false)
	if n := storedAccountCountForTest(t, open, failoverTenantForTest); n != 3 {
		t.Fatalf("a refused deletion changed the stored accounts: %d remain, want 3", n)
	}
	if cached := leader.List(failoverTenantForTest); len(cached) != 1 {
		t.Fatalf("a refused deletion changed the cache: %+v", cached)
	}

	result := cascadeTenantDeletion(context.Background(), leader, nil, nil, failoverTenantForTest, now)
	if result["administrators_error"] != nil {
		t.Fatalf("organization deletion failed: %v", result["administrators_error"])
	}
	removed, _ := result["administrators"].([]string)
	if got := strings.Join(removed, ","); got != "keeper@lab.example,late@lab.example,pending@lab.example" {
		t.Fatalf("removed %q, want every administrator of the organization", got)
	}
	if n := storedAccountCountForTest(t, open, failoverTenantForTest); n != 0 {
		t.Fatalf("%d administrator(s) of the deleted organization remain in the store", n)
	}
	if left := adminAccountsFootprintForTest(t, leader, failoverTenantForTest); left != 0 {
		t.Fatalf("the footprint counts %d administrator account(s) after the deletion", left)
	}
	if cached := leader.List(failoverTenantForTest); len(cached) != 0 {
		t.Fatalf("the leader still caches accounts of the deleted organization: %+v", cached)
	}
	if n := storedAccountCountForTest(t, open, "tenant_other"); n != 1 {
		t.Fatalf("another organization's administrator was touched: %d remain, want 1", n)
	}
	if _, err := leader.VerifyPassword("late@lab.example", "a-strong-passphrase-123", now); err == nil {
		t.Fatal("an administrator of the deleted organization still signs in")
	}
}

func exerciseAnInvitationMadeBeforeAFailoverCounts(t *testing.T, open func() credentialPersistence) {
	now := time.Now().UTC()
	previous := controlPlaneOverSharedCredentialsForTest(t, open)
	leader := controlPlaneOverSharedCredentialsForTest(t, open)
	if _, err := previous.Invite("pending@lab.example", failoverTenantForTest, "adm_pending", []string{"admin"}, now); err != nil {
		t.Fatal(err)
	}
	if cached := leader.List(failoverTenantForTest); len(cached) != 0 {
		t.Fatalf("the new leader must start without the invitation, cached %+v", cached)
	}

	hasAdministrators := organizationHasAdministrators(leader, nil)
	if has, known := hasAdministrators(context.Background(), failoverTenantForTest); !has || !known {
		t.Fatalf("an invitation made before the failover read as has=%v known=%v", has, known)
	}
	post := httptest.NewRequest("POST", "/admin/admins/invite", nil)
	verdict := operatorDelegatedVerdict{Resolved: true, Target: failoverTenantForTest}
	if operatorMaySeatFirstAdministrator(context.Background(), post, "admin.accounts.write", verdict, hasAdministrators) {
		t.Fatal("an operator without a delegation could seat an administrator in an organization that has one")
	}
	if has, known := hasAdministrators(context.Background(), "tenant_empty"); has || !known {
		t.Fatalf("an empty organization read as has=%v known=%v", has, known)
	}

	item := findSetupItem(t, organizationSetupReport(organizationSetupSources{
		Tenant:       adminTenantModel{TenantID: failoverTenantForTest, DisplayName: "Lab"},
		TenantExists: true,
		Evaluator:    decision.Evaluator{},
		Config:       serverConfig{LocalCredentials: leader},
		Now:          now,
	}), "administrator")
	if item.State != organizationSetupDone || item.Values["count"] != 1 {
		t.Fatalf("setup screen administrator item = %+v, want done with 1", item)
	}
}

func TestAnOrganizationDeletedAfterAFailoverTakesEveryAdministrator(t *testing.T) {
	db := newSharedCredentialDatabaseForTest()
	exerciseAnOrganizationDeletedAfterAFailover(t, func() credentialPersistence { return db }, func(refuse bool) {
		db.mu.Lock()
		db.failWrites = refuse
		db.mu.Unlock()
	})
}

func TestAnInvitationMadeBeforeAFailoverCountsAsAnAdministrator(t *testing.T) {
	db := newSharedCredentialDatabaseForTest()
	exerciseAnInvitationMadeBeforeAFailoverCounts(t, func() credentialPersistence { return db })
}

// An unreadable store is not an organization with nobody in it.
func TestAnUnreadableAdministratorCountIsNotNobody(t *testing.T) {
	db := newSharedCredentialDatabaseForTest()
	leader := controlPlaneOverSharedCredentialsForTest(t, func() credentialPersistence { return db })
	db.mu.Lock()
	db.failReads = true
	db.mu.Unlock()
	if has, known := organizationHasAdministrators(leader, nil)(context.Background(), failoverTenantForTest); has || known {
		t.Fatalf("an unreadable store read as has=%v known=%v", has, known)
	}
	if left := adminAccountsFootprintForTest(t, leader, failoverTenantForTest); left != -1 {
		t.Fatalf("an unreadable store was counted as %d administrator account(s), want -1 (not counted)", left)
	}
	item := findSetupItem(t, organizationSetupReport(organizationSetupSources{
		Tenant:       adminTenantModel{TenantID: failoverTenantForTest, DisplayName: "Lab"},
		TenantExists: true,
		Evaluator:    decision.Evaluator{},
		Config:       serverConfig{LocalCredentials: leader},
		Now:          time.Now(),
	}), "administrator")
	if item.State != organizationSetupNotHere || item.Values != nil {
		t.Fatalf("setup screen administrator item = %+v, want not answered", item)
	}
}
