package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	nhi "github.com/lantern-networks/dsse-core/nhi"
)

// A delegation names the service account that may act for a person, and the account was stored as typed: a
// delegation naming an account the tenant does not have, or another tenant's account, was saved and acted for
// nobody. The account is now looked up among the tenant's own service accounts when the delegation is saved:
//
//   - an account the tenant has (in any status) is accepted, except one an administrator deleted;
//   - any other id, including one that only another tenant has, is refused with 400 and a code, and nothing is
//     saved. A tenant with no service accounts has none a delegation can name;
//   - the accounts cannot be read: 503, and nothing is saved.

// serviceAccountNotInTenantError refuses a delegation whose account is not one of the tenant's service accounts.
type serviceAccountNotInTenantError struct {
	value string
}

func (err serviceAccountNotInTenantError) Error() string {
	return fmt.Sprintf("actor_nhi_id %q is not a service account of this organization", err.value)
}

// errServiceAccountsUnreadable refuses a delegation whose account could not be checked because the accounts
// could not be read.
var errServiceAccountsUnreadable = errors.New("the service accounts could not be read, so the delegation's account could not be checked; nothing was saved")

// checkDelegationAccount checks the account a delegation about to be saved names. A body the save itself refuses
// is left to it, so its message stays the one it was.
func checkDelegationAccount(ctx context.Context, accounts nhi.RuntimeStore, grant adminDelegatedAccessGrant, tenantID string, now time.Time) error {
	normalized, err := normalizeAdminDelegatedAccessGrant(grant, tenantID, now)
	if err != nil || accounts == nil {
		return nil
	}
	identities, err := accounts.List(ctx, normalized.TenantID)
	if err != nil {
		return errServiceAccountsUnreadable
	}
	// A deleted account is kept, revoked, but it is no longer one of the tenant's accounts.
	for _, identity := range nhi.Present(identities) {
		if identity.TenantID == normalized.TenantID && identity.ID == normalized.ActorNHIID {
			return nil
		}
	}
	return serviceAccountNotInTenantError{value: normalized.ActorNHIID}
}

// writeDelegationAccountError answers a refused account check: 400 for an account the tenant does not have, 503
// when the accounts could not be read.
func writeDelegationAccountError(w http.ResponseWriter, err error) {
	var refused serviceAccountNotInTenantError
	if errors.As(err, &refused) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": refused.Error(), "code": "service_account_not_found", "field": "actor_nhi_id", "value": refused.value})
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": errServiceAccountsUnreadable.Error(), "code": "service_accounts_unavailable"})
}
