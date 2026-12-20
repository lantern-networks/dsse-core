package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	delegatedgrant "github.com/lantern-networks/dsse-core/delegatedgrant"
	humanidentity "github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/model"
	nhi "github.com/lantern-networks/dsse-core/nhi"
)

// A service account's owner and the person a delegation acts for are people of the tenant. Both were stored as
// typed and checked only for being non-empty, so a mistyped owner was never flagged and a delegation could name
// a person who does not exist. They are now checked against the tenant's people directory when they are saved:
//
//   - the directory lists anyone for the tenant: the name has to be an active entry of it, matched by directory
//     id, subject or email (the same aliases the user-risk lookup resolves). Anything else is refused with 400
//     and a message that names the value that was not found;
//   - the directory has no entries for the tenant (nothing was ever imported or added): there is nothing to check
//     against, and refusing would refuse on a value that carries no information. The save goes ahead and the
//     answer says the person was not checked (person_unverified);
//   - the directory cannot be read: 503, and nothing is saved.
//
// A record whose person is unchanged is not checked again, and stored records are never rewritten. An owner who
// has since left must not stop an administrator from suspending the account that person owned, and neither must
// a directory that cannot be read at that moment.

// personNotInDirectoryError refuses a save that names someone who is not an active entry of the directory.
type personNotInDirectoryError struct {
	field string
	value string
}

func (err personNotInDirectoryError) Error() string {
	return fmt.Sprintf("%s %q is not an active person in the people directory", err.field, err.value)
}

// errPeopleDirectoryUnreadable refuses a save whose person could not be checked because the directory failed.
var errPeopleDirectoryUnreadable = errors.New("the people directory could not be read, so the person could not be checked; nothing was saved")

// checkPersonInDirectory reports whether name could be checked (unverified is true only when the directory has no
// entries for the tenant) or why the save has to be refused.
func checkPersonInDirectory(ctx context.Context, directory humanidentity.HumanIdentityDirectoryRuntimeStore, tenantID, field, name string, now time.Time) (unverified bool, err error) {
	if directory == nil {
		return true, nil
	}
	anyone, err := directory.List(ctx, tenantID, humanidentity.HumanIdentityDirectoryListOptions{Limit: 1})
	if err != nil {
		return false, errPeopleDirectoryUnreadable
	}
	if len(anyone) == 0 {
		return true, nil
	}
	// The subject is what a sign-in carries, so it is looked up first; the directory id and the email are
	// accepted too and need the tenant's active entries.
	for _, options := range []humanidentity.HumanIdentityDirectoryListOptions{
		{Subject: name, Status: "active"},
		{Status: "active"},
	} {
		people, err := directory.List(ctx, tenantID, options)
		if err != nil {
			return false, errPeopleDirectoryUnreadable
		}
		for _, person := range people {
			if person.TenantID == tenantID && personNamedBy(person, name) && humanidentity.HumanIdentityIsActive(person, now) {
				return false, nil
			}
		}
	}
	return false, personNotInDirectoryError{field: field, value: name}
}

func personNamedBy(person model.HumanIdentity, name string) bool {
	return person.ID == name || person.Subject == name || (person.Email != nil && *person.Email == name)
}

// checkServiceAccountOwner checks the owner of a service account about to be saved. A body the save itself
// refuses is left to it, so its message stays the one it was.
func checkServiceAccountOwner(ctx context.Context, accounts nhi.RuntimeStore, directory humanidentity.HumanIdentityDirectoryRuntimeStore, identity model.NonHumanIdentity, tenantID string, now time.Time) (unverified bool, err error) {
	normalized, err := nhi.Normalize(identity, tenantID, now)
	if err != nil {
		return false, nil
	}
	if existing, err := accounts.List(ctx, normalized.TenantID); err == nil {
		for _, current := range existing {
			if current.ID == normalized.ID && current.OwnerUserID == normalized.OwnerUserID {
				return false, nil
			}
		}
	}
	return checkPersonInDirectory(ctx, directory, normalized.TenantID, "owner_user_id", normalized.OwnerUserID, now)
}

// checkDelegationPerson checks the person a delegation about to be saved acts for, on the same terms.
func checkDelegationPerson(ctx context.Context, grants *delegatedgrant.Store, directory humanidentity.HumanIdentityDirectoryRuntimeStore, grant adminDelegatedAccessGrant, tenantID string, now time.Time) (unverified bool, err error) {
	normalized, err := normalizeAdminDelegatedAccessGrant(grant, tenantID, now)
	if err != nil {
		return false, nil
	}
	if grants != nil {
		if existing, found, err := grants.GetForTenantContext(ctx, normalized.TenantID, normalized.ID); err == nil && found && existing.SubjectUserID == normalized.SubjectUserID {
			return false, nil
		}
	}
	return checkPersonInDirectory(ctx, directory, normalized.TenantID, "subject_user_id", normalized.SubjectUserID, now)
}

// writePersonReferenceError answers a refused person check: 400 for a person who is not in the directory, 503
// when the directory could not be read.
func writePersonReferenceError(w http.ResponseWriter, err error) {
	var refused personNotInDirectoryError
	if errors.As(err, &refused) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": refused.Error(), "code": "person_not_in_directory", "field": refused.field, "value": refused.value})
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": errPeopleDirectoryUnreadable.Error(), "code": "people_directory_unavailable"})
}

// adminNonHumanIdentitySaved and adminDelegatedAccessGrantSaved are what a save answers: the stored record, and
// whether its person could not be checked because the directory had no entries.
type adminNonHumanIdentitySaved struct {
	model.NonHumanIdentity
	PersonUnverified bool `json:"person_unverified,omitempty"`
}

type adminDelegatedAccessGrantSaved struct {
	adminDelegatedAccessGrant
	PersonUnverified bool `json:"person_unverified,omitempty"`
}
