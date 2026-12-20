package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/model"
)

// ★★ A DELETED IdP'S PEOPLE LEAVE THE LIST WITH IT (2026-12-18, review R2-3; the owner chose this). The people an
// identity provider imported carry its id as their source. A person is told apart from another provider's person of
// the same subject by that source, compared with the organization's connections. Deleting the connection left its
// people on the list as active, and with no connection of that id they read like people added by hand, which count
// for every provider: another provider's person of the same subject took on their department, and an allow written
// for that department let the wrong device through.
//
// The connection's people are now taken off the list (status "deleted", as an import does with people its
// provider no longer lists) before the connection is deleted, and the connection is kept when they cannot be: a
// connection deleted with its people still active would leave exactly that mix. Connecting the provider again and
// importing brings them back.

var errIdPPeopleNotRemoved = errors.New("the people imported from this identity provider could not be taken off the list, so the connection was not deleted; retry")

// removePeopleImportedBy takes every person the provider imported for the organization off the list, and returns
// them as they were, so that a connection that then cannot be deleted gets them back (putPeopleBack).
//
// ★ BOTH COME BACK, OR NEITHER GOES (2026-12-18, review R3-2). A failure part-way left the people already taken off
// the list off it, with the connection kept; and a delete the registry then refused (the organization's default
// connection while others remain) answered 400 with the people already gone. The refusal is now checked before the
// list is touched, and whatever was taken off is put back when the connection stays.
func removePeopleImportedBy(ctx context.Context, people humanidentity.HumanIdentityDirectoryRuntimeStore, tenant, idp string, now time.Time) ([]model.HumanIdentity, error) {
	tenant, idp = strings.TrimSpace(tenant), strings.TrimSpace(idp)
	if people == nil || tenant == "" || idp == "" {
		return nil, nil
	}
	rows, err := people.List(ctx, tenant, humanidentity.HumanIdentityDirectoryListOptions{Source: idp})
	if err != nil {
		return nil, errIdPPeopleNotRemoved
	}
	var before, leaving []model.HumanIdentity
	for _, person := range rows {
		if strings.TrimSpace(person.TenantID) != tenant || strings.TrimSpace(person.Source) != idp || person.Status == "deleted" {
			continue
		}
		before = append(before, person)
		metadata := map[string]any{}
		for k, v := range person.Metadata {
			metadata[k] = v
		}
		metadata["deactivated_by_idp_connection_delete"] = idp
		metadata["deactivated_at"] = now.UTC().Format(time.RFC3339)
		person.Metadata, person.Status = metadata, "deleted"
		leaving = append(leaving, person)
	}
	if len(leaving) == 0 {
		return nil, nil
	}
	if bulk, ok := people.(humanidentity.HumanIdentityDirectoryBulkUpserter); ok {
		if _, err := bulk.UpsertMany(ctx, leaving, tenant, now); err != nil {
			return nil, errIdPPeopleNotRemoved
		}
		return before, nil
	}
	for i, person := range leaving {
		if _, err := people.Upsert(ctx, person, tenant, now); err != nil {
			if perr := putPeopleBack(ctx, people, tenant, before[:i], now); perr != nil {
				return nil, fmt.Errorf("%w; %v", errIdPPeopleNotRemoved, perr)
			}
			return nil, errIdPPeopleNotRemoved
		}
	}
	return before, nil
}

// errIdPPeopleNotPutBack says the connection was kept but some of its people stayed off the list.
var errIdPPeopleNotPutBack = errors.New("some of the people taken off the list could not be put back; import again from the provider to bring them back")

// putPeopleBack returns the people removePeopleImportedBy took off the list to how they were.
func putPeopleBack(ctx context.Context, people humanidentity.HumanIdentityDirectoryRuntimeStore, tenant string, before []model.HumanIdentity, now time.Time) error {
	if people == nil || len(before) == 0 {
		return nil
	}
	if bulk, ok := people.(humanidentity.HumanIdentityDirectoryBulkUpserter); ok {
		if _, err := bulk.UpsertMany(ctx, before, tenant, now); err != nil {
			return errIdPPeopleNotPutBack
		}
		return nil
	}
	failed := false
	for _, person := range before {
		if _, err := people.Upsert(ctx, person, tenant, now); err != nil {
			failed = true
		}
	}
	if failed {
		return errIdPPeopleNotPutBack
	}
	return nil
}
