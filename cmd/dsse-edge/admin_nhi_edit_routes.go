package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	humanidentity "github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	nhi "github.com/lantern-networks/dsse-core/nhi"
)

// ★ A SERVICE ACCOUNT IS EDITED AND DELETED (0.5.2). An account could only be added, or replaced whole by adding
// under its ID: its expiry and the applications it may use could not be set from the Console at all, so every
// new account read High risk, and an account nobody needed any more stayed active.
//
// PATCH changes the fields it names and keeps the rest. DELETE keeps the record, revoked and marked removed,
// rather than dropping it: the configuration an Edge pulls only adds and updates accounts, so a dropped record
// would stay active on every Edge that already held it, and an empty registry is read as "no accounts are
// registered" by the checks that look an account up. The removed record is left out of the administrator's lists,
// and its ID is not given out again.

// nonHumanIdentityChange is the body of PATCH /admin/non-human-identities/{id}. A field that is absent is left as
// it is. expires_at: null or "" clears the expiry.
type nonHumanIdentityChange struct {
	Name                  *string         `json:"name"`
	NHIType               *string         `json:"nhi_type"`
	OwnerUserID           *string         `json:"owner_user_id"`
	Status                *string         `json:"status"`
	ExpiresAt             json.RawMessage `json:"expires_at"`
	AllowedApplicationIDs *[]string       `json:"allowed_application_ids"`
}

// findNonHumanIdentity looks one account up in the tenant, deleted ones included.
func findNonHumanIdentity(ctx context.Context, store nhi.RuntimeStore, tenantID, id string) (model.NonHumanIdentity, bool, error) {
	id = strings.TrimSpace(id)
	if store == nil || id == "" {
		return model.NonHumanIdentity{}, false, nil
	}
	identities, err := store.List(ctx, tenantID)
	if err != nil {
		return model.NonHumanIdentity{}, false, err
	}
	for _, identity := range identities {
		if identity.ID == id {
			return identity, true, nil
		}
	}
	return model.NonHumanIdentity{}, false, nil
}

// writeServiceAccountRemoved refuses a save under the ID of a deleted account.
func writeServiceAccountRemoved(w http.ResponseWriter, id string) {
	writeJSON(w, http.StatusConflict, map[string]string{
		"error": fmt.Sprintf("service account %q was deleted; its ID cannot be used again", id),
		"code":  "account_removed",
		"value": id,
	})
}

// applyNonHumanIdentityChange merges a change into the stored account. Only active and suspended are statuses an
// administrator sets; expiry and revocation are what the record says, and deletion is DELETE.
func applyNonHumanIdentityChange(current model.NonHumanIdentity, change nonHumanIdentityChange) (model.NonHumanIdentity, error) {
	next := current
	if change.Name != nil {
		next.Name = *change.Name
	}
	if change.NHIType != nil {
		next.NHIType = *change.NHIType
	}
	if change.OwnerUserID != nil {
		next.OwnerUserID = *change.OwnerUserID
	}
	if change.Status != nil {
		status := strings.TrimSpace(*change.Status)
		if status != "active" && status != "suspended" {
			return model.NonHumanIdentity{}, fmt.Errorf("status must be active or suspended")
		}
		next.Status = status
	}
	if len(change.ExpiresAt) > 0 {
		if bytes.Equal(bytes.TrimSpace(change.ExpiresAt), []byte("null")) {
			next.ExpiresAt = nil
		} else {
			var expires string
			if err := json.Unmarshal(change.ExpiresAt, &expires); err != nil {
				return model.NonHumanIdentity{}, fmt.Errorf("expires_at must be an RFC3339 time, an empty string or null")
			}
			if strings.TrimSpace(expires) == "" {
				next.ExpiresAt = nil
			} else {
				next.ExpiresAt = &expires
			}
		}
	}
	if change.AllowedApplicationIDs != nil {
		next.AllowedApplicationIDs = append([]string{}, (*change.AllowedApplicationIDs)...)
	}
	return next, nil
}

func registerNHIEditRoutes(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, evaluator decision.Evaluator, writer *logs.Writer, adminAuditOutbox adminAuditOutboxDeadReader, nonHumanIdentities nhi.RuntimeStore, configSourceURL string, humanIdentities humanidentity.HumanIdentityDirectoryRuntimeStore) {
	// currentAccount answers the account a change is made to, or writes the answer for one that cannot be changed.
	currentAccount := func(w http.ResponseWriter, r *http.Request) (model.NonHumanIdentity, bool) {
		id := r.PathValue("nhi_id")
		current, found, err := findNonHumanIdentity(r.Context(), nonHumanIdentities, adminTenantIDFromRequest(r), id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Errorf("non-human identity registry is unavailable"))
			return model.NonHumanIdentity{}, false
		}
		if !found || nhi.Removed(current) {
			writeError(w, http.StatusNotFound, fmt.Errorf("non-human identity %s is absent", id))
			return model.NonHumanIdentity{}, false
		}
		return current, true
	}
	save := func(w http.ResponseWriter, r *http.Request, next model.NonHumanIdentity, now time.Time) (model.NonHumanIdentity, bool) {
		saved, err := nonHumanIdentities.Upsert(r.Context(), next, adminTenantIDFromRequest(r), now)
		if err != nil {
			if errors.Is(err, nhi.ErrPersistence) {
				writeError(w, http.StatusInternalServerError, nhi.ErrPersistence)
				return model.NonHumanIdentity{}, false
			}
			writeError(w, http.StatusBadRequest, err)
			return model.NonHumanIdentity{}, false
		}
		return saved, true
	}

	mux.HandleFunc("PATCH /admin/non-human-identities/{nhi_id}", adminEndpoint("admin.nhi.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "NHI registry") {
			return
		}
		var change nonHumanIdentityChange
		if err := decodeLimitedJSONBodyStrict(w, r, &change, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("decode non-human identity change: %w", err))
			return
		}
		current, ok := currentAccount(w, r)
		if !ok {
			return
		}
		next, err := applyNonHumanIdentityChange(current, change)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		now := time.Now()
		personUnverified, err := checkServiceAccountOwner(r.Context(), nonHumanIdentities, humanIdentities, next, adminTenantIDFromRequest(r), now)
		if err != nil {
			writePersonReferenceError(w, err)
			return
		}
		saved, ok := save(w, r, next, now)
		if !ok {
			return
		}
		_ = appendAdminAudit(r.Context(), writer, adminAuditOutbox, nonHumanIdentityChangeAuditLog(saved, r, evaluator, now,
			"non_human_identity_upserted", "update", "Non-human identity registry entry updated."), now)
		writeJSON(w, http.StatusOK, adminNonHumanIdentitySaved{NonHumanIdentity: saved, PersonUnverified: personUnverified})
	}))
	mux.HandleFunc("DELETE /admin/non-human-identities/{nhi_id}", adminEndpoint("admin.nhi.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "NHI registry") {
			return
		}
		current, ok := currentAccount(w, r)
		if !ok {
			return
		}
		now := time.Now()
		removedAt := now.UTC().Format(time.RFC3339)
		next := current
		next.RemovedAt = &removedAt
		next.Status = "revoked"
		saved, ok := save(w, r, next, now)
		if !ok {
			return
		}
		_ = appendAdminAudit(r.Context(), writer, adminAuditOutbox, nonHumanIdentityChangeAuditLog(saved, r, evaluator, now,
			"non_human_identity_removed", "remove", "Non-human identity deleted; the record is kept revoked."), now)
		writeJSON(w, http.StatusOK, saved)
	}))
}
