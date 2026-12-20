package main

// VLAN Boundary Enforcement admin routes (Named Networks / Subnet objects +
// inter-VLAN boundary policies + the agentless-firewall export), moved verbatim out of
// newServerWithConfig (Phase 2 route-registration split). Parameter names match the
// constructor's locals so the handler bodies are untouched.

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/vlan"
)

func registerVLANRoutes(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, vlanBoundary *vlan.Store, configSourceURL string) {
	mux.HandleFunc("POST /admin/vlan-objects", adminEndpoint("admin.vlan.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "VLAN objects") {
			return
		}
		var o model.VLANObject
		if err := decodeLimitedJSONBody(w, r, &o, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
			return
		}
		// The organization comes from the CALLER, never from the body: a body-supplied tenant_id let a
		// customer file an object under another organization's name. An operator may still author on behalf of
		// an organization, which is what X-Operate-Tenant already means and adminTenantIDFromRequest resolves.
		tenantForWrite, terr := adminTenantForWrite(r, o.TenantID)
		if terr != nil {
			writeError(w, http.StatusForbidden, terr)
			return
		}
		o.TenantID = tenantForWrite
		if vlanLegacyWriteRefused(w, r, vlanBoundary, o.ID, false) {
			return
		}
		saved, err := vlanBoundary.UpsertObjectContext(r.Context(), o, vlanOwnerForWrite(r, o.TenantID))
		if err != nil {
			writeVLANMutationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, saved)
	}))
	mux.HandleFunc("GET /admin/vlan-objects", adminEndpoint("admin.vlan.read", func(w http.ResponseWriter, r *http.Request) {
		if !refreshVLANStore(w, vlanBoundary) {
			return
		}
		callerTenant, isOperator := adminVLANCallerTenant(r)
		writeJSON(w, http.StatusOK, map[string]any{
			"objects": vlanObjectsVisibleTo(vlanBoundary.ListObjects(), callerTenant, isOperator),
		})
	}))
	mux.HandleFunc("DELETE /admin/vlan-objects/{object_id}", adminEndpoint("admin.vlan.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "VLAN objects") {
			return
		}
		id := r.PathValue("object_id")
		if vlanLegacyWriteRefused(w, r, vlanBoundary, id, false) {
			return
		}
		// Each organization's definitions have their own ids: the caller's organization's is the one deleted. An
		// operator answering for the whole deployment names whose definition it is with ?tenant_id= (empty for the
		// deployment's own) — the Console always does, for the row it showed (0.5.0 candidate re-review: rows of
		// several organizations can share a name and an id) — or deletes the one definition of that id.
		owner, ok := vlanObjectOwnerNamed(w, r, vlanBoundary, id, "deletes", "deleting a network of")
		if !ok {
			return
		}
		// Authorize against the latest row in the same transaction as deletion.
		deleted, err := vlanBoundary.DeleteObjectContext(r.Context(), owner, id, vlanOwnerForWrite(r, ""))
		if err != nil {
			writeVLANMutationError(w, err)
			return
		}
		if !deleted {
			writeError(w, http.StatusNotFound, fmt.Errorf("vlan object %q is absent", id))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
	}))
	// A network's ranges are changed in place: the same id and organization, so the sites that name it keep it and
	// reach the new ranges. Deleting it and adding it again gave it a new id, and the sites lost it. Validated as a new
	// definition is; a definition that is not there is answered 404, not created.
	mux.HandleFunc("PUT /admin/vlan-objects/{object_id}", adminEndpoint("admin.vlan.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "VLAN objects") {
			return
		}
		id := r.PathValue("object_id")
		var change model.VLANObject
		if err := decodeLimitedJSONBody(w, r, &change, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
			return
		}
		if change.ID != "" && change.ID != id {
			writeError(w, http.StatusBadRequest, fmt.Errorf("a network keeps its id: the body names %q, the path %q", change.ID, id))
			return
		}
		if vlanLegacyWriteRefused(w, r, vlanBoundary, id, false) {
			return
		}
		owner, ok := vlanObjectOwnerNamed(w, r, vlanBoundary, id, "changes", "changing a network of")
		if !ok {
			return
		}
		if named := strings.TrimSpace(change.TenantID); named != "" && named != strings.TrimSpace(owner) {
			writeError(w, http.StatusBadRequest, fmt.Errorf("a network keeps its organization: the body names %q", named))
			return
		}
		// Authorize against the latest row in the same transaction as the change.
		saved, err := vlanBoundary.UpdateObjectContext(r.Context(), owner, id, change, vlanOwnerForWrite(r, ""))
		if err != nil {
			writeVLANMutationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, saved)
	}))
	mux.HandleFunc("POST /admin/vlan-boundary-policies", adminEndpoint("admin.vlan.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "VLAN boundary policies") {
			return
		}
		var p model.VLANBoundaryPolicy
		if err := decodeLimitedJSONBody(w, r, &p, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
			return
		}
		tenantForWrite, terr := adminTenantForWrite(r, p.TenantID)
		if terr != nil {
			writeError(w, http.StatusForbidden, terr)
			return
		}
		p.TenantID = tenantForWrite
		if vlanLegacyWriteRefused(w, r, vlanBoundary, p.ID, true) {
			return
		}
		saved, err := vlanBoundary.UpsertPolicyContext(r.Context(), p, vlanOwnerForWrite(r, p.TenantID))
		if err != nil {
			writeVLANMutationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, saved)
	}))
	mux.HandleFunc("GET /admin/vlan-boundary-policies", adminEndpoint("admin.vlan.read", func(w http.ResponseWriter, r *http.Request) {
		if !refreshVLANStore(w, vlanBoundary) {
			return
		}
		callerTenant, isOperator := adminVLANCallerTenant(r)
		writeJSON(w, http.StatusOK, map[string]any{
			"policies": vlanPoliciesVisibleTo(vlanBoundary.ListPolicies(), callerTenant, isOperator),
		})
	}))
	mux.HandleFunc("GET /admin/vlan-boundary-policies/export", adminEndpoint("admin.vlan.read", func(w http.ResponseWriter, r *http.Request) {
		// The export is what somebody pastes into a firewall. Built from the caller's own definitions only —
		// an export carrying another organization's subnets is that organization's network map leaving with it.
		if !refreshVLANStore(w, vlanBoundary) {
			return
		}
		callerTenant, isOperator := adminVLANCallerTenant(r)
		export := vlan.BuildBoundaryExport(
			vlanObjectsVisibleTo(vlanBoundary.ListObjects(), callerTenant, isOperator),
			vlanPoliciesVisibleTo(vlanBoundary.ListPolicies(), callerTenant, isOperator),
			time.Now().UTC().Format(time.RFC3339))
		writeJSON(w, http.StatusOK, export)
	}))
}

// vlanObjectOwnerNamed is whose definition of id a change or a deletion acts on: the caller's organization's, or,
// for an operator answering for the whole deployment, the one ?tenant_id= names (empty for the deployment's own),
// else the one definition of that id. A customer's definition is acted on from the whole deployment only with that
// customer selected, where its delegation is asked. ok is false once a refusal has been written.
func vlanObjectOwnerNamed(w http.ResponseWriter, r *http.Request, vlanBoundary *vlan.Store, id, verb, act string) (string, bool) {
	owner, wholeDeployment := adminVLANCallerTenant(r)
	named, hasNamed := r.URL.Query()["tenant_id"]
	if hasNamed && !wholeDeployment {
		if len(named) != 1 || strings.TrimSpace(named[0]) != strings.TrimSpace(owner) {
			writeError(w, http.StatusForbidden, fmt.Errorf("this request %s in organization %q; tenant_id names another", verb, owner))
			return "", false
		}
	}
	if wholeDeployment {
		if !refreshVLANStore(w, vlanBoundary) {
			return "", false
		}
		if hasNamed {
			if len(named) != 1 {
				writeError(w, http.StatusBadRequest, fmt.Errorf("tenant_id names one organization"))
				return "", false
			}
			owner = strings.TrimSpace(named[0])
		} else {
			owners := vlanBoundary.OwnersOfObject(id)
			if len(owners) > 1 {
				writeError(w, http.StatusConflict, fmt.Errorf("more than one organization has a network %q: name whose it is with tenant_id", id))
				return "", false
			}
			owner = ""
			if len(owners) == 1 {
				owner = owners[0]
			}
		}
		// ★★ A CUSTOMER'S DEFINITION IS DELETED ONLY IN THAT CUSTOMER, SELECTED (0.5.0 candidate review,
		// P1-3). Filling in the one organization that has the id let the deployment's administrator delete a
		// customer's definition without selecting the customer — and so without the customer's delegation, which
		// is checked when a request selects an organization. The deletion is held to what creating and changing
		// one already are: the owning organization selected (X-Operate-Tenant). The deployment's own definitions
		// are deleted as before. A change to one (PUT) is held to the same.
		if err := adminOperatorWriteTargetAllowed(r, owner, act); err != nil {
			writeError(w, http.StatusForbidden, err)
			return "", false
		}
	}
	return owner, true
}

func writeVLANMutationError(w http.ResponseWriter, err error) {
	if errors.Is(err, vlan.ErrNotFound) {
		writeError(w, http.StatusNotFound, vlan.ErrNotFound)
		return
	}
	if errors.Is(err, vlan.ErrPersistence) {
		writeError(w, http.StatusServiceUnavailable, errors.New("The network change could not be confirmed in storage. Reload before retrying."))
		return
	}
	var subnet vlan.InvalidSubnetError
	if errors.As(err, &subnet) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": subnet.Error(), "code": "invalid_subnet", "field": "cidrs", "value": subnet.Value})
		return
	}
	writeError(w, http.StatusBadRequest, err)
}

// vlanLegacyWriteRefused answers a customer's change to a definition that has no
// organization with what is true: it exists (the same caller sees it listed),
// and only the operator may change it. The store's authorization answered
// ErrNotFound, so the Console said "absent" about a row it had just shown.
// There is no oracle concern: unowned definitions are visible to every tenant.
// The store still re-checks ownership inside the transaction.
func vlanLegacyWriteRefused(w http.ResponseWriter, r *http.Request, store *vlan.Store, id string, policy bool) bool {
	if _, operator := adminVLANCallerTenant(r); operator || strings.TrimSpace(id) == "" {
		return false
	}
	if !refreshVLANStore(w, store) {
		return true
	}
	unowned := false
	if policy {
		for _, p := range store.ListPolicies() {
			if p.ID == id && strings.TrimSpace(p.TenantID) == "" {
				unowned = true
			}
		}
	} else if o, ok := store.GetObject("", id); ok && strings.TrimSpace(o.TenantID) == "" {
		unowned = true
	}
	if unowned {
		writeError(w, http.StatusForbidden, errors.New("This definition has no organization: it predates per-organization Networks and only the deployment operator can change or remove it."))
		return true
	}
	return false
}

// Reading legacy unowned definitions remains compatible, but modifying them
// requires the operator. Existing ownership cannot be reassigned by an upsert.
func vlanOwnerForWrite(r *http.Request, targetTenant string) func(string) bool {
	tenant, operator := adminVLANCallerTenant(r)
	return func(owner string) bool {
		owner = strings.TrimSpace(owner)
		if !operator && (owner == "" || owner != strings.TrimSpace(tenant)) {
			return false
		}
		return targetTenant == "" || owner == "" || owner == strings.TrimSpace(targetTenant)
	}
}

func refreshVLANStore(w http.ResponseWriter, store *vlan.Store) bool {
	if err := store.RefreshShared(); err != nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("Network configuration cannot be refreshed from storage."))
		return false
	}
	return true
}
