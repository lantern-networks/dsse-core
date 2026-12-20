package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	assetcatalog "github.com/lantern-networks/dsse-core/assetcatalog"
)

// registerAssetCatalogAdmin wires the endpoint/group/service catalog admin API on the product edge. The
// catalog model + storage live in dsse-core (so audit logs reference named entities); these handlers reuse
// the admin.endpoints.* RBAC scope (endpoints/groups/services are the endpoint catalog). The Admin Console
// reads/writes through these.
// ★ THE CONTROL PLANE IS THE AUTHORITY FOR ASSETS (operator decision, 2026-08-11).
//
// "CP authority is absolute; Edges come and go." An Edge is a replaceable instance, so anything an operator
// authored on one is lost the moment that instance is replaced — and until this change the asset catalog was
// exactly that: endpoints, groups and services written to whichever Edge the console happened to reach, held
// nowhere else.
//
// These writes are therefore refused on a config-pulling Edge and authored on the control plane, which
// distributes them in the config bundle. That also makes deletion meaningful: the bundle can now carry the
// absence of an asset, because absence finally means "the authority does not have it" instead of "this
// instance never heard of it".
//
// ★ THE CUTOVER NEEDS A MIGRATION AND HAS NO SAFE DEFAULT. Turning reconciliation on while an Edge still holds
// assets the CP never received deletes them on the first pull. That is not hypothetical: it removed 47 on this
// lab's Edge (docs/2026-08-11_asset_reconciliation_deleted_47_operator_assets.md). Copy them up first —
// ops/migrate_edge_assets_to_cp.sh.
func registerAssetCatalogAdmin(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, store *assetcatalog.Store, syncEnrolled func(tenant string), nonDevices func(tenant string) map[string]bool, configSourceURL string, onChanged func(), audit func(*http.Request, string, string, string, string, any), restrictions func(tenant, id string) []string) {
	var mutationMu sync.Mutex
	changed := func() {
		if onChanged != nil {
			onChanged()
		}
	}
	record := func(r *http.Request, kind, id, operation string, value any, err error, found bool) {
		result := "saved"
		if !found {
			result = "not_found"
		}
		if err != nil {
			result = "rejected"
			if errors.Is(err, assetcatalog.ErrPersistence) || errors.Is(err, assetcatalog.ErrSharedUpdateUnconfirmed) {
				result = "persistence_unconfirmed"
			}
		}
		if audit != nil {
			audit(r, kind, id, operation, result, value)
		}
	}
	// syncNow refreshes the reader's organization's enrolled (steered) endpoints from the live inventory before a
	// read, so the catalog reflects devices enrolled after startup without a restart. No-op when not wired.
	syncNow := func(tenant string) {
		if syncEnrolled != nil {
			syncEnrolled(tenant)
		}
	}
	refreshShared := func(w http.ResponseWriter) bool {
		if err := store.RefreshShared(); err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("asset catalog cannot be refreshed"))
			return false
		}
		return true
	}
	writeAssetError := func(w http.ResponseWriter, err error, status int) {
		if errors.Is(err, assetcatalog.ErrCertPinEndpointOwnership) || errors.Is(err, assetcatalog.ErrApplicationEndpointOwnership) {
			writeError(w, http.StatusForbidden, err)
			return
		}
		if errors.Is(err, assetcatalog.ErrPersistence) {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("saving the asset catalog was not confirmed; reload and retry after storage recovers"))
			return
		}
		if errors.Is(err, assetcatalog.ErrSharedUpdateUnconfirmed) {
			writeError(w, http.StatusServiceUnavailable, err)
			return
		}
		var rule assetcatalog.GroupRuleError
		if errors.As(err, &rule) {
			refusal := map[string]string{"error": rule.Error(), "code": rule.Code, "field": rule.Field}
			if rule.Value != "" {
				refusal["value"] = rule.Value
			}
			writeJSON(w, http.StatusBadRequest, refusal)
			return
		}
		writeError(w, status, err)
	}
	// How the shared catalog is kept: as one snapshot, or as one row for each record. It is the deployment's,
	// not an organization's, and a release that only knows the snapshot refuses the catalog once it is kept as
	// rows — so moving it is an act of whoever operates the deployment, after every control plane runs this
	// release. See assetcatalog/one_record_is_one_row.go.
	mux.HandleFunc("GET /admin/assets/storage", adminEndpoint("admin.state.read", func(w http.ResponseWriter, r *http.Request) {
		if !adminCallerIsOperator(r) {
			writeError(w, http.StatusForbidden, fmt.Errorf("reading how the deployment keeps its catalog is for whoever operates this deployment; it is not an organization's setting"))
			return
		}
		if !refreshShared(w) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"kept_as": store.KeptAs()})
	}))
	mux.HandleFunc("PUT /admin/assets/storage", adminEndpoint("admin.platform.write", func(w http.ResponseWriter, r *http.Request) {
		if !adminCallerIsOperator(r) {
			writeError(w, http.StatusForbidden, fmt.Errorf("changing how the deployment keeps its catalog is for whoever operates this deployment; it is not an organization's setting"))
			return
		}
		if configWriteRejectedWhenSourced(w, configSourceURL, "the catalog's storage") {
			return
		}
		var body struct {
			KeepAs string `json:"keep_as"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("give {\"keep_as\": \"rows\"} or {\"keep_as\": \"snapshot\"}"))
			return
		}
		mutationMu.Lock()
		defer mutationMu.Unlock()
		var err error
		switch body.KeepAs {
		case "rows":
			err = store.KeepAsRows(r.Context())
		case "snapshot":
			err = store.KeepAsSnapshot(r.Context())
		default:
			writeError(w, http.StatusBadRequest, fmt.Errorf("keep_as is \"rows\" or \"snapshot\""))
			return
		}
		record(r, "storage", "asset_catalog", "keep_as_"+body.KeepAs, map[string]string{"keep_as": body.KeepAs}, err, true)
		if errors.Is(err, assetcatalog.ErrCannotKeepAsRows) {
			writeError(w, http.StatusConflict, fmt.Errorf("this deployment keeps its catalog in a file on one machine; there are no rows to keep it in"))
			return
		}
		if errors.Is(err, assetcatalog.ErrSnapshotUnreadable) {
			writeError(w, http.StatusConflict, fmt.Errorf("the catalog is kept as a snapshot and the stored snapshot cannot be used: it does not read as a catalog, or it is missing or empty while records are still held as rows beside it. Nothing was changed, and those rows were kept. Restore the catalog before anything else"))
			return
		}
		if errors.Is(err, assetcatalog.ErrMoveNotConfirmed) {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("the move was sent to the database and its answer did not arrive, so the catalog is kept either way; read how it is kept (GET) once the database answers, and do not start an earlier release until that says \"snapshot\""))
			return
		}
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("the catalog was not moved, and is kept as it was; retry when the database answers"))
			return
		}
		changed()
		writeJSON(w, http.StatusOK, map[string]string{"kept_as": store.KeptAs()})
	}))
	mux.HandleFunc("GET /admin/assets/endpoints", adminEndpoint("admin.endpoints.read", func(w http.ResponseWriter, r *http.Request) {
		if !refreshShared(w) {
			return
		}
		tenant := adminTenantIDFromRequest(r)
		syncNow(tenant)
		known := map[string]bool{}
		if nonDevices != nil {
			known = nonDevices(tenant)
		}
		writeJSON(w, http.StatusOK, catalogEndpointViews(store.ListEndpoints(tenant), known))
	}))
	mux.HandleFunc("POST /admin/assets/endpoints", adminEndpoint("admin.endpoints.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "endpoint assets") {
			return
		}
		var e assetcatalog.Endpoint
		if err := decodeLimitedJSONBody(w, r, &e, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("decode endpoint: %w", err))
			return
		}
		// ★ The organization comes from the caller, and naming another is ANSWERED rather than silently
		// replaced (2026-08-18): an operator authoring a endpoint asset FOR a customer used to get 200 with the
		// record filed under the operator's own organization, where that customer never sees it.
		tenantForWrite, terr := adminTenantForWrite(r, e.TenantID)
		if terr != nil {
			writeError(w, http.StatusForbidden, terr)
			return
		}
		e.TenantID = tenantForWrite
		mutationMu.Lock()
		defer mutationMu.Unlock()
		stored, err := store.UpsertEndpointContext(r.Context(), e)
		item := stored
		if err != nil {
			item = e
		}
		record(r, "endpoint", item.ID, "upsert", item, err, true)
		if err != nil {
			writeAssetError(w, err, http.StatusBadRequest)
			return
		}
		changed()
		writeJSON(w, http.StatusOK, stored)
	}))
	mux.HandleFunc("DELETE /admin/assets/endpoints/{id}", adminEndpoint("admin.endpoints.write", func(w http.ResponseWriter, r *http.Request) {
		// Deleting locally would be undone by the next bundle anyway — and worse, it would look like it worked.
		if configWriteRejectedWhenSourced(w, configSourceURL, "endpoint assets") {
			return
		}
		mutationMu.Lock()
		defer mutationMu.Unlock()
		// What a deny reaches through a group the server is in counts as naming it (restrictionsOnServer).
		if restrictions != nil && refuseRestrictionInUse(w, "server", restrictionsOnServer(store, restrictions, adminTenantIDFromRequest(r), r.PathValue("id"))) {
			record(r, "endpoint", r.PathValue("id"), "delete", nil, errRestrictionInUse, true)
			return
		}
		ok, err := store.DeleteEndpointContext(r.Context(), adminTenantIDFromRequest(r), r.PathValue("id"))
		record(r, "endpoint", r.PathValue("id"), "delete", nil, err, ok)
		if err != nil {
			writeAssetError(w, err, http.StatusBadRequest) // persistence errors are classified separately
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, fmt.Errorf("endpoint not found"))
			return
		}
		changed()
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": r.PathValue("id")})
	}))

	mux.HandleFunc("GET /admin/assets/groups", adminEndpoint("admin.endpoints.read", func(w http.ResponseWriter, r *http.Request) {
		if !refreshShared(w) {
			return
		}
		writeJSON(w, http.StatusOK, store.ListGroups(adminTenantIDFromRequest(r)))
	}))
	mux.HandleFunc("POST /admin/assets/groups", adminEndpoint("admin.endpoints.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "endpoint group assets") {
			return
		}
		var g assetcatalog.Group
		if err := decodeLimitedJSONBody(w, r, &g, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("decode group: %w", err))
			return
		}
		// ★ The organization comes from the caller, and naming another is ANSWERED rather than silently
		// replaced (2026-08-18): an operator authoring a asset group FOR a customer used to get 200 with the
		// record filed under the operator's own organization, where that customer never sees it.
		tenantForWrite, terr := adminTenantForWrite(r, g.TenantID)
		if terr != nil {
			writeError(w, http.StatusForbidden, terr)
			return
		}
		g.TenantID = tenantForWrite
		mutationMu.Lock()
		defer mutationMu.Unlock()
		stored, err := store.UpsertGroupContext(r.Context(), g)
		item := stored
		if err != nil {
			item = g
		}
		record(r, "group", item.ID, "upsert", item, err, true)
		if err != nil {
			writeAssetError(w, err, http.StatusBadRequest)
			return
		}
		changed()
		writeJSON(w, http.StatusOK, stored)
	}))
	mux.HandleFunc("GET /admin/assets/groups/{group_id}/members", adminEndpoint("admin.endpoints.read", func(w http.ResponseWriter, r *http.Request) {
		if !refreshShared(w) {
			return
		}
		syncNow(adminTenantIDFromRequest(r))
		writeJSON(w, http.StatusOK, store.ResolveGroupMembers(adminTenantIDFromRequest(r), r.PathValue("group_id")))
	}))
	mux.HandleFunc("DELETE /admin/assets/groups/{id}", adminEndpoint("admin.endpoints.write", func(w http.ResponseWriter, r *http.Request) {
		// Deleting locally would be undone by the next bundle anyway — and worse, it would look like it worked.
		if configWriteRejectedWhenSourced(w, configSourceURL, "endpoint group assets") {
			return
		}
		mutationMu.Lock()
		defer mutationMu.Unlock()
		if restrictions != nil && refuseRestrictionInUse(w, "group", restrictions(adminTenantIDFromRequest(r), r.PathValue("id"))) {
			record(r, "group", r.PathValue("id"), "delete", nil, errRestrictionInUse, true)
			return
		}
		ok, err := store.DeleteGroupContext(r.Context(), adminTenantIDFromRequest(r), r.PathValue("id"))
		record(r, "group", r.PathValue("id"), "delete", nil, err, ok)
		if err != nil {
			writeAssetError(w, err, http.StatusInternalServerError)
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, fmt.Errorf("group not found"))
			return
		}
		changed()
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": r.PathValue("id")})
	}))

	mux.HandleFunc("GET /admin/assets/services", adminEndpoint("admin.endpoints.read", func(w http.ResponseWriter, r *http.Request) {
		if !refreshShared(w) {
			return
		}
		writeJSON(w, http.StatusOK, store.ListServices(adminTenantIDFromRequest(r)))
	}))
	mux.HandleFunc("POST /admin/assets/services", adminEndpoint("admin.endpoints.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "service assets") {
			return
		}
		var svc assetcatalog.Service
		if err := decodeLimitedJSONBody(w, r, &svc, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("decode service: %w", err))
			return
		}
		// ★ The organization comes from the caller, and naming another is ANSWERED rather than silently
		// replaced (2026-08-18): an operator authoring a asset service FOR a customer used to get 200 with the
		// record filed under the operator's own organization, where that customer never sees it.
		tenantForWrite, terr := adminTenantForWrite(r, svc.TenantID)
		if terr != nil {
			writeError(w, http.StatusForbidden, terr)
			return
		}
		svc.TenantID = tenantForWrite
		mutationMu.Lock()
		defer mutationMu.Unlock()
		stored, err := store.UpsertServiceContext(r.Context(), svc)
		item := stored
		if err != nil {
			item = svc
		}
		record(r, "service", item.ID, "upsert", item, err, true)
		if err != nil {
			writeAssetError(w, err, http.StatusBadRequest)
			return
		}
		changed()
		writeJSON(w, http.StatusOK, stored)
	}))
	mux.HandleFunc("DELETE /admin/assets/services/{id}", adminEndpoint("admin.endpoints.write", func(w http.ResponseWriter, r *http.Request) {
		// Deleting locally would be undone by the next bundle anyway — and worse, it would look like it worked.
		if configWriteRejectedWhenSourced(w, configSourceURL, "service assets") {
			return
		}
		mutationMu.Lock()
		defer mutationMu.Unlock()
		ok, err := store.DeleteServiceContext(r.Context(), adminTenantIDFromRequest(r), r.PathValue("id"))
		record(r, "service", r.PathValue("id"), "delete", nil, err, ok)
		if err != nil {
			writeAssetError(w, err, http.StatusInternalServerError)
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, fmt.Errorf("service not found"))
			return
		}
		changed()
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": r.PathValue("id")})
	}))
}

// normalizeAssetPlatform maps an OS a device reported ("macOS 26.1", "Windows 11 24H2", …) to the catalog's
// platform value ("macos" / "windows"), and anything else to "". Darwin is the macOS kernel's name, and holds
// "win".
func normalizeAssetPlatform(os string) string {
	l := strings.ToLower(strings.TrimSpace(os))
	switch {
	case strings.Contains(l, "mac"), strings.Contains(l, "darwin"):
		return "macos"
	case strings.Contains(l, "win"):
		return "windows"
	default:
		return ""
	}
}
