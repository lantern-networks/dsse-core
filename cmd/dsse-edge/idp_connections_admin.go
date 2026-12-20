package main

import (
	"database/sql"
	"errors"
	"fmt"
	"github.com/lantern-networks/dsse-core/blobstore"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/humanidentity"
	idpregistry "github.com/lantern-networks/dsse-core/idpregistry"
)

// registerIdPConnectionsAdmin wires the per-tenant END-USER IdP registry admin API (proprietary control
// plane): the trusted IdP connections a policy's federated re-authentication redirects to, plus the tenant
// default. CRUD + set-default; the RP client secret is redacted on read. Model + storage live in dsse-core
// (idpregistry); this is the product edge's admin surface over it. See
// docs/idp_federated_authentication_design.md.
func registerIdPConnectionsAdmin(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, store *idpregistry.Store, configSourceURL string, record func(*http.Request, string, string, string), callbackURLs []string, people humanidentity.HumanIdentityDirectoryRuntimeStore) {
	if record == nil {
		record = func(*http.Request, string, string, string) {}
	}
	mux.HandleFunc("GET /admin/idp-connections", adminEndpoint("admin.idp.read", func(w http.ResponseWriter, r *http.Request) {
		tenant := adminTenantIDFromRequest(r)
		conns, defaultID, err := store.TenantSnapshot(tenant)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("identity provider settings cannot be read"))
			return
		}
		redacted := make([]idpregistry.Connection, 0, len(conns))
		for _, c := range conns {
			redacted = append(redacted, c.Redacted())
		}
		// ★ THE ADDRESSES THE IdP MUST KNOW (2026-12-11, found writing the IdP integration help). The IdP's
		// application has to list every redirect URI a sign-in can come back to — one per entrance — and the
		// Console showed none of them, so a tenant administrator could not finish the IdP side without asking
		// the operator. They are the broker origins this deployment is configured with, never a request's Host.
		writeJSON(w, http.StatusOK, map[string]any{
			"connections":    redacted,
			"default_idp_id": defaultID,
			"callback_urls":  append([]string{}, callbackURLs...),
		})
	}))

	mux.HandleFunc("POST /admin/idp-connections", adminEndpoint("admin.idp.write", func(w http.ResponseWriter, r *http.Request) {
		// ★★★ WHO MAY SIGN IN IS THE CONTROL PLANE'S (2026-08-24, measured). Asked of both nodes with one
		// administrator session, this Edge answered FOUR connections and the control plane answered zero — the
		// authority had never heard of any of them. An identity provider added here decides who can sign in to
		// one node, which is not a thing a deployment can mean.
		if configWriteRejectedWhenSourced(w, configSourceURL, "an identity-provider connection") {
			return
		}
		var conn idpregistry.Connection
		if err := decodeLimitedJSONBody(w, r, &conn, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("decode idp connection: %w", err))
			return
		}
		// ★ THE ORGANIZATION COMES FROM THE CALLER, AND NAMING ANOTHER IS ANSWERED (2026-08-18). This assigned
		// the caller's tenant over whatever the body said, silently: an operator registering an IdP FOR a
		// customer got 200 and the connection filed under the OPERATOR's own organization, where the customer
		// will never see it and nobody is told. adminTenantForWrite is the shared answer — an operator may name
		// another organization, a customer naming one is refused rather than redirected.
		tenantForWrite, terr := adminTenantForWrite(r, conn.TenantID)
		if terr != nil {
			writeError(w, http.StatusForbidden, terr)
			return
		}
		conn.TenantID = tenantForWrite
		stored, err := store.UpsertContext(r.Context(), conn)
		if err != nil {
			writeError(w, statusForIdPStoreError(err), err)
			return
		}
		record(r, stored.TenantID, stored.IdPID, "upserted")
		writeJSON(w, http.StatusOK, stored.Redacted())
	}))

	mux.HandleFunc("DELETE /admin/idp-connections/{id}", adminEndpoint("admin.idp.write", func(w http.ResponseWriter, r *http.Request) {
		// ★★★ WHO MAY SIGN IN IS THE CONTROL PLANE'S (2026-08-24, measured). Asked of both nodes with one
		// administrator session, this Edge answered FOUR connections and the control plane answered zero — the
		// authority had never heard of any of them. An identity provider added here decides who can sign in to
		// one node, which is not a thing a deployment can mean.
		if configWriteRejectedWhenSourced(w, configSourceURL, "an identity-provider connection") {
			return
		}
		// Its people leave the list first, and only a connection this organization has takes them
		// (a_deleted_idps_people_leave_the_list.go).
		tenant, id := adminTenantIDFromRequest(r), strings.TrimSpace(r.PathValue("id"))
		rows, defaultID, serr := store.TenantSnapshot(tenant)
		if serr != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("identity provider settings cannot be read"))
			return
		}
		found := false
		for _, c := range rows {
			found = found || strings.TrimSpace(c.IdPID) == id
		}
		if !found {
			writeError(w, http.StatusNotFound, fmt.Errorf("idp connection not found"))
			return
		}
		// The registry refuses to delete the default while others remain; asked before the list is touched, so the
		// refusal changes nothing (review R3-2).
		if strings.TrimSpace(defaultID) == id && len(rows) > 1 {
			writeError(w, http.StatusBadRequest, fmt.Errorf("cannot delete the default IdP %q while others exist; set a new default first", id))
			return
		}
		now := time.Now().UTC()
		removed, perr := removePeopleImportedBy(r.Context(), people, tenant, id, now)
		if perr != nil {
			writeError(w, http.StatusServiceUnavailable, perr)
			return
		}
		ok, err := store.DeleteContext(r.Context(), tenant, r.PathValue("id"))
		if err != nil || !ok {
			// The connection stays, so its people come back.
			if berr := putPeopleBack(r.Context(), people, tenant, removed, now); berr != nil {
				log.Printf("idp connection %q delete failed and its people could not all be put back: %v", id, berr)
				if err == nil {
					err = fmt.Errorf("idp connection not found")
				}
				writeError(w, http.StatusServiceUnavailable, fmt.Errorf("%v; %w", err, berr))
				return
			}
		}
		if err != nil {
			writeError(w, statusForIdPStoreError(err), err)
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, fmt.Errorf("idp connection not found"))
			return
		}
		record(r, tenant, r.PathValue("id"), "deleted")
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "id": r.PathValue("id"), "removed_people": len(removed)})
	}))

	mux.HandleFunc("POST /admin/idp-connections/{id}/default", adminEndpoint("admin.idp.write", func(w http.ResponseWriter, r *http.Request) {
		// ★★★ WHO MAY SIGN IN IS THE CONTROL PLANE'S (2026-08-24, measured). Asked of both nodes with one
		// administrator session, this Edge answered FOUR connections and the control plane answered zero — the
		// authority had never heard of any of them. An identity provider added here decides who can sign in to
		// one node, which is not a thing a deployment can mean.
		if configWriteRejectedWhenSourced(w, configSourceURL, "an identity-provider connection") {
			return
		}
		if err := store.SetDefaultContext(r.Context(), adminTenantIDFromRequest(r), r.PathValue("id")); err != nil {
			writeError(w, statusForIdPStoreError(err), err)
			return
		}
		record(r, adminTenantIDFromRequest(r), r.PathValue("id"), "default_set")
		writeJSON(w, http.StatusOK, map[string]string{"status": "default_set", "id": r.PathValue("id")})
	}))

	// Non-interactive connection test (the Console "Test" button): probe the registered IdP's published signing
	// keys + OIDC discovery so an operator gets an OK/not-OK verdict right after registering, without driving a
	// full login. A safe, idempotent, side-effect-free READ — GET (so it uses the same auth path as the other
	// reads, with no mutating-method CSRF requirement). admin.idp.read.
	mux.HandleFunc("GET /admin/idp-connections/{id}/test", adminEndpoint("admin.idp.read", func(w http.ResponseWriter, r *http.Request) {
		rows, _, err := store.TenantSnapshot(adminTenantIDFromRequest(r))
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("identity provider settings cannot be read"))
			return
		}
		var conn idpregistry.Connection
		ok := false
		for _, c := range rows {
			if c.IdPID == r.PathValue("id") {
				conn = c
				ok = true
				break
			}
		}
		if !ok {
			writeError(w, http.StatusNotFound, fmt.Errorf("idp connection not found"))
			return
		}
		writeJSON(w, http.StatusOK, testIdPConnection(conn))
	}))
}

func statusForIdPStoreError(err error) int {
	if errors.Is(err, idpregistry.ErrPersistence) {
		return http.StatusInternalServerError
	}
	return http.StatusBadRequest
}

// A pulling Edge stores its received registry locally, never in shared CP authority.
func idpPersisterForRole(value string, db *sql.DB, sourceURL string) (blobstore.Persister, error) {
	if strings.TrimSpace(sourceURL) != "" {
		if storeBackend(value) == "postgres" {
			return nil, fmt.Errorf("received identity provider settings require a node-local file path or in-memory cache")
		}
		db = nil
	}
	return cpStateBlobPersister(value, db, "idp_connections")
}
