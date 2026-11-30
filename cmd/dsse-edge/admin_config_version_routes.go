package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	configversion "github.com/lantern-networks/dsse-core/configversion"
	"github.com/lantern-networks/dsse-core/decision"
)

// Generic S6 config-version API (record + read versions for any admin resource).
// Moved verbatim out of newServerWithConfig (Phase 2 route-registration split,
func registerConfigVersionRoutes(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, config serverConfig, evaluator decision.Evaluator) {
	mux.HandleFunc("POST /admin/config-versions", byTheResourcesPermission(adminEndpoint, true, theResourceTheBodyNames, func(w http.ResponseWriter, r *http.Request) {
		if config.ConfigVersions == nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("config versioning is not enabled"))
			return
		}
		var req configVersionRecordRequest
		if err := decodeLimitedJSONBody(w, r, &req, maxEdgeRuntimeJSONBodyBytes); err != nil || strings.TrimSpace(req.ResourceType) == "" || strings.TrimSpace(req.ResourceID) == "" {
			writeError(w, http.StatusBadRequest, fmt.Errorf("resource_type and resource_id are required"))
			return
		}
		if refuseCertificateVersionsHere(w, req.ResourceType) {
			return
		}
		actor := strings.TrimSpace(req.Actor)
		if actor == "" {
			if identity, ok := adminIdentityFromRequest(r); ok {
				actor = identity.PrincipalID
			}
		}
		v, err := config.ConfigVersions.Record(r.Context(), adminTenantIDFromRequest(r), req.ResourceType, req.ResourceID, req.Action, actor, req.Note, req.Payload)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
	}))
	mux.HandleFunc("GET /admin/config-versions/{resource_type}/{resource_id}", byTheResourcesPermission(adminEndpoint, false, theResourceThePathNames, func(w http.ResponseWriter, r *http.Request) {
		if config.ConfigVersions == nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("config versioning is not enabled"))
			return
		}
		if refuseCertificateVersionsHere(w, r.PathValue("resource_type")) {
			return
		}
		versions, err := config.ConfigVersions.List(r.Context(), adminTenantIDFromRequest(r), r.PathValue("resource_type"), r.PathValue("resource_id"))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"versions": versions})
	}))
	mux.HandleFunc("GET /admin/config-versions/{resource_type}/{resource_id}/{version_no}", byTheResourcesPermission(adminEndpoint, false, theResourceThePathNames, func(w http.ResponseWriter, r *http.Request) {
		if config.ConfigVersions == nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("config versioning is not enabled"))
			return
		}
		if refuseCertificateVersionsHere(w, r.PathValue("resource_type")) {
			return
		}
		versionNo, perr := strconv.ParseInt(r.PathValue("version_no"), 10, 64)
		if perr != nil || versionNo <= 0 {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid version_no"))
			return
		}
		v, ok, err := config.ConfigVersions.Get(r.Context(), adminTenantIDFromRequest(r), r.PathValue("resource_type"), r.PathValue("resource_id"), versionNo)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, fmt.Errorf("version not found"))
			return
		}
		writeJSON(w, http.StatusOK, v)
	}))

	// (T) transport: the agent fetches the signing public key to PIN (so it can verify the signed agent-policy).
	// Pinning over the mTLS transport at deploy time is the trusted-channel establishment; the public key is
	// not secret. key_id lets the NE pick the right key.
}

// ★★ A CERTIFICATE'S HISTORY HOLDS ITS PRIVATE KEY, AND IS NOT CONFIGURATION (sixteenth and seventeenth reviews of
// 2026-11-20). A certificate's versions are kept by the node that serves it, beside the certificate, and rolled back
// to there (a_certificates_history_stays_on_its_node.go): no key is sent here, and the generic history — answered
// to whoever may read the organization's configuration — takes and answers none.
func refuseCertificateVersionsHere(w http.ResponseWriter, resourceType string) bool {
	if strings.TrimSpace(resourceType) != configversion.ResourceCertificate {
		return false
	}
	writeError(w, http.StatusNotFound, fmt.Errorf("a certificate's versions are kept by the node that serves it: "+
		"GET /admin/certs/{name}/versions on that node"))
	return true
}

// ★ A RESOURCE'S HISTORY IS ITS OWN PERMISSION'S, JUDGED BY THE GATE EVERY ROUTE PASSES (seventeenth and eighteenth
// reviews of 2026-11-20). An Edge keeps the history of what an administrator changes on it here, asked with the
// administrator's own credential. The routes asked for configuration's permission, so an administrator who may read
// the tenant restrictions on the Edge was refused their history here; then each request was held to its resource's
// permission by a check of the administrator's own roles and scopes beside the gate — which an operator acting inside
// an organization that delegated to them does not hold in their own right, so their change was made and its history
// refused. Each request now passes the administrators' gate itself, for the permission of the resource it names:
// delegation, scope and elevation are judged as they are on that resource's own routes.

// configVersionPermission is the permission a resource's history is read, or written, with.
func configVersionPermission(resourceType string, write bool) string {
	read, written := "admin.config.read", "admin.config.write"
	switch strings.TrimSpace(resourceType) {
	case configversion.ResourceTenantRestriction:
		read, written = "admin.swg.read", "admin.swg.write"
	case configversion.ResourceEastWest:
		read, written = "admin.eastwest.read", "admin.eastwest.write"
	case configversion.ResourceSteerExclusion:
		read, written = "admin.steering.read", "admin.steering.write"
	}
	if write {
		return written
	}
	return read
}

// byTheResourcesPermission answers each request through the administrators' gate for the permission of the resource
// it names. A request whose resource cannot be read is gated as configuration, and its handler refuses it after.
func byTheResourcesPermission(adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, write bool,
	resourceOf func(*http.Request) string, h http.HandlerFunc) http.HandlerFunc {
	gates := map[string]http.HandlerFunc{}
	for _, resource := range []string{"", configversion.ResourceTenantRestriction, configversion.ResourceEastWest, configversion.ResourceSteerExclusion} {
		permission := configVersionPermission(resource, write)
		if _, built := gates[permission]; !built {
			gates[permission] = adminEndpoint(permission, h)
		}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		gates[configVersionPermission(resourceOf(r), write)](w, r)
	}
}

// theResourceThePathNames is the resource a read of the history names in its path.
func theResourceThePathNames(r *http.Request) string { return r.PathValue("resource_type") }

// theResourceTheBodyNames is the resource a record of the history names in its body, read within the body's limit and
// given back to the handler as it was.
func theResourceTheBodyNames(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxEdgeRuntimeJSONBodyBytes+1))
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	var named struct {
		ResourceType string `json:"resource_type"`
	}
	_ = json.Unmarshal(raw, &named)
	return named.ResourceType
}
