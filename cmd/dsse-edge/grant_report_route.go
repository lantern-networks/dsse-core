package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/grantstore"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// registerGrantReportRoute receives the grants an Edge minted, so the authority holds what the fleet has
// approved — and so a revocation authored here reaches every node through the config bundle.
//
// ★ SAME RULES AS THE CONNECTOR REPORT NEXT DOOR. A node that PULLS its configuration is not the authority
// for this and must not receive it; the reporting node is identified by the client certificate it presents;
// and the receiver RECORDS rather than re-decides — the ceremony already happened, against an identity
// provider this deployment registered, and this says what it produced.
//
// registry is the organization registry this node authors (one at most), asked whether an organization a report
// names is deleted or erased; the start passes it, and a test of something else may leave it out.
func registerGrantReportRoute(mux *http.ServeMux, grants *grantstore.Store,
	tenantCARegistry *tenantca.TenantCARegistry, configSourceURL string, devMode bool, registries ...adminTenantModelRuntimeStore) {
	var registry adminTenantModelRuntimeStore
	if len(registries) > 0 {
		registry = registries[0]
	}
	if grants == nil || strings.TrimSpace(configSourceURL) != "" {
		return
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(captureCPWriteLease(r.Context()))
		// An Edge's, never a device's, with the map or without it (anEdgeOfTheOperatorFrom).
		shipper, verified := anEdgeOfTheOperatorFrom(r, tenantCARegistry)
		if !verified && !devMode {
			writeError(w, http.StatusForbidden, fmt.Errorf("grant-report: this request is from no Edge the "+
				"-audit-ingest-authority map names, with a certificate the operator's Edge CA issued, so these grants "+
				"could not be attributed to an Edge"))
			return
		}
		var body struct {
			Grants          []grantstore.Grant `json:"grants"`
			ProtectedGrants []grantstore.Grant `json:"protected_grants,omitempty"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
		if err := decoder.Decode(&body); err != nil || body.Grants == nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid grant report"))
			return
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid grant report"))
			return
		}
		// ★ EVERY GRANT IS OF AN ORGANIZATION THIS EDGE SERVES (fifteenth review of 2026-11-20). The report was
		// taken from any certificate the listener verified, and its grants for any organization recorded — a
		// device's certificate among them, where the listener trusts the organizations' device CAs.
		if !devMode {
			for _, g := range append(append([]grantstore.Grant(nil), body.Grants...), body.ProtectedGrants...) {
				if !edgeMayShipForTenant(shipper, g.TenantID) {
					writeError(w, http.StatusForbidden, fmt.Errorf("grant-report: this Edge is not authorized for "+
						"an organization the report names"))
					return
				}
			}
		}
		// ★ AND ONLY OF THE ORGANIZATION'S LIFETIME THAT IS LIVE (eighteenth review of 2026-11-20). An Edge that had not
		// erased an organization's grants reported them as grants this control plane had lost, and an erased
		// organization's grants were recorded here again; and a grant of an organization deleted and made again under
		// the same id was taken as the new one's. A grant names the incarnation it was minted in, and is taken only
		// while that incarnation is the live one (organization_incarnation.go).
		for _, g := range append(append([]grantstore.Grant(nil), body.Grants...), body.ProtectedGrants...) {
			if status, err := aGrantIsOfTheLiveOrganization(r.Context(), registry, g); err != nil {
				writeError(w, status, fmt.Errorf("grant-report: %w", err))
				return
			}
		}
		added, updated, err := grants.MergeCheckedContext(r.Context(), append(body.Grants, body.ProtectedGrants...), time.Now().UTC())
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, grantstore.ErrConflict) {
				status = http.StatusConflict
			}
			if errors.Is(err, grantstore.ErrPersistence) {
				status = http.StatusServiceUnavailable
			}
			log.Printf("grant_report_rejected status=%d added=%d updated=%d", status, added, updated)
			result := map[string]any{"error": "grant-report could not confirm the update", "added": added, "updated": updated, "changed": added > 0 || updated > 0}
			if errors.Is(err, grantstore.ErrPersistence) {
				result["persistence"] = "unconfirmed"
			}
			writeJSON(w, status, result)
			return
		}
		if added > 0 || updated > 0 {
			log.Printf("grant_report_recorded added=%d updated=%d", added, updated)
		}
		writeJSON(w, http.StatusOK, map[string]any{"added": added, "updated": updated})
	}
	mux.HandleFunc("POST /grant-report", handler)
	mux.HandleFunc("POST /grant-report-v2", handler)
}
