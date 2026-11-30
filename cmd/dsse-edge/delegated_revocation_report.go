package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/delegatedgrant"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/tenantca"
)

type delegatedRevocationReport struct {
	TenantID string `json:"tenant_id"`
	GrantID  string `json:"grant_id"`
	Reason   string `json:"reason"`
}

// Reconcile durable local revocations until the authority holds them. Reports
// can only revoke existing grants, never create or expand a permission.
// restart-durability: ephemeral — what the authority holds is re-learnt from its next whole set.
// Revocations live in the delegated-grant store; restart resends its revoked
// records, so a node-local store file is required for durable pending reports.
//
// ★★ A REVOCATION THE CONTROL PLANE TOOK IS HELD THERE ONLY UNTIL ITS NEXT WHOLE SET SAYS OTHERWISE (eighteenth review
// of 2026-11-20). The reporter kept every revocation the control plane had answered as taken, forever: a control plane
// restored from before the revocation showed the delegated grant active in its configuration, and was never told again.
// What the control plane holds is its last whole set of delegated grants; an answer to a report speaks for the epoch
// the report was made in, and no longer (what_the_authority_holds.go).
type delegatedRevocationReporter struct {
	url    string
	client *http.Client
	logf   func(string, ...interface{})
}

// delegatedRevocationsTheAuthorityHolds is, by delegated grant, whether the control plane holds it revoked.
var delegatedRevocationsTheAuthorityHolds = newAuthorityView()

var (
	delegatedGrantRevokedThere = sha256.Sum256([]byte("revoked"))
	delegatedGrantActiveThere  = sha256.Sum256([]byte("not revoked"))
)

func delegatedGrantKey(tenantID, grantID string) string {
	b, _ := json.Marshal([]string{tenantID, grantID})
	return string(b)
}

// theAuthorityHoldsTheseDelegatedGrants records the control plane's whole set of delegated grants, as revoked or not.
func theAuthorityHoldsTheseDelegatedGrants(grants []model.DelegatedAccessGrant) {
	versions := make(map[string][32]byte, len(grants))
	for _, g := range grants {
		v := delegatedGrantActiveThere
		if g.Status == "revoked" {
			v = delegatedGrantRevokedThere
		}
		versions[delegatedGrantKey(g.TenantID, g.ID)] = v
	}
	delegatedRevocationsTheAuthorityHolds.HoldsExactly(versions)
}

func (p *delegatedRevocationReporter) report(ctx context.Context, grant model.DelegatedAccessGrant) error {
	if p == nil || p.client == nil || strings.TrimSpace(p.url) == "" {
		return errors.New("control-plane revocation reporting is not configured")
	}
	asked := delegatedRevocationsTheAuthorityHolds.Epoch() // its answer speaks for this epoch only
	if grant.Status != "revoked" {
		return errors.New("grant is not revoked")
	}
	body, _ := json.Marshal(delegatedRevocationReport{grant.TenantID, grant.ID, stringPtrValue(grant.RevocationReason)})
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	target, err := machineDoorTarget(p.url) // the leading region's door, as every machine report
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return errors.New("control-plane revocation could not be confirmed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		// The control plane holds no such delegated grant: there is nothing to revoke there. Not sent again until a
		// whole set of the control plane's says it holds it.
		delegatedRevocationsTheAuthorityHolds.Answered(asked, delegatedGrantKey(grant.TenantID, grant.ID), delegatedGrantRevokedThere)
		return errors.New("the control plane holds no such delegated grant")
	}
	var ack struct {
		TenantID string `json:"tenant_id"`
		GrantID  string `json:"grant_id"`
		Status   string `json:"status"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&ack) != nil || ack.TenantID != grant.TenantID || ack.GrantID != grant.ID || ack.Status != "revoked" {
		return errors.New("control-plane revocation could not be confirmed")
	}
	delegatedRevocationsTheAuthorityHolds.Answered(asked, delegatedGrantKey(grant.TenantID, grant.ID), delegatedGrantRevokedThere)
	return nil
}

func (p *delegatedRevocationReporter) reconcileOnce(ctx context.Context, store *delegatedgrant.Store) {
	if p == nil || store == nil {
		return
	}
	present := map[string]bool{}
	for _, grant := range store.Snapshot() {
		key := delegatedGrantKey(grant.TenantID, grant.ID)
		present[key] = true
		if grant.Status != "revoked" || delegatedRevocationsTheAuthorityHolds.Holds(key, delegatedGrantRevokedThere) {
			continue
		}
		if err := p.report(ctx, grant); err != nil && p.logf != nil {
			p.logf("delegated_revocation_report_unconfirmed tenant=%q grant=%q", grant.TenantID, grant.ID)
		}
	}
	delegatedRevocationsTheAuthorityHolds.Forget(present)
}
func (p *delegatedRevocationReporter) reconcile(ctx context.Context, store *delegatedgrant.Store, interval time.Duration) {
	if p == nil || interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		p.reconcileOnce(ctx, store)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func registerDelegatedRevocationReport(mux *http.ServeMux, store *delegatedgrant.Store, registry *tenantca.TenantCARegistry, source string, devMode bool, writer *logs.Writer) {
	if store == nil || strings.TrimSpace(source) != "" {
		return
	}
	mux.HandleFunc("POST /delegated-grant-revocations", func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(captureCPWriteLease(r.Context()))
		// ★ AN EDGE OF THE OPERATOR, NAMED IN THE MAP, AS FOR A GRANT (eighteenth review of 2026-11-20). The route took
		// the audit door's judgement, which without a map takes an organization's device certificate for its
		// organization: a device could revoke its organization's delegations. It takes an Edge's report only.
		shipper, verified := anEdgeOfTheOperatorFrom(r, registry)
		if !verified && !devMode {
			writeError(w, http.StatusForbidden, errors.New("delegated-grant revocations are taken from an Edge the "+
				"-audit-ingest-authority map names, with a certificate the operator's Edge CA issued"))
			return
		}
		var body delegatedRevocationReport
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		if dec.Decode(&body) != nil || dec.Decode(&struct{}{}) != io.EOF || strings.TrimSpace(body.TenantID) == "" || strings.TrimSpace(body.GrantID) == "" {
			writeError(w, http.StatusBadRequest, errors.New("invalid revocation report"))
			return
		}
		if (verified || !devMode) && !edgeMayShipForTenant(shipper, body.TenantID) {
			writeError(w, http.StatusForbidden, errors.New("Edge is not authorized to report for this tenant"))
			return
		}
		now := time.Now().UTC()
		_, err := store.RevokeForTenantContext(r.Context(), body.TenantID, body.GrantID, body.Reason, now)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, delegatedgrant.ErrAbsent) {
				status = http.StatusNotFound
			}
			if errors.Is(err, delegatedgrant.ErrPersistence) {
				status = http.StatusServiceUnavailable
			}
			writeError(w, status, errors.New("revocation could not be confirmed by the authority"))
			return
		}
		if writer != nil {
			if err := writer.Append("audit.log.jsonl", map[string]any{"event_type": "delegated_access_grant_revocation_reported", "tenant_id": body.TenantID, "grant_id": body.GrantID, "reporter": shipper.Identity, "result": "revoked", "timestamp": now.Format(time.RFC3339)}); err != nil {
				writeError(w, http.StatusServiceUnavailable, errors.New("revocation audit could not be confirmed"))
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"tenant_id": body.TenantID, "grant_id": body.GrantID, "status": "revoked"})
	})
}
