package main

// admin_agent_update_withdraw.go — taking back a release published for one tenant only.
//
// ★ WHY (2026-12-19). An operator standing inside a tenant publishes to that tenant's own shelf (a canary), and from
// then on that tenant's devices of that kind are offered the tenant's release instead of the one published for
// every tenant (ForTenant). Nothing took it back: the only way to move such a tenant was to publish again inside
// it, so a tenant given one early build stayed off the deployment's releases for that kind of device for good.
// Withdrawing removes the tenant's own entry, active and pending, and the tenant is offered the deployment's release
// for that kind of device again.
//
// What it does not do:
//   - it does not lower the floor (agent_update_sign_ratchet.go): withdrawing is what somebody who wanted to
//     re-publish an older version would do first;
//   - it does not move a device back: a device installs only a version newer than the one it runs;
//   - it does not delete the release's bytes. Nothing offers them once the manifest is gone, and they are erased
//     with the tenant (removeTenantWithCleanup).
//   - it does not touch the deployment's catalogue. That is published once for every tenant, and a withdrawal
//     there would stop every tenant's devices of that kind at once; it is refused here.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// errWithdrawNotATenant refuses a withdrawal outside a tenant: the catalogue and an empty scope have no tenant shelf.
var errWithdrawNotATenant = errors.New("only a release published for one tenant is withdrawn")

// agentUpdateWithdrawNotATenantCode is the refusal of a withdrawal asked outside any tenant.
const agentUpdateWithdrawNotATenantCode = "not_a_tenant_release"

// WithdrawTenantTarget removes one tenant's own release for one target, active and pending, and persists before
// it returns. It answers what it removed ("active", "pending"); nothing removed is not an error. The catalogue is
// refused.
func (s *publishedAgentUpdateStore) WithdrawTenantTarget(ctx context.Context, tenantID, platform, arch string) (map[string]agentpolicy.Envelope, error) {
	ctx = publicationWriteContext(ctx)
	if tenantShelfPrefix(tenantID) == "" {
		return nil, errWithdrawNotATenant
	}
	if s == nil {
		return map[string]agentpolicy.Envelope{}, nil
	}
	key := tenantTargetKey(tenantID, platform, arch)
	s.mu.Lock()
	defer s.mu.Unlock()
	var removed map[string]agentpolicy.Envelope
	err := s.updatePublicationLocked(ctx, func(candidate *publishedAgentUpdateStore) error {
		// Reset on every call: a shared store may run this more than once, each time over the current row.
		removed = map[string]agentpolicy.Envelope{}
		if env, ok := candidate.envelopes[key]; ok {
			removed["active"] = env
			delete(candidate.envelopes, key)
		}
		if env, ok := candidate.pending[key]; ok {
			removed["pending"] = env
			delete(candidate.pending, key)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errPublicationStore, err)
	}
	return removed, nil
}

// OwnTargetsFor lists the targets (platform/arch) for which one tenant has a release of its own, active or pending.
// The catalogue has none: what it holds is every tenant's.
func (s *publishedAgentUpdateStore) OwnTargetsFor(tenantID string) []string {
	out := []string{}
	prefix := tenantShelfPrefix(tenantID)
	if s == nil || prefix == "" {
		return out
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{}
	for _, set := range []map[string]agentpolicy.Envelope{s.envelopes, s.pending} {
		for k := range set {
			if target, ok := strings.CutPrefix(k, prefix); ok && !seen[target] {
				seen[target] = true
				out = append(out, target)
			}
		}
	}
	sort.Strings(out)
	return out
}

// registerAgentUpdateWithdrawRoutes serves DELETE /admin/agent-updates?platform=&arch=: withdraw the release
// published for the tenant being operated in, for one kind of device.
func registerAgentUpdateWithdrawRoutes(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc,
	store *publishedAgentUpdateStore, trustedKeys []string, isEnforcingEdge bool, writer *logs.Writer,
	evaluator decision.Evaluator, deviceFacing *publishedUpdates) {
	// control-plane-only: an enforcing Edge pulls its published set and refuses this, as it refuses PUT and POST.
	mux.HandleFunc("DELETE /admin/agent-updates", adminEndpoint("admin.platform.write", func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(publicationWriteContext(r.Context()))
		tenantID := agentUpdatePublishScope(r)
		if !agentUpdateReadContextMatches(w, r, tenantID) {
			return
		}
		if isEnforcingEdge {
			writeError(w, http.StatusConflict, fmt.Errorf("this edge pulls its published releases from the control "+
				"plane; withdraw there instead"))
			return
		}
		if tenantShelfPrefix(tenantID) == "" {
			writeJSON(w, http.StatusConflict, map[string]string{"code": agentUpdateWithdrawNotATenantCode,
				"error": "only a release published for one tenant is withdrawn; operate in that tenant. The release " +
					"published for every tenant is replaced by publishing another"})
			return
		}
		platform := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("platform")))
		arch := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("arch")))
		if !knownAgentUpdateTarget(platform, arch) {
			writeError(w, http.StatusBadRequest, fmt.Errorf("platform and arch name the kind of device whose release "+
				"is withdrawn (darwin or windows, arm64 or amd64)"))
			return
		}
		actor := actorOf(r)
		now := time.Now().UTC()
		// The attempt is recorded before the store is touched, and the request fails if it cannot be: the same
		// rule as publishing, for the same reason.
		attempt := agentUpdateWithdrawAuditLog(tenantID, platform, arch, nil, evaluator, sourceIPFromRequest(r), actor, now)
		attempt.EventType = "agent_update_withdraw_attempted"
		attempted := "attempted"
		attempt.Result = &attempted
		if aerr := writer.Append("audit.log.jsonl", attempt); aerr != nil {
			writeError(w, http.StatusInternalServerError, fmt.Errorf("nothing was withdrawn because the attempt "+
				"could not be recorded: %w", aerr))
			return
		}
		removed, err := store.WithdrawTenantTarget(r.Context(), tenantID, platform, arch)
		if err != nil || len(removed) == 0 {
			failed := agentUpdateWithdrawAuditLog(tenantID, platform, arch, nil, evaluator, sourceIPFromRequest(r), actor, now)
			failed.EventType = "agent_update_withdraw_failed"
			result, reason := "error", fmt.Sprintf("this tenant has no release of its own for %s/%s", platform, arch)
			status := http.StatusNotFound
			if err != nil {
				reason, status = err.Error(), http.StatusServiceUnavailable
			}
			failed.Result, failed.Reason = &result, &reason
			if aerr := writer.Append("audit.log.jsonl", failed); aerr != nil {
				log.Printf("agent_update_withdraw_audit_lost tenant=%s target=%s/%s err=%v", tenantID, platform, arch, aerr)
			}
			writeError(w, status, errors.New(reason))
			return
		}
		withdrawn := map[string]string{}
		manifests := map[string]agentupdate.Manifest{}
		for state, env := range removed {
			if m, oerr := agentupdate.Open(env, trustedKeys, now); oerr == nil {
				manifests[state] = m
				withdrawn[state] = m.Version
			} else {
				// Stored before and not verifiable now (an expired manifest): withdrawn all the same, named by digest.
				withdrawn[state] = "manifest " + env.PayloadSHA256
			}
		}
		log.Printf("agent_update_withdrawn_by_admin tenant=%s target=%s/%s withdrawn=%v", tenantID, platform, arch, withdrawn)
		outcome := agentUpdateWithdrawAuditLog(tenantID, platform, arch, removed, evaluator, sourceIPFromRequest(r), actor, now)
		for state, v := range withdrawn {
			outcome.Metadata[state+"_version"] = v
		}
		if aerr := writer.Append("audit.log.jsonl", outcome); aerr != nil {
			// The release IS withdrawn; putting it back to satisfy the audit would be a second change nobody asked
			// for. The caller is told what to reconcile.
			log.Printf("agent_update_withdraw_audit_lost tenant=%s target=%s/%s err=%v (the ATTEMPT is recorded and "+
				"this outcome is not)", tenantID, platform, arch, aerr)
			writeError(w, http.StatusInternalServerError, fmt.Errorf("the release for %s/%s IS withdrawn and the "+
				"outcome could NOT be recorded (%w): the trail holds an unresolved attempt", platform, arch, aerr))
			return
		}
		if _, wasActive := removed["active"]; wasActive {
			refreshDeviceFacingPublished(deviceFacing, store, tenantID, trustedKeys)
		}
		// What the tenant is offered for this kind of device now: the deployment's release, or nothing.
		offered := ""
		if env, ok := store.ForTenant(tenantID)[updateTargetKey(platform, arch)]; ok {
			if m, oerr := agentupdate.Open(env, trustedKeys, now); oerr == nil {
				offered = m.Version
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema_version": "admin_agent_updates.v1",
			"tenant_id":      tenantID,
			"withdrawn":      map[string]any{"platform": platform, "arch": arch, "versions": withdrawn},
			"offered":        offered,
		})
	}))
}

// knownAgentUpdateTarget is one of the kinds of device a release is published for.
func knownAgentUpdateTarget(platform, arch string) bool {
	return (platform == agentupdate.PlatformDarwin || platform == agentupdate.PlatformWindows) &&
		(arch == agentupdate.ArchARM64 || arch == agentupdate.ArchAMD64)
}

// agentUpdateWithdrawAuditLog records which tenant's release for which kind of device was withdrawn, by whom, and
// the digest of each manifest withdrawn, so the record ties to the publication it undid.
func agentUpdateWithdrawAuditLog(tenantID, platform, arch string, removed map[string]agentpolicy.Envelope,
	evaluator decision.Evaluator, sourceIP string, actor adminIdentity, now time.Time) model.AuditLog {
	action, result, targetType, tid := "agent_update_withdraw", "success", "tenant", tenantID
	reason := fmt.Sprintf("The release published for this tenant only was withdrawn for %s/%s.", platform, arch)
	meta := map[string]any{
		"actor_principal": actor.PrincipalID,
		"actor_tenant":    actor.TenantID,
		"actor_method":    actor.AuthMethod,
		"actor_label":     actor.PrincipalLabel,
		"actor_token_id":  actor.APITokenID,
		"platform":        platform,
		"arch":            arch,
	}
	for state, env := range removed {
		meta[state+"_manifest_sha256"] = env.PayloadSHA256
	}
	return model.AuditLog{
		ID:             randomEdgeID("audit_", now),
		TenantID:       tenantID,
		EventType:      "agent_update_withdrawn",
		TargetType:     &targetType,
		TargetID:       &tid,
		Action:         &action,
		Result:         &result,
		Reason:         &reason,
		PolicyBundleID: &evaluator.PolicyBundle.ID,
		EdgeRegionID:   &evaluator.EdgeRegionID,
		EdgeClusterID:  &evaluator.EdgeClusterID,
		SourceIP:       &sourceIP,
		ActorUserID:    stringPtr(actor.PrincipalID),
		Timestamp:      now.Format(time.RFC3339),
		Metadata:       meta,
	}
}
