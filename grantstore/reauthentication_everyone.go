package grantstore

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
)

// RequireReauthenticationForEveryoneContext makes every grant of a tenant whose verified sign-in is not after
// `at` need a fresh sign-in, wherever that grant is held: on the control plane, or on an Edge that minted it
// and the control plane never saw.
//
// It is the tenant-wide row the fence index already reads (the same shape consolidation writes when a tenant
// has too many fences), so every reader — the Edge's single authorization check, the broker, a new sign-in's
// auth_time check — applies it without change, and it travels to Edges as a protected grant. A boundary only
// ever moves later.
//
// Used after a deployment is restored from a backup: grants revoked after the backup was taken come back with
// it, and so do grants nobody should still hold.
func (s *Store) RequireReauthenticationForEveryoneContext(ctx context.Context, tenant string, at time.Time) (Grant, error) {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" || at.IsZero() || at.Unix() <= 0 {
		return Grant{}, ErrInvalidGrant
	}
	var out Grant
	handled, err := s.mutateShared(ctx, func(c *Store) error {
		var e error
		out, e = c.requireReauthenticationForEveryoneLocal(tenant, at)
		return e
	})
	if !handled {
		return s.requireReauthenticationForEveryoneLocal(tenant, at)
	}
	return out, err
}

func (s *Store) requireReauthenticationForEveryoneLocal(tenant string, at time.Time) (Grant, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.tenantWideFenceIDLocked(tenant)
	g, exists := s.grants[id]
	if !exists {
		g = Grant{GrantID: id, TenantID: tenant, IssuedAt: at.UTC().Format(time.RFC3339),
			ExpiresAt: at.Add(time.Second).UTC().Format(time.RFC3339)}
	}
	g.Revoked = true
	g.ReauthenticateAfter = laterBoundary(g.ReauthenticateAfter, at.UTC().Format(time.RFC3339Nano))
	g = cloneGrant(g)
	s.grants[id] = g
	s.rebuildReauthenticationIndexLocked()
	s.generation++
	s.dirty = true
	if err := s.persistLocked(); err != nil {
		return cloneGrant(g), err
	}
	return cloneGrant(g), nil
}

// tenantWideFenceIDLocked is the id of the tenant's wide fence: the one it already has, or a fresh one in the
// form consolidation uses. Caller holds mu.
func (s *Store) tenantWideFenceIDLocked(tenant string) string {
	if wide, exists := s.fences[tenant][""][""][reauthenticationSelector{tenant: tenant}]; exists && wide.id != "" {
		return wide.id
	}
	for n := 0; ; n++ {
		hash := sha256.Sum256([]byte(fmt.Sprintf("DSSE reauthentication boundary v1\x00%s\x00%d", tenant, n)))
		id := fmt.Sprintf("reauth-%x", hash)
		if _, taken := s.grants[id]; !taken {
			return id
		}
	}
}
