package enrolledinventory

import (
	"context"
	"strings"
)

// RemoveTenantContext removes the tenant from the latest shared row. The organization's claims in a claim store kept
// apart from the entries are taken only after a confirmed commit, outside the ledger/storage locks, as they stood
// when the erasure began (ErasedClaimForgetter).
func (l *Ledger) RemoveTenantContext(ctx context.Context, tenant string) (ids []string, err error) {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return nil, nil
	}
	l.mu.Lock()
	_, shared := l.persister.(contextUpdater)
	forgetter := l.claimForgetterLocked()
	l.mu.Unlock()
	if !shared {
		// The ledger itself, in its store: the erasure there takes the claims as well.
		return l.removeTenantChecked(ctx, tenant)
	}
	claims, err := beginErasureOfClaims(ctx, forgetter, tenant)
	if err != nil {
		return nil, err
	}
	_, err = l.mutateSharedThen(ctx, func(c *Ledger) error {
		var err error
		// RemoveTenantChecked notes the organization as erased, so that a ledger kept as rows keeps no row
		// naming it.
		ids, err = c.RemoveTenantChecked(tenant)
		return err
	}, func(err error) {
		if err == nil {
			l.retiredLocked(tenant) // nothing of the organization is left to refuse
		}
	})
	if err != nil {
		return nil, err
	}
	return ids, claims.finish(tenant)
}

// RetireTenantContext carries retirement through the latest shared row. An
// authorized but unconfirmed save keeps a restrictive local tombstone, while a
// refusal before the update callback changes nothing.
func (l *Ledger) RetireTenantContext(ctx context.Context, tenant, now string) (n int, err error) {
	if l == nil || strings.TrimSpace(tenant) == "" {
		return 0, nil
	}
	// ran is whether the retirement reached the store and was calculated on what it holds: a refusal before
	// that — this control plane may not write — changes nothing here.
	ran := false
	// The organization's devices not yet retired, as the store held them under its lock.
	var read map[string]Entry
	_, err = l.mutateSharedThen(ctx, func(c *Ledger) error {
		var err error
		n, read, err = c.retireTenant(tenant, now)
		ran = ran || err == nil
		return err
	}, func(err error) {
		// Under the lock the store's answer was taken under (an_organization_being_retired.go): the devices kept
		// are the ones the store holds.
		if err == nil {
			l.retiredLocked(tenant)
		} else if ran {
			l.beginRetiringLocked(tenant, now, read, true)
		}
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
