package enrolledinventory

import (
	"errors"
	"strings"
	"time"
)

// RetireTenantChecked denies the tenant's identities while retaining their
// ownership while a purge processes the device-keyed stores. Tombstones travel in
// the config bundle and remain available to a purge retry after restart.
// A failed save keeps the restrictive live state; a repeated call resaves it.
func (l *Ledger) RetireTenantChecked(tenantID, now string) (int, error) {
	n, _, err := l.retireTenant(tenantID, now)
	return n, err
}

// retireTenant is RetireTenantChecked, returning as well the organization's devices not yet retired as this
// ledger held them before: on the private copy a write to a shared store is calculated on, what the store held.
func (l *Ledger) retireTenant(tenantID, now string) (int, map[string]Entry, error) {
	if l == nil || strings.TrimSpace(tenantID) == "" {
		return 0, nil, nil
	}
	if _, err := time.Parse(time.RFC3339, now); err != nil {
		return 0, nil, errors.New("invalid tenant retirement time")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.persistBlocked != nil {
		return 0, nil, errors.New("tenant retirement unavailable: inventory restore failed")
	}
	if l.writtenLater {
		return 0, nil, ErrWrittenByALaterRelease
	}
	read := unretiredOf(l.entries, strings.TrimSpace(tenantID))
	n, changed := 0, false
	for id, e := range l.entries {
		if !sameGroupTenant(strings.TrimSpace(e.TenantID), strings.TrimSpace(tenantID)) {
			continue
		}
		n++
		if e.isRetired() {
			continue
		}
		l.entries[id] = retiredAs(e, now)
		changed = true
	}
	if changed {
		l.generation.Add(1)
	}
	if n > 0 {
		if err := l.persistCheckedLocked(); err != nil {
			// A ledger this process saves itself: the organization goes on being refused here until a save
			// writes the retirement (an_organization_being_retired.go).
			if l.persister != nil {
				l.beginRetiringLocked(tenantID, now, read, false)
			}
			return 0, nil, errors.New("tenant retirement saving could not be confirmed")
		}
	}
	if l.persister != nil {
		l.retiredLocked(tenantID)
	}
	return n, read, nil
}

// CountTenantRecords includes disabled identities and retained removal records.
// Admission/seat counts cannot prove that a tenant's stored data was erased.
func (l *Ledger) CountTenantRecords(tenantID string) int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.entries {
		if sameGroupTenant(strings.TrimSpace(e.TenantID), strings.TrimSpace(tenantID)) {
			n++
		}
	}
	return n
}
