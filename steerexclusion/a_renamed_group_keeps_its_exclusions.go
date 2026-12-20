package steerexclusion

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// A policy scoped to a device group names the group by its NAME, and ResolveForDevice matches it against the name
// a device's enrolment carries. Renaming the group in the device-group registry moves every device to the new
// name, and used to leave the policy on the old one: the exclusion stopped applying to the group it was written
// for, and stayed waiting for a group of the old name, to apply to whatever group was given that name next — an
// app leaving inspection on machines nobody chose. The registry asks these two questions before it renames or
// deletes a group.

// sameGroupName is the device-group registry's name relation (enrolledinventory.NormalizeGroupName: trim, then
// lower case), kept here rather than imported so this package stays free of the ledger. It is the relation the
// registry moves device assignments by when a group is renamed, so the policies move with exactly those devices.
func sameGroupName(a, b string) bool {
	return strings.ToLower(strings.TrimSpace(a)) == strings.ToLower(strings.TrimSpace(b))
}

// NamingDeviceGroupChecked lists the organization's policies scoped to the device group named group. Like
// ListChecked it never answers from a set it could not confirm: "none" from an unreadable store would let the
// group be deleted from under the policies that name it.
func (s *Store) NamingDeviceGroupChecked(tenantID, group string) ([]Policy, error) {
	if strings.TrimSpace(group) == "" {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked(time.Now())
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	var out []Policy
	for _, p := range s.byID {
		if p.TenantID == tenantID && p.ScopeType == scopeDeviceGroup && sameGroupName(p.ScopeID, group) {
			out = append(out, clonePolicy(*p))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// RenameDeviceGroup moves the organization's policies scoped to the device group named from onto the name to,
// and returns each policy as it was before and as it was saved. When none names from, nothing is written.
//
// All or none: every policy is written through to the durable store before any of them changes here, and when
// one write fails the ones already written are put back. An error that says the putting back failed too means
// the durable copy holds some policies under the new name; this node still holds them all under the old one.
func (s *Store) RenameDeviceGroup(tenantID, from, to string, now time.Time) (before, after []Policy, err error) {
	to = strings.TrimSpace(to)
	if strings.TrimSpace(from) == "" || to == "" {
		return nil, nil, fmt.Errorf("a device group rename needs both names")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked(time.Now())
	if s.loadErr != nil {
		return nil, nil, fmt.Errorf("%w: stored state unavailable: %w", ErrPersistence, s.loadErr)
	}
	for _, p := range s.byID {
		if p.TenantID == tenantID && p.ScopeType == scopeDeviceGroup && sameGroupName(p.ScopeID, from) {
			before = append(before, clonePolicy(*p))
		}
	}
	if len(before) == 0 {
		return nil, nil, nil
	}
	sort.Slice(before, func(i, j int) bool { return before[i].ID < before[j].ID })
	for _, p := range before {
		moved := clonePolicy(p)
		moved.ScopeID = to
		moved.UpdatedAt = now.UTC()
		after = append(after, moved)
	}
	if s.persistence != nil {
		for i := range after {
			stored := clonePolicy(after[i])
			if werr := s.persistence.Upsert(context.Background(), &stored); werr != nil {
				failed := []error{fmt.Errorf("save %s: %w", after[i].ID, werr)}
				for j := 0; j < i; j++ {
					back := clonePolicy(before[j])
					if rerr := s.persistence.Upsert(context.Background(), &back); rerr != nil {
						failed = append(failed, fmt.Errorf("put back %s: %w", before[j].ID, rerr))
					}
				}
				return nil, nil, fmt.Errorf("%w: %w", ErrPersistence, errors.Join(failed...))
			}
		}
	}
	for i := range after {
		stored := clonePolicy(after[i])
		s.byID[stored.ID] = &stored
	}
	s.generation++
	return before, after, nil
}
