package policy

import (
	"context"
	"errors"
	"fmt"
	"github.com/lantern-networks/dsse-core/model"
	"strings"
)

func (s *Store) SetServerInitiatedEnabledConfirmed(tenant string, enabled bool) error {
	return s.SetServerInitiatedEnabledContext(context.Background(), tenant, enabled)
}
func (s *Store) SetServerInitiatedEnabledContext(ctx context.Context, tenant string, enabled bool) error {
	if s == nil {
		return ErrPolicyPersistence
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.editRuntimeLocked(ctx, func(f *adminPolicyRuntimeStateFile) error {
		f.ServerInitiatedEnabled[strings.TrimSpace(tenant)] = enabled
		return nil
	})
}
func (s *Store) UpsertLegacyExceptionConfirmed(tenant string, ex model.LegacyException) error {
	_, err := s.MutateLegacyExceptionContext(context.Background(), tenant, ex.ID, func(model.LegacyException) (model.LegacyException, error) { return ex, nil })
	return err
}
func (s *Store) MutateLegacyExceptionConfirmed(tenant, id string, edit func(model.LegacyException) (model.LegacyException, error)) (model.LegacyException, error) {
	return s.MutateLegacyExceptionContext(context.Background(), tenant, id, edit)
}

// Partial edits merge with the committed row under the same transaction as the save.
func (s *Store) MutateLegacyExceptionContext(ctx context.Context, tenant, id string, edit func(model.LegacyException) (model.LegacyException, error)) (model.LegacyException, error) {
	if s == nil {
		return model.LegacyException{}, ErrPolicyPersistence
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tenant = strings.TrimSpace(tenant)
	var candidate model.LegacyException
	err := s.editRuntimeLocked(ctx, func(f *adminPolicyRuntimeStateFile) error {
		list := f.LegacyExceptions[tenant]
		index := -1
		current := model.LegacyException{ID: id, TenantID: tenant, Status: "active"}
		for i, item := range list {
			if item.ID == id {
				index = i
				current = item
				break
			}
		}
		var err error
		candidate, err = edit(current)
		if err != nil {
			return err
		}
		if candidate.ID != id {
			return fmt.Errorf("exception identity cannot change during update")
		}
		candidate.TenantID = tenant
		if index < 0 {
			list = append(list, candidate)
		} else {
			list[index] = candidate
		}
		f.LegacyExceptions[tenant] = list
		return nil
	})
	if err != nil {
		return model.LegacyException{}, err
	}
	return candidate, nil
}
func (s *Store) RemoveLegacyExceptionConfirmed(tenant, id string) (bool, error) {
	return s.RemoveLegacyExceptionContext(context.Background(), tenant, id)
}
func (s *Store) RemoveLegacyExceptionContext(ctx context.Context, tenant, id string) (bool, error) {
	if s == nil {
		return false, ErrPolicyPersistence
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tenant, id = strings.TrimSpace(tenant), strings.TrimSpace(id)
	removed := false
	err := s.editRuntimeLocked(ctx, func(f *adminPolicyRuntimeStateFile) error {
		list := f.LegacyExceptions[tenant]
		for i, item := range list {
			if item.ID == id {
				f.LegacyExceptions[tenant] = append(list[:i], list[i+1:]...)
				removed = true
				break
			}
		}
		return nil
	})
	return removed && err == nil, err
}

// sameDeviceGroupName is the device-group registry's name relation (enrolledinventory.NormalizeGroupName: trim,
// then lower case), kept here so this package stays free of the ledger. Windows matches an exception's group to
// the device's groups under the same relation.
func sameDeviceGroupName(a, b string) bool {
	return strings.ToLower(strings.TrimSpace(a)) == strings.ToLower(strings.TrimSpace(b))
}

// LegacyExceptionsNamingDeviceGroupChecked lists the tenant's incoming exceptions scoped to the device group named
// group. It re-reads shared runtime state first and answers an error, never "none", when that read fails: a group
// deleted on "none" would leave the exceptions waiting for the next group given its name.
func (s *Store) LegacyExceptionsNamingDeviceGroupChecked(tenant, group string) ([]model.LegacyException, error) {
	if s == nil {
		return nil, ErrPolicyPersistence
	}
	if strings.TrimSpace(group) == "" {
		return nil, nil
	}
	if err := s.RefreshSharedRuntime(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicyPersistence, err)
	}
	var out []model.LegacyException
	for _, ex := range s.LegacyExceptionsFor(tenant) {
		if sameDeviceGroupName(ex.DeviceGroup, group) {
			out = append(out, ex)
		}
	}
	return out, nil
}

// RenameLegacyExceptionDeviceGroupContext moves, in one save, every incoming exception of the tenant scoped to the
// device group from onto the name to, and returns those exceptions as they were and as they are now. None to move
// is not an error and saves nothing.
func (s *Store) RenameLegacyExceptionDeviceGroupContext(ctx context.Context, tenant, from, to string) (before, after []model.LegacyException, err error) {
	if s == nil {
		return nil, nil, ErrPolicyPersistence
	}
	tenant, to = strings.TrimSpace(tenant), strings.TrimSpace(to)
	if strings.TrimSpace(from) == "" || to == "" {
		return nil, nil, fmt.Errorf("both device group names are required")
	}
	// ★ "*" IS EVERY DEVICE, NOT A GROUP (2026-12-18, review R2-4). An exception for "*" is applied by every Windows
	// device of the organization. Moving exceptions onto "*" turns one group's allow into everyone's, and moving
	// them off it narrows an organization-wide rule to one group. A group of that name (written before the name was
	// refused) carries none of them.
	if strings.TrimSpace(to) == "*" {
		return nil, nil, fmt.Errorf(`"*" means every device and cannot be a group's name`)
	}
	if strings.TrimSpace(from) == "*" {
		return nil, nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.editRuntimeLocked(ctx, func(f *adminPolicyRuntimeStateFile) error {
		before, after = nil, nil
		list := append([]model.LegacyException(nil), f.LegacyExceptions[tenant]...)
		for i, ex := range list {
			if !sameDeviceGroupName(ex.DeviceGroup, from) {
				continue
			}
			before = append(before, ex)
			ex.DeviceGroup = to
			list[i] = ex
			after = append(after, ex)
		}
		if len(before) == 0 {
			return errNothingToRename
		}
		f.LegacyExceptions[tenant] = list
		return nil
	})
	if errors.Is(err, errNothingToRename) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return before, after, nil
}

// errNothingToRename stops an edit that would change nothing before it is saved.
var errNothingToRename = errors.New("no incoming exception names the device group")
