package policyrule

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lantern-networks/dsse-core/blobstore"
	"reflect"
)

type contextUpdater interface {
	UpdateContext(context.Context, func([]byte) ([]byte, error)) error
}

func (s *Store) sharedCandidateLocked(raw []byte) (*Store, error) {
	n := NewStore()
	n.generation = s.generation
	if blobstore.IsKeptAsRowsMarker(raw) {
		return nil, errKeptAsRows
	}
	// ★ WRITTEN ONCE, AND NOW NO SNAPSHOT AT ALL, IS A SNAPSHOT LOST (2026-11-21). Reading a missing snapshot as
	// rules never written let a control plane whose shared rules had been written answer an empty list as the
	// current one once the snapshot's row was gone. An empty object is still read as never written — it is what
	// the row made to carry a lock holds — and a store not yet given its snapshot takes a missing one as none.
	if raw == nil && s.persister != nil && !s.neverWritten {
		return nil, ErrPersistence
	}
	if neverWrittenRules(raw) {
		raw = nil
	}
	if raw == nil {
		if len(s.rules) > 0 {
			return nil, ErrPersistence
		}
		return n, nil
	}
	var snap persistedRules
	if err := json.Unmarshal(raw, &snap); err != nil || snap.Rules == nil || snap.Seq < 0 {
		return nil, ErrPersistence
	}
	for tenant, rows := range snap.Rules {
		for id, r := range rows {
			if tenant == "" || id == "" || r.TenantID != tenant || r.ID != id {
				return nil, ErrPersistence
			}
			r = cloneRule(r)
			if err := r.normalizeAndValidate(); err != nil {
				return nil, ErrPersistence
			}
			rows[id] = r
		}
	}
	n.rules, n.seq = snap.Rules, snap.Seq
	return n, nil
}

func mutateRules[T any](ctx context.Context, s *Store, edit func(*Store) (T, error)) (T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n *Store
	var result T
	var validation error
	var saveErr error
	if err := s.beginAsRowsLocked(ctx); err != nil {
		var zero T
		return zero, fmt.Errorf("%w: %v", ErrPersistence, err)
	}
	if rs, ok := s.persister.(blobstore.RowStore); ok && s.rowsMode {
		if handled, result, err := mutateRuleRows(ctx, s, rs, edit); handled {
			return result, err
		}
	}
	if p, ok := s.persister.(contextUpdater); ok {
		moved := false
		err := p.UpdateContext(ctx, func(raw []byte) ([]byte, error) {
			var err error
			n, err = s.sharedCandidateLocked(raw)
			if err != nil {
				moved = errors.Is(err, errKeptAsRows)
				return nil, err
			}
			result, validation = edit(n)
			if validation != nil {
				return nil, validation
			}
			return json.Marshal(persistedRules{Seq: n.seq, Rules: n.rules})
		})
		if moved {
			// The rules were moved to rows since this control plane last looked; the write is made there.
			var zero T
			rs, ok := s.persister.(blobstore.RowStore)
			if !ok {
				return zero, ErrPersistence
			}
			s.rowsMode, s.rowsVersion = true, 0
			handled, result, err := mutateRuleRows(ctx, s, rs, edit)
			if !handled {
				// Moved back between the two looks. Nothing was written, and the caller is told so.
				return zero, ErrPersistence
			}
			return result, err
		}
		if validation != nil {
			return result, validation
		}
		if err != nil {
			var zero T
			return zero, ErrPersistence
		}
		s.neverWritten = false
	} else {
		n = &Store{rules: cloneRules(s.rules), seq: s.seq, generation: s.generation, persister: s.persister}
		var err error
		result, err = edit(n)
		if err != nil {
			if !errors.Is(err, blobstore.ErrDurabilityUnconfirmed) {
				return result, err
			}
			saveErr = err
		}
	}
	if !reflect.DeepEqual(s.rules, n.rules) {
		s.generation++
	}
	s.rules, s.seq = n.rules, n.seq
	return result, saveErr
}

// RefreshShared loads shared authority for checked administrative reads. On failure
// the last confirmed local state is retained and the caller must refuse the read.
func (s *Store) RefreshShared() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.persister.(contextUpdater); !ok {
		return nil
	}
	rs, canKeepRows := s.persister.(blobstore.RowStore)
	if s.rowsMode && canKeepRows {
		if handled, err := s.refreshRowsLocked(rs); handled {
			if err != nil {
				return ErrPersistence
			}
			return nil
		}
	}
	raw, err := s.persister.Load()
	if err != nil || s.notEmptyWhileRowsHoldRules(s.persister, raw) != nil {
		return ErrPersistence
	}
	if blobstore.IsKeptAsRowsMarker(raw) {
		if !canKeepRows {
			return ErrPersistence
		}
		s.rowsMode, s.rowsVersion = true, 0
		if err := s.catchUpRowsLocked(rs); err != nil {
			s.leaveRowsLocked()
			return ErrPersistence
		}
		return nil
	}
	n, err := s.sharedCandidateLocked(raw)
	if err != nil {
		return ErrPersistence
	}
	s.neverWritten = neverWrittenRules(raw)
	if !reflect.DeepEqual(s.rules, n.rules) {
		s.generation++
	}
	s.rules, s.seq = n.rules, n.seq
	return nil
}
func (s *Store) Upsert(r Rule) (Rule, error) { return s.UpsertContext(context.Background(), r) }
func (s *Store) UpsertContext(ctx context.Context, r Rule) (Rule, error) {
	return mutateRules(ctx, s, func(n *Store) (Rule, error) { return n.upsert(r) })
}
func (s *Store) Delete(tenant, id string) (bool, error) {
	return s.DeleteContext(context.Background(), tenant, id)
}
func (s *Store) DeleteContext(ctx context.Context, tenant, id string) (bool, error) {
	return mutateRules(ctx, s, func(n *Store) (bool, error) { return n.delete(tenant, id) })
}
func (s *Store) RemoveTenantChecked(tenant string) (int, error) {
	return s.RemoveTenantContext(context.Background(), tenant)
}
func (s *Store) RemoveTenantContext(ctx context.Context, tenant string) (int, error) {
	if s == nil {
		return 0, nil
	}
	return mutateRules(ctx, s, func(n *Store) (int, error) {
		// An erased organization leaves nothing behind in rules kept as rows, not even the note that a rule
		// of it was removed.
		n.erased = append(n.erased, tenant)
		return n.removeTenantChecked(tenant)
	})
}
func (s *Store) ReplaceAll(rules []Rule) error {
	_, err := mutateRules(context.Background(), s, func(n *Store) (bool, error) { return true, n.replaceAll(rules) })
	return err
}
