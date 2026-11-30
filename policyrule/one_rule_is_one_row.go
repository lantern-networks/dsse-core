package policyrule

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"sort"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// one_rule_is_one_row.go — the shared rules kept as one row for each rule.
//
// ★★★ WRITING ONE RULE WROTE EVERY RULE (the catalog measured it first, 2026-11-17 and 2026-11-18: with a
// hundred thousand records in one stored snapshot a write took seconds, and on a busy machine passed the time a
// write is given). The rules of every organization are one snapshot too, and are stored the same way: read
// whole, checked whole, written back whole, for one rule.
//
// Kept as rows (blobstore/rows.go), a write stores the rules it changed under the next version, and a reader
// asks for the rules changed since the version it holds. What is checked does not change: a rule is normalized
// and validated exactly as it was, and the rules held are the ones the store read or wrote.
//
// A deployment installed with this release keeps its rules as rows from the first one written
// (KeepNewRulesAsRows). Rules that already exist as a snapshot stay a snapshot; and a store that cannot keep
// rows — a file on one machine — is used as it always was.

const rowRule = "rule"

// errKeptAsRows is how a write of the snapshot learns, under the snapshot's lock, that the rules are rows.
var errKeptAsRows = errors.New("the shared rules are kept as rows")

type rulesMeta struct {
	Seq int `json:"seq"`
}

// KeepNewRulesAsRows makes shared rules nothing was ever written to be kept as rows from the first write, where
// the store can keep rows.
func (s *Store) KeepNewRulesAsRows() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newAsRows = true
}

// KeptAs says how this control plane last found the shared rules kept: "rows", "snapshot", or "" when they are
// not shared.
func (s *Store) KeptAs() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, shared := s.persister.(contextUpdater); !shared {
		return ""
	}
	if s.rowsMode {
		return "rows"
	}
	return "snapshot"
}

func ruleRow(r Rule) (blobstore.RowChange, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return blobstore.RowChange{}, err
	}
	return blobstore.RowChange{Kind: rowRule, TenantID: r.TenantID, ID: r.ID, Record: b}, nil
}

// ruleDifference is the rows to store so that rules stored as before become after.
func ruleDifference(before, after map[string]map[string]Rule) ([]blobstore.RowChange, error) {
	var out []blobstore.RowChange
	for tenant, rows := range after {
		if sameMap(before[tenant], rows) {
			continue // shared, not copied: nothing of this organization changed
		}
		for id, r := range rows {
			if old, ok := before[tenant][id]; ok && reflect.DeepEqual(old, r) {
				continue
			}
			row, err := ruleRow(r)
			if err != nil {
				return nil, err
			}
			out = append(out, row)
		}
	}
	for tenant, rows := range before {
		if sameMap(after[tenant], rows) {
			continue
		}
		for id := range rows {
			if _, ok := after[tenant][id]; !ok {
				out = append(out, blobstore.RowChange{Kind: rowRule, TenantID: tenant, ID: id, Deleted: true})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// sameMap is whether two maps are the one map: what a change did not copy.
func sameMap(a, b map[string]Rule) bool {
	return a != nil && b != nil && reflect.ValueOf(a).UnsafePointer() == reflect.ValueOf(b).UnsafePointer()
}

// applyRuleRows brings rules forward by the rows read. Every rule read is checked as a stored rule always was.
// An organization's map is copied the first time a row changes it, so rules may share the maps of another set
// of rules (withTenantOwned).
func applyRuleRows(rules map[string]map[string]Rule, seq *int, changes []blobstore.RowChange, meta []byte) error {
	owned := map[string]bool{}
	own := func(tenant string) {
		if !owned[tenant] {
			if m := maps.Clone(rules[tenant]); m != nil {
				rules[tenant] = m
			} else {
				rules[tenant] = map[string]Rule{}
			}
			owned[tenant] = true
		}
	}
	for _, row := range changes {
		if row.Erase {
			delete(rules, row.TenantID)
			delete(owned, row.TenantID)
			continue
		}
		if row.Kind != rowRule {
			return fmt.Errorf("a stored record is of a kind this release does not know: %q", row.Kind)
		}
		if row.TenantID == "" || row.ID == "" {
			return fmt.Errorf("a stored rule has no organization or no id")
		}
		if row.Deleted {
			if _, held := rules[row.TenantID][row.ID]; !held {
				continue
			}
			own(row.TenantID)
			delete(rules[row.TenantID], row.ID)
			if len(rules[row.TenantID]) == 0 {
				// The map goes, and with it the note that it was copied: a rule of this organization read after
				// this one makes a new map (review of 2026-11-19: it was written into a map no longer there).
				delete(rules, row.TenantID)
				delete(owned, row.TenantID)
			}
			continue
		}
		var r Rule
		if err := json.Unmarshal(row.Record, &r); err != nil {
			return err
		}
		if r.TenantID != row.TenantID || r.ID != row.ID {
			return fmt.Errorf("a stored rule is filed under %s/%s and says it is %s/%s", row.TenantID, row.ID, r.TenantID, r.ID)
		}
		if err := r.normalizeAndValidate(); err != nil {
			return err
		}
		own(row.TenantID)
		rules[row.TenantID][row.ID] = r
	}
	if len(bytes.TrimSpace(meta)) > 0 {
		var m rulesMeta
		if err := json.Unmarshal(meta, &m); err != nil || m.Seq < 0 {
			return fmt.Errorf("the stored rules' counter cannot be read")
		}
		*seq = m.Seq
	}
	return nil
}

func snapshotToRuleRows(raw []byte) ([]blobstore.RowChange, []byte, error) {
	snap := persistedRules{Rules: map[string]map[string]Rule{}}
	if raw != nil {
		if err := json.Unmarshal(raw, &snap); err != nil || snap.Rules == nil || snap.Seq < 0 {
			return nil, nil, ErrPersistence
		}
	}
	rows, err := ruleDifference(map[string]map[string]Rule{}, snap.Rules)
	if err != nil {
		return nil, nil, err
	}
	meta, _ := json.Marshal(rulesMeta{Seq: snap.Seq})
	return rows, meta, nil
}

func neverWrittenRules(raw []byte) bool {
	return raw == nil || string(bytes.TrimSpace(raw)) == "{}"
}

// notEmptyWhileRowsHoldRules refuses to take a snapshot never written for no rules when the store holds rules
// as rows beside it: a snapshot that was lost with the only copy next to it. See the catalog's
// notEmptyWhileRowsHoldRecords for the sequence that showed why.
func (s *Store) notEmptyWhileRowsHoldRules(p blobstore.Persister, raw []byte) error {
	if !neverWrittenRules(raw) {
		return nil
	}
	held, ok := p.(interface {
		RecordsKeptAsRows(context.Context) (int, error)
	})
	if !ok {
		return nil
	}
	records, err := held.RecordsKeptAsRows(context.Background())
	if err != nil {
		return err
	}
	if records > 0 {
		return fmt.Errorf("%w: the shared rules' snapshot is missing or empty and %d rules are held as rows beside it", blobstore.ErrSnapshotUnreadable, records)
	}
	return nil
}

// catchUpRowsLocked reads what changed since the version held and takes it.
func (s *Store) catchUpRowsLocked(rs blobstore.RowStore) error {
	changes, meta, version, whole, err := rs.ReadRows(context.Background(), s.rowsVersion)
	if err != nil {
		return err
	}
	rules, seq := map[string]map[string]Rule{}, s.seq
	if !whole {
		rules = maps.Clone(s.rules)
	}
	if err := applyRuleRows(rules, &seq, changes, meta); err != nil {
		return err
	}
	if !reflect.DeepEqual(s.rules, rules) {
		s.generation++
	}
	s.rules, s.seq, s.rowsMode, s.rowsVersion = rules, seq, true, version
	return nil
}

func (s *Store) leaveRowsLocked() { s.rowsMode, s.rowsVersion = false, 0 }

// refreshRowsLocked is RefreshShared while rows are the rules. handled is false when they no longer are.
func (s *Store) refreshRowsLocked(rs blobstore.RowStore) (handled bool, err error) {
	rows, version, err := rs.RowsVersion(context.Background())
	if err != nil {
		return true, err
	}
	if !rows {
		s.leaveRowsLocked()
		return false, nil
	}
	if version == s.rowsVersion && s.rowsVersion != 0 {
		return true, nil
	}
	if err := s.catchUpRowsLocked(rs); err != nil {
		if errors.Is(err, blobstore.ErrNotKeptAsRows) {
			s.leaveRowsLocked()
			return false, nil
		}
		return true, err
	}
	return true, nil
}

// errRulesNotMoved is a move to rows that found the rules already written as a snapshot.
var errRulesNotMoved = errors.New("the rules already exist as a snapshot")

// beginAsRowsLocked moves rules never written to rows before their first write. Rules found written since are
// left as they are kept and the write goes on; any other refusal is the write's (see the catalog's).
func (s *Store) beginAsRowsLocked(ctx context.Context) error {
	rs, ok := s.persister.(blobstore.RowStore)
	if !ok || !s.newAsRows || !s.neverWritten || s.rowsMode {
		return nil
	}
	if err := rs.MoveToRows(ctx, func(snapshot []byte) ([]blobstore.RowChange, []byte, error) {
		// Read again under the store's lock: a control plane that keeps the rules as a snapshot may have written
		// them since this one started, and they stay as they were kept (review of 2026-11-19).
		if !neverWrittenRules(snapshot) {
			return nil, nil, errRulesNotMoved
		}
		return snapshotToRuleRows(nil)
	}); err != nil {
		if errors.Is(err, errRulesNotMoved) {
			s.neverWritten = false
			return nil
		}
		return err
	}
	s.neverWritten, s.rowsMode, s.rowsVersion = false, true, 0
	return nil
}

// mutateRuleRows makes one change in rules kept as rows. handled is false when they are no longer kept so;
// nothing has been done then.
func mutateRuleRows[T any](ctx context.Context, s *Store, rs blobstore.RowStore, edit func(*Store) (T, error)) (handled bool, result T, err error) {
	var n *Store
	var validation error
	caughtUp := false
	version, uerr := rs.UpdateRows(ctx, func(stored int64, read func(int64) ([]blobstore.RowChange, []byte, bool, error)) ([]blobstore.RowChange, []byte, error) {
		state, seq := s.rules, s.seq
		if stored != s.rowsVersion || s.rowsVersion == 0 {
			// Another control plane wrote, or nothing is held yet. The store is locked: what is read now is
			// what this write changes.
			changes, meta, whole, err := read(s.rowsVersion)
			if err != nil {
				return nil, nil, err
			}
			state = map[string]map[string]Rule{}
			if !whole {
				state = maps.Clone(s.rules)
			}
			if err := applyRuleRows(state, &seq, changes, meta); err != nil {
				return nil, nil, err
			}
			caughtUp = true
		}
		n = &Store{rules: maps.Clone(state), seq: seq, generation: s.generation}
		result, validation = edit(n)
		if validation != nil {
			return nil, nil, validation
		}
		changes, err := ruleDifference(state, n.rules)
		if err != nil {
			return nil, nil, err
		}
		for _, organization := range n.erased {
			changes = append(changes, blobstore.RowChange{TenantID: organization, Erase: true})
		}
		meta, _ := json.Marshal(rulesMeta{Seq: n.seq})
		return changes, meta, nil
	})
	var zero T
	if n == nil && errors.Is(uerr, blobstore.ErrNotKeptAsRows) {
		s.leaveRowsLocked()
		return false, zero, nil
	}
	if validation != nil {
		return true, result, validation
	}
	if uerr != nil {
		return true, zero, ErrPersistence
	}
	if caughtUp || !reflect.DeepEqual(s.rules, n.rules) {
		s.generation++
	}
	s.rules, s.seq, s.rowsVersion = n.rules, n.seq, version
	return true, result, nil
}
