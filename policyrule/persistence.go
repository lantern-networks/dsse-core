package policyrule

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// persistedRules is the snapshot of authored rules.
type persistedRules struct {
	Seq   int                        `json:"seq"`
	Rules map[string]map[string]Rule `json:"rules"`
}

// SetStatePath enables durable file persistence (the historical behaviour) at path; empty disables it. A
// back-compat convenience over SetPersister(blobstore.FilePersister{...}).
func (s *Store) SetStatePath(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return s.SetPersister(nil)
	}
	return s.SetPersister(blobstore.FilePersister{Path: path})
}

// SetPersister enables durable persistence via any Persister (file or Postgres): the store loads any previously-
// authored rules and persists the whole snapshot after every mutation, so East-West / Egress rules authored in
// the Console survive a restart — and, with a shared Postgres persister, a CP failover.
func (s *Store) SetPersister(p blobstore.Persister) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, shared := p.(contextUpdater); shared {
		raw, err := p.Load()
		if err != nil || s.notEmptyWhileRowsHoldRules(p, raw) != nil {
			return ErrPersistence
		}
		if blobstore.IsKeptAsRowsMarker(raw) {
			rs, ok := p.(blobstore.RowStore)
			if !ok {
				return ErrPersistence
			}
			wasMode, wasVersion := s.rowsMode, s.rowsVersion
			s.rowsMode, s.rowsVersion = true, 0
			if err := s.catchUpRowsLocked(rs); err != nil {
				s.rowsMode, s.rowsVersion = wasMode, wasVersion
				return ErrPersistence
			}
			s.persister, s.neverWritten = p, false
			return nil
		}
		n, err := s.sharedCandidateLocked(raw)
		if err != nil {
			return ErrPersistence
		}
		if !reflect.DeepEqual(s.rules, n.rules) {
			s.generation++
		}
		s.rules, s.seq, s.persister = n.rules, n.seq, p
		s.rowsMode, s.rowsVersion, s.neverWritten = false, 0, neverWrittenRules(raw)
		return nil
	}
	candidate := &Store{rules: cloneRules(s.rules), seq: s.seq, persister: p}
	if err := candidate.loadLocked(); err != nil {
		return err
	}
	s.rules, s.seq, s.persister = candidate.rules, candidate.seq, p
	return nil
}

func (s *Store) loadLocked() error {
	if s.persister == nil {
		return nil
	}
	data, err := s.persister.Load()
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	var snap persistedRules
	if err := json.Unmarshal(data, &snap); err != nil {
		return err
	}
	if snap.Rules != nil {
		s.rules = snap.Rules
	}
	if snap.Seq > s.seq {
		s.seq = snap.Seq
	}
	return nil
}

// ErrPersistence means storage could not be confirmed. A completed file replacement
// is retained live; callers must not report success and must reconcile/retry.
var ErrPersistence = errors.New("authored-rule persistence is unconfirmed")

// Caller holds s.mu. Save before exposing the candidate or moving its generation.
func (s *Store) saveCandidateLocked(next map[string]map[string]Rule, seq int) error {
	var saveErr error
	if s.persister != nil {
		data, err := json.MarshalIndent(persistedRules{Seq: seq, Rules: next}, "", "  ")
		if err != nil {
			return fmt.Errorf("%w: %v", ErrPersistence, err)
		}
		if err := blobstore.UnconfirmedSave(s.persister.Save(data)); err != nil {
			if !errors.Is(err, blobstore.ErrDurabilityUnconfirmed) {
				return fmt.Errorf("%w: %v", ErrPersistence, err)
			}
			saveErr = fmt.Errorf("%w: %w", ErrPersistence, err)
		}
	}
	if !reflect.DeepEqual(s.rules, next) {
		s.generation++
	}
	s.rules, s.seq = next, seq
	return saveErr
}

func cloneRule(r Rule) Rule {
	if r.Action.MaxAgeSeconds != nil {
		age := *r.Action.MaxAgeSeconds
		r.Action.MaxAgeSeconds = &age
	}
	r.Source = append([]string(nil), r.Source...)
	r.Destination = append([]string(nil), r.Destination...)
	r.AllowedToolIDs = append([]string(nil), r.AllowedToolIDs...)
	r.Action.RequiredAMR = append([]string(nil), r.Action.RequiredAMR...)
	if r.Action.DLP != nil {
		dlp := *r.Action.DLP
		dlp.Identifiers = append([]string(nil), dlp.Identifiers...)
		r.Action.DLP = &dlp
	}
	return r
}

// withTenantOwned returns rules with its own map for that organization and every other organization's map
// shared with rules. A change copies only the organization it changes.
//
// ★ ONE RULE OF A SMALL ORGANIZATION COPIED EVERY ORGANIZATION'S RULES (review of 2026-11-19). A change copied
// all the rules twice and compared them all, under the lock every rule write takes: about 38 ms and 28 MB with
// ten thousand rules elsewhere, 433 ms and 290 MB with a hundred thousand. A stored rule is never changed in
// place — it is replaced — so the maps of the organizations a change does not touch can be shared.
func withTenantOwned(rules map[string]map[string]Rule, tenant string) map[string]map[string]Rule {
	out := maps.Clone(rules)
	if out == nil {
		out = map[string]map[string]Rule{}
	}
	if own := maps.Clone(out[tenant]); own != nil {
		out[tenant] = own
	} else {
		out[tenant] = map[string]Rule{}
	}
	return out
}

func cloneRules(rules map[string]map[string]Rule) map[string]map[string]Rule {
	out := make(map[string]map[string]Rule, len(rules))
	for tenant, rows := range rules {
		out[tenant] = make(map[string]Rule, len(rows))
		for id, r := range rows {
			out[tenant][id] = cloneRule(r)
		}
	}
	return out
}
