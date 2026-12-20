// Package eastwestobserve is the S1 (Observe) foundation of the East-West policy-learning lifecycle
// (Observe → Candidate → Warn → Partial Enforce → Full Enforce, see docs/east_west_policy_learning_lifecycle_gap.md).
//
// It records the LATERAL flows the tenant sees while East-West enforcement is still off (WATCHING / pre-enforce)
// as a structured, browsable inventory keyed by (source, destination, service). Unlike the egress
// policycandidate store (destination host/sni/port only), an east-west observation carries a SOURCE axis. It
// changes NOTHING about enforcement — it only records, so an operator can review the flows, adopt them into rules
// (S2), and watch the inventory CONVERGE (uncovered-flow rate → ~0) which is the readiness signal that disabling
// Allow-all (Full Enforce, S5) is safe.
//
// Note on source identity: in Observe there is no step-up ceremony, so the USER is unknown. The source recorded
// here is the device identity when the transport carries one, else "Any" — matching the S2 decision that adopted
// rules default to who=Any (a destination allow-list), narrowed manually later.
package eastwestobserve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// SourceAny is the recorded source when the observed flow carries no device identity (no ceremony runs in
// Observe, so no user identity is ever known). It mirrors the S2 adopted-rule default who=Any.
const SourceAny = "Any"

// FlowObservation is one aggregated lateral flow (source → destination : service) the tenant has seen while
// pre-enforce. Repeated sightings of the same (source, destination, service, port) upsert one record and
// increment Count.
type FlowObservation struct {
	ObservationID string `json:"observation_id"`
	TenantID      string `json:"tenant_id"`
	Source        string `json:"source"` // device id, or SourceAny
	// User is the logged-in user behind the flow (the corporate/OS user resolved at observe time), or empty when
	// NO user is logged in — i.e. machine / service / unattended traffic. It lets an operator tell HUMAN traffic
	// from SYSTEM traffic in the inventory (see Human()). Latest sighting wins (a flow is re-attributed to whoever
	// last made it). NOT part of the flow key — the key is device→dest:service; the user is per-flow metadata.
	User          string `json:"user,omitempty"`
	Destination   string `json:"destination"`    // dest IP / host / published-app identifier
	ServiceFamily string `json:"service_family"` // ssh / smb / rdp / winrm / ...
	Port          int    `json:"port"`
	Count         int    `json:"count"`      // number of times this flow was observed
	FirstSeen     string `json:"first_seen"` // RFC3339
	LastSeen      string `json:"last_seen"`  // RFC3339
	// Covered is whether an authored East-West rule already matches this flow. It is NOT stored — it is computed
	// at QUERY time against the CURRENT rule set (so it never goes stale) and set on the returned view. It drives
	// CONVERGENCE: the ramp is "complete" when uncovered flows stop appearing; covered flows need no adoption.
	Covered bool `json:"covered"`
	// PersonSubject, PersonSource and PersonGroups are the person a rule naming people sees on this flow: the one
	// an administrator assigned to the device's OS account, the people-directory source that lists them, and their
	// IdP groups. PersonUnknown marks a flow whose person could not be determined. Like User, the latest sighting
	// wins. They let coverage be judged the way the decision judges the flow, so a flow a rule naming people
	// already decides is counted as covered and is not offered for adoption as an allow for Any.
	//
	// A row recorded before these were kept carries none of them; rules naming people are not judged against it
	// until it is seen again.
	PersonSubject string   `json:"person_subject,omitempty"`
	PersonSource  string   `json:"person_source,omitempty"`
	PersonGroups  []string `json:"person_groups,omitempty"`
	PersonUnknown bool     `json:"person_unknown,omitempty"`
}

// FlowPerson is the person a rule naming people sees on an observed flow (see FlowObservation.PersonSubject).
type FlowPerson struct {
	Subject string
	Source  string
	Groups  []string
	Unknown bool
}

// Person returns the person recorded on the flow.
func (o FlowObservation) Person() FlowPerson {
	return FlowPerson{Subject: o.PersonSubject, Source: o.PersonSource, Groups: o.PersonGroups, Unknown: o.PersonUnknown}
}

// setPerson records the person on the flow. A person with a subject is known; Unknown is kept only without one.
func (o *FlowObservation) setPerson(p FlowPerson) {
	o.PersonSubject = strings.TrimSpace(p.Subject)
	o.PersonSource = strings.TrimSpace(p.Source)
	o.PersonGroups = nil
	seen := map[string]bool{}
	for _, g := range p.Groups {
		if g = strings.TrimSpace(g); g != "" && !seen[g] {
			seen[g] = true
			o.PersonGroups = append(o.PersonGroups, g)
		}
	}
	sort.Strings(o.PersonGroups)
	o.PersonUnknown = p.Unknown && o.PersonSubject == ""
	if o.PersonUnknown {
		o.PersonSource, o.PersonGroups = "", nil
	}
}

// Human reports whether this flow was made by a logged-in user (human traffic) rather than an unattended
// machine/service (system traffic). Used by the Console to badge each observed flow human vs system.
func (o FlowObservation) Human() bool { return strings.TrimSpace(o.User) != "" }

// ObservationKey identifies a flow for dedup/upsert. Source is included so the same destination seen from
// different devices is distinguishable (an east-west observation is a FLOW, not just a destination).
func ObservationKey(source, destination, serviceFamily string, port int) string {
	key := strings.Join([]string{
		normalize(source), normalize(destination), normalize(serviceFamily), strconv.Itoa(port),
	}, "|")
	sum := sha256.Sum256([]byte(key))
	return "ewobs-" + hex.EncodeToString(sum[:10])
}

func normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Store is an east-west flow-observation inventory, per tenant. Safe for concurrent use. In-memory by default;
// attach a Persister (SetPersister) to make the inventory SURVIVE an Edge restart — otherwise every restart resets
// the learning inventory to empty, which resets the "uncovered → 0" convergence readiness signal.
type Store struct {
	mu              sync.RWMutex
	flows           map[string]map[string]FlowObservation // tenantID -> observationID -> observation
	persister       blobstore.Persister
	retention       time.Duration // drop observations whose LastSeen is older than this (0 = keep forever)
	sharedKnown     bool
	sharedPending   map[string]map[string]FlowObservation
	sharedUncertain bool
	restoreErr      error // an unreadable local inventory must never be replaced by a later flush
	dirty           bool  // there are un-persisted changes since the last flush
	// receipts is the report record for a store without a shared persister (see ApplyReport). A shared store
	// keeps it only in the row.
	receipts map[string]ReportReceipt
}

// NewStore returns an empty observation store.
func NewStore() *Store { return &Store{flows: map[string]map[string]FlowObservation{}} }

// SetPersister attaches durable storage and REHYDRATES the inventory from it (so observations survive a restart),
// dropping any whose LastSeen is older than retention (0 = keep forever). Call once at startup before serving.
// A load error is returned but is non-fatal — a fresh store still works. Pair with periodic PersistIfDirty().
func (s *Store) SetPersister(p blobstore.Persister, retention time.Duration) error {
	s.mu.Lock()
	s.persister = p
	s.retention = retention
	s.restoreErr = nil
	s.mu.Unlock()
	if p == nil {
		return nil
	}
	data, err := p.Load()
	if _, ok := p.(sharedPersister); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		// Only a row actually read is "known". A boot read failure proves nothing
		// about the row: if it exists, every flush merges into it inside the row
		// lock; if it is absent, creating it from this process's unsaved
		// observations loses nothing. Marking it known made an absent row an error
		// forever, so a fleet that booted while the database was down never
		// persisted an observation until restarted.
		s.sharedKnown = data != nil
		s.sharedPending = map[string]map[string]FlowObservation{}
		if err != nil {
			return err
		}
		snap, _, err := decodeShared(data, s.sharedKnown)
		if err != nil {
			return err
		}
		if data != nil {
			s.flows = snap
		} else {
			s.sharedPending = cloneFlows(s.flows)
		}
		s.pruneLocked(time.Now())
		return nil
	}
	if err != nil {
		s.mu.Lock()
		s.restoreErr = err
		s.mu.Unlock()
		return err
	}
	if data == nil {
		return nil
	}
	snap, receipts, err := decodeShared(data, true)
	if err != nil {
		s.mu.Lock()
		s.restoreErr = err
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows = snap
	s.receipts = receipts
	s.pruneLocked(time.Now())
	return nil
}

// pruneLocked drops observations older than the retention window. Caller holds the write lock.
func (s *Store) pruneLocked(now time.Time) {
	if s.retention <= 0 {
		return
	}
	cutoff := now.Add(-s.retention)
	for tenant, byID := range s.flows {
		for id, obs := range byID {
			if t, err := time.Parse(time.RFC3339, obs.LastSeen); err == nil && t.Before(cutoff) {
				delete(byID, id)
			}
		}
		if len(byID) == 0 {
			delete(s.flows, tenant)
		}
	}
}

// PersistIfDirty writes a snapshot to durable storage when there are unsaved changes (prunes expired flows first).
// Cheap no-op when clean or when no persister is attached. Call periodically (e.g. every 30s) — Observe() only
// marks the store dirty, so it performs no I/O. Shared flush holds mu during the
// bounded database transaction, so Observe can wait for it.
func (s *Store) PersistIfDirty() error { return s.PersistIfDirtyContext(context.Background()) }

func (s *Store) PersistIfDirtyContext(ctx context.Context) error {
	s.mu.Lock()
	if s.restoreErr != nil {
		err := s.restoreErr
		s.mu.Unlock()
		return err
	}
	if !s.dirty || s.persister == nil {
		s.mu.Unlock()
		return nil
	}
	if p, ok := s.persister.(sharedPersister); ok {
		defer s.mu.Unlock()
		return s.persistSharedLocked(ctx, p)
	}
	defer s.mu.Unlock()
	s.pruneLocked(time.Now())
	pruneReceipts(s.receipts, time.Now())
	return s.saveReportLocked(s.flows, s.receipts)
}

// Observe records one sighting of a lateral flow. First sighting creates the record (Count=1, FirstSeen=now);
// subsequent sightings increment Count and refresh LastSeen. Destination is required; an empty source is recorded
// as SourceAny. Coverage is NOT recorded here (it is computed at query time). Returns the upserted observation.
// It never enforces anything.
func (s *Store) Observe(tenantID, source, user, destination, serviceFamily string, port int, now time.Time) FlowObservation {
	return s.ObservePerson(tenantID, source, user, FlowPerson{}, destination, serviceFamily, port, now)
}

// ObservePerson is Observe for a flow whose person is known to the caller (a steered flow): the person is recorded
// with the user, and the latest sighting wins for both.
func (s *Store) ObservePerson(tenantID, source, user string, person FlowPerson, destination, serviceFamily string, port int, now time.Time) FlowObservation {
	tenantID = strings.TrimSpace(tenantID)
	destination = strings.TrimSpace(destination)
	if tenantID == "" || destination == "" {
		return FlowObservation{}
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = SourceAny
	}
	user = strings.TrimSpace(user)
	serviceFamily = normalize(serviceFamily)
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := now.UTC().Format(time.RFC3339)
	id := ObservationKey(source, destination, serviceFamily, port)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flows[tenantID] == nil {
		s.flows[tenantID] = map[string]FlowObservation{}
	}
	obs, ok := s.flows[tenantID][id]
	if !ok {
		obs = FlowObservation{
			ObservationID: id, TenantID: tenantID, Source: source, Destination: destination,
			ServiceFamily: serviceFamily, Port: port, Count: 0, FirstSeen: ts,
		}
	}
	// Latest sighting wins for the user (re-attribute to whoever last made the flow). Recording an empty user is
	// meaningful — it flips the flow to "system" (unattended/machine), which is exactly the human-vs-system signal.
	// Processing order need not be timestamp order (including clock corrections).
	// Keep a valid interval and attribute the flow to its latest sighting.
	if ts < obs.FirstSeen {
		obs.FirstSeen = ts
	}
	if ts >= obs.LastSeen {
		obs.User = user
		obs.setPerson(person)
		obs.LastSeen = ts
	}
	obs.Count++
	s.flows[tenantID][id] = obs
	if _, ok := s.persister.(sharedPersister); ok {
		if s.sharedPending[tenantID] == nil {
			s.sharedPending[tenantID] = map[string]FlowObservation{}
		}
		delta := s.sharedPending[tenantID][id]
		n := delta.Count + 1
		first := delta.FirstSeen
		if first == "" || ts < first {
			first = ts
		}
		if delta.LastSeen <= ts {
			delta = obs
		}
		delta.Count = n
		delta.FirstSeen = first
		s.sharedPending[tenantID][id] = delta
	}
	s.dirty = true // a periodic PersistIfDirty() will snapshot this; the hot path stays I/O-free
	return obs
}

// Get returns one observation by id (for adoption). ok=false if absent.
func (s *Store) Get(tenantID, observationID string) (FlowObservation, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	obs, ok := s.flows[strings.TrimSpace(tenantID)][strings.TrimSpace(observationID)]
	return obs, ok
}

// List returns the tenant's observations, newest-last-seen first.
func (s *Store) List(tenantID string) []FlowObservation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]FlowObservation, 0, len(s.flows[tenantID]))
	for _, obs := range s.flows[tenantID] {
		out = append(out, obs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].ObservationID < out[j].ObservationID
	})
	return out
}

// Convergence summarizes how close the tenant is to being safe to disable Allow-all (Full Enforce): the count of
// distinct flows, how many are already covered by an authored rule, and how recently a NEW uncovered flow first
// appeared. When uncovered flows stop appearing (NewestUncoveredFirstSeen stays old), the ramp has converged.
type Convergence struct {
	TotalFlows               int     `json:"total_flows"`
	CoveredFlows             int     `json:"covered_flows"`
	UncoveredFlows           int     `json:"uncovered_flows"`
	CoveragePercent          float64 `json:"coverage_percent"`
	NewestUncoveredFirstSeen string  `json:"newest_uncovered_first_seen,omitempty"` // RFC3339; the most recent time a still-uncovered flow was FIRST seen ("" if none uncovered)
}

// ConvergenceOf computes the readiness stats over a set of observations, using `covered` to decide whether each
// flow is already matched by an authored rule. Coverage is evaluated against the CURRENT rule set at call time
// (the caller supplies the predicate), so it never goes stale. Pass the result of List(tenant) as obs.
func ConvergenceOf(obs []FlowObservation, covered func(FlowObservation) bool) Convergence {
	c := Convergence{}
	for _, o := range obs {
		c.TotalFlows++
		if covered != nil && covered(o) {
			c.CoveredFlows++
			continue
		}
		c.UncoveredFlows++
		if o.FirstSeen > c.NewestUncoveredFirstSeen {
			c.NewestUncoveredFirstSeen = o.FirstSeen
		}
	}
	if c.TotalFlows > 0 {
		c.CoveragePercent = float64(c.CoveredFlows) / float64(c.TotalFlows) * 100
	}
	return c
}
