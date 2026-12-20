package agentrollout

// retries.go — an administrator's "try this version again" for one device, kept apart from the rollout plan.
//
// ★ WHY IT IS NOT A FIELD OF AgentRolloutPlan (2026-12-08). The rollout snapshot is read strictly: a field this
// build does not know stops the control plane at start ("refusing to start with an unknown halt state"). That is
// right for the halt, and it means a retry kept in the same document would leave a deployment that is rolled back
// to an earlier release unable to start at all. So retries live under their own key, which an earlier release
// never reads, and the halt's document is unchanged.
//
// ★ AND IT IS NOT A HALT. Losing a retry costs an administrator one more click; it never releases or stops a
// fleet. So an unreadable retry store is reported and answered as "no retries", never as a reason to hold.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/durablefile"
)

// RetriesByTenant is the whole set: organization → device identity → the newest request for that device.
type RetriesByTenant map[string]map[string]Retry

// Retry is one stored request: what the device's plan carries, and the target it was asked for.
//
// ★ THE TARGET IS KEPT WITH THE REQUEST, AND IT NEVER REACHES A PLAN (2026-12-19). A request is bound to the
// release offered to the device's platform and CPU type, and the version stored is that release's own string. It
// was served to whatever the device's plan request said it was, so a request bound to one target could be
// signed into a plan asked for another. Target is updateTargetKey ("windows/amd64") of the target it was bound
// to, compared with the plan request before the request is served. Plan() is the only way into a plan, and it
// carries version and time alone: a device decodes its plan strictly, so a field it does not know would make it
// refuse the whole plan, a freeze included.
type Retry struct {
	Version     string `json:"version"`
	RequestedAt string `json:"requested_at"`
	// Target is empty on a request stored before targets were kept. Such a request cannot be shown to match
	// any plan request, so it is not served; the administrator asks again.
	Target string `json:"target,omitempty"`
}

// Plan is the request as a device's plan carries it.
func (r Retry) Plan() agentupdate.PlanRetry {
	return agentupdate.PlanRetry{Version: r.Version, RequestedAt: r.RequestedAt}
}

// ErrInvalidRetries is a stored set this build cannot read.
var ErrInvalidRetries = errors.New("invalid agent update retry set")

// RetryStore holds the requests, shared by every control plane of the deployment when it has a shared database.
type RetryStore struct {
	path string
	blob Persister
	mu   sync.Mutex
	set  RetriesByTenant
	// broken is why the stored set could not be read at start. The store stays wired to where it lives, so a
	// request is REFUSED rather than acknowledged into memory and lost.
	broken error
}

func NewRetryStore() *RetryStore { return &RetryStore{set: RetriesByTenant{}} }

// LoadFromPersister reads the shared set and makes it where later writes go.
func (s *RetryStore) LoadFromPersister(blob Persister) error {
	if s == nil || blob == nil {
		return nil
	}
	raw, err := blob.Load()
	set := RetriesByTenant{}
	if err == nil && raw != nil {
		set, err = DecodeRetries(raw)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blob = blob
	if err != nil {
		s.set, s.broken = RetriesByTenant{}, err
		return fmt.Errorf("read the shared agent update retry store: %w", err)
	}
	s.set, s.broken = set, nil
	return nil
}

// DecodeRetries reads a stored or served set strictly: every request names a version and a valid time.
func DecodeRetries(raw []byte) (RetriesByTenant, error) {
	if !utf8.Valid(raw) {
		return nil, ErrInvalidRetries
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var set RetriesByTenant
	if err := dec.Decode(&set); err != nil || dec.More() {
		return nil, ErrInvalidRetries
	}
	if set == nil {
		set = RetriesByTenant{}
	}
	for tenant, devices := range set {
		if tenant != strings.TrimSpace(tenant) {
			return nil, ErrInvalidRetries
		}
		for device, r := range devices {
			if strings.TrimSpace(device) == "" || strings.TrimSpace(r.Version) == "" {
				return nil, ErrInvalidRetries
			}
			if r.Target != "" && !validRetryTarget(r.Target) {
				return nil, ErrInvalidRetries
			}
			if _, err := time.Parse(time.RFC3339, r.RequestedAt); err != nil {
				return nil, ErrInvalidRetries
			}
		}
	}
	return set, nil
}

// validRetryTarget is "platform/arch", both named, lower case and trimmed: the form updateTargetKey writes.
func validRetryTarget(target string) bool {
	platform, arch, ok := strings.Cut(target, "/")
	return ok && platform != "" && arch != "" && !strings.Contains(arch, "/") &&
		target == strings.ToLower(strings.TrimSpace(target)) && !strings.ContainsAny(target, " \t")
}

func cloneRetries(in RetriesByTenant) RetriesByTenant {
	out := make(RetriesByTenant, len(in))
	for tenant, devices := range in {
		d := make(map[string]Retry, len(devices))
		for k, v := range devices {
			d[k] = v
		}
		out[tenant] = d
	}
	return out
}

// Request records that an administrator asked device (of tenant) to try version again, at now, for target (the
// platform/arch the version was offered for), and persists it BEFORE answering — a request acknowledged and then
// lost would leave the administrator waiting on nothing. A newer request for the same device replaces the older one.
func (s *RetryStore) Request(ctx context.Context, tenantID, device, version, target string, now time.Time) (Retry, error) {
	tenantID, device, version = strings.TrimSpace(tenantID), strings.TrimSpace(device), strings.TrimSpace(version)
	if device == "" || version == "" {
		return Retry{}, fmt.Errorf("a retry names a device and a version")
	}
	if !validRetryTarget(target) {
		return Retry{}, fmt.Errorf("a retry names the platform and CPU type it was asked for, as platform/arch")
	}
	if s == nil {
		return Retry{}, ErrPersistence
	}
	req := Retry{Version: version, RequestedAt: now.UTC().Format(time.RFC3339), Target: target}
	if err := s.mutate(ctx, func(set RetriesByTenant) {
		dropRetriesOlderThan(set, now.Add(-RetryKeepFor))
		if set[tenantID] == nil {
			set[tenantID] = map[string]Retry{}
		}
		set[tenantID][device] = req
	}); err != nil {
		return Retry{}, err
	}
	return req, nil
}

// mutate applies edit to the current set and persists it before it becomes what this store answers: through
// the shared store's own transaction when there is one, so two control planes do not undo each other.
func (s *RetryStore) mutate(ctx context.Context, edit func(RetriesByTenant)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.blob.(contextUpdater); ok {
		var candidate RetriesByTenant
		if err := p.UpdateContext(ctx, func(raw []byte) ([]byte, error) {
			candidate = RetriesByTenant{}
			if raw != nil {
				var err error
				if candidate, err = DecodeRetries(raw); err != nil {
					return nil, err
				}
			}
			edit(candidate)
			return json.Marshal(candidate)
		}); err != nil {
			return ErrPersistence
		}
		s.set = candidate
		return nil
	}
	if s.broken != nil {
		return ErrPersistence
	}
	candidate := cloneRetries(s.set)
	edit(candidate)
	if !reflect.DeepEqual(candidate, s.set) {
		if err := s.persistLocked(candidate); err != nil {
			return ErrPersistence
		}
	}
	s.set = candidate
	return nil
}

// CountForTenantChecked is how many devices of one organization have a request kept here. A failed read is
// unknown, never zero: an erasure must not report complete over a store it could not see.
func (s *RetryStore) CountForTenantChecked(tenantID string) (int, error) {
	set, err := s.SnapshotChecked()
	if err != nil {
		return 0, err
	}
	if s != nil && s.broken != nil {
		if _, shared := s.blob.(contextUpdater); !shared {
			return 0, ErrPersistence
		}
	}
	return len(set[strings.TrimSpace(tenantID)]), nil
}

// RemoveTenantContext erases one organization's requests — they name its devices — and says how many went.
func (s *RetryStore) RemoveTenantContext(ctx context.Context, tenantID string) (int, error) {
	if s == nil {
		return 0, nil
	}
	n := 0
	err := s.mutate(ctx, func(set RetriesByTenant) {
		key := strings.TrimSpace(tenantID)
		n = len(set[key])
		delete(set, key)
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *RetryStore) persistLocked(set RetriesByTenant) error {
	if s.blob == nil && strings.TrimSpace(s.path) == "" {
		return nil
	}
	b, err := json.Marshal(set)
	if err != nil {
		return err
	}
	if s.blob != nil {
		return s.blob.Save(b)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	return durablefile.Write(s.path, b, 0o600)
}

// SnapshotChecked is the whole set, re-read from the shared store when there is one, so every control plane
// answers what the last writer wrote.
func (s *RetryStore) SnapshotChecked() (RetriesByTenant, error) {
	if s == nil {
		return RetriesByTenant{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, shared := s.blob.(contextUpdater); shared {
		raw, err := s.blob.Load()
		if err != nil {
			return nil, ErrPersistence
		}
		set := RetriesByTenant{}
		if raw != nil {
			if set, err = DecodeRetries(raw); err != nil {
				return nil, ErrPersistence
			}
		}
		s.set = set
	}
	return cloneRetries(s.set), nil
}

// For is the newest request for one device of one organization.
func (s *RetryStore) For(tenantID, device string) (Retry, bool) {
	set, err := s.SnapshotChecked()
	if err != nil {
		return Retry{}, false
	}
	r, ok := set[strings.TrimSpace(tenantID)][strings.TrimSpace(device)]
	return r, ok
}

// RetryStoreValue derives where the retries live from where the rollout plans live: the same backend, its own key
// or file. It is not a flag of its own — main.go's flag count is frozen, and a store an operator could point
// somewhere other than the halt's would be one more way for the two to disagree about which deployment they are.
func RetryStoreValue(rolloutStore string) string {
	v := strings.TrimSpace(rolloutStore)
	switch {
	case v == "", v == "memory":
		return ""
	case v == "postgres", strings.HasPrefix(v, "postgres+import:"):
		return "postgres"
	default:
		return filepath.Join(filepath.Dir(v), "agent_update_retries.json")
	}
}

// RetryKeepFor is how long a request is kept for a device that has not yet read it. A device honours a request
// once and the set is served whole to every Edge, so requests nobody will read any more must not accumulate
// (fourteenth review, R14-4: one organization's history could fill the answer every Edge reads, and the newest
// requests of every other organization would stop arriving). A device offline for longer is asked again.
const RetryKeepFor = 30 * 24 * time.Hour

// dropRetriesOlderThan removes the requests made before cutoff, and an organization left with none.
func dropRetriesOlderThan(set RetriesByTenant, cutoff time.Time) {
	for tenant, devices := range set {
		for device, r := range devices {
			at, err := time.Parse(time.RFC3339, r.RequestedAt)
			if err != nil || at.Before(cutoff) {
				delete(devices, device)
			}
		}
		if len(devices) == 0 {
			delete(set, tenant)
		}
	}
}
