package revocation

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// TakenReports is the authority's memory of the device risk reports it has taken, by their identifiers. An Edge
// whose answer was lost sends the same report again; between the two an administrator may have cleared the risk,
// and the repeat is not a new detection. The marks' own snapshot cannot hold it: 0.5.2 refuses a field it does not
// know, and a deployment being upgraded has control planes of both releases on one store.
//
// restart-durability: durable — kept beside the marks, in the shared database or a file of the state directory.
// populated-by: side_effect — a report taken from an Edge; empty until one is.
type TakenReports struct {
	mu        sync.Mutex
	persister blobstore.Persister
	taken     map[string]time.Time
}

// takenReportsKept is how long an identifier is remembered. An Edge repeats a report until it is answered, so only
// one that was away for longer than this could bring an old one back.
const takenReportsKept = 30 * 24 * time.Hour

// ErrTakenReports deliberately omits backend details.
var ErrTakenReports = errors.New("the taken device risk reports are not available")

// NewTakenReports restores the memory from p; nil keeps it in this process only.
func NewTakenReports(p blobstore.Persister) (*TakenReports, error) {
	t := &TakenReports{persister: p, taken: map[string]time.Time{}}
	if p == nil {
		return t, nil
	}
	raw, err := p.Load()
	if err != nil {
		return nil, ErrTakenReports
	}
	t.taken, err = decodeTakenReports(raw)
	return t, err
}

func decodeTakenReports(raw []byte) (map[string]time.Time, error) {
	taken := map[string]time.Time{}
	if raw == nil {
		return taken, nil
	}
	if json.Unmarshal(raw, &taken) != nil || taken == nil {
		return nil, ErrTakenReports
	}
	return taken, nil
}

// Has reports whether the report was taken. On a shared store it asks the store: another control plane may have
// taken it while it led.
func (t *TakenReports) Has(id string) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, shared := t.persister.(contextUpdater); shared {
		raw, err := t.persister.Load()
		if err != nil {
			return false, ErrTakenReports
		}
		taken, err := decodeTakenReports(raw)
		if err != nil {
			return false, err
		}
		t.taken = taken
	}
	_, ok := t.taken[id]
	return ok, nil
}

// Add remembers a report, after its risk was saved: the other order would lose a risk whose save then failed.
func (t *TakenReports) Add(ctx context.Context, id string, now time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	with := func(held map[string]time.Time) map[string]time.Time {
		next := make(map[string]time.Time, len(held)+1)
		for key, at := range held {
			if now.Sub(at) < takenReportsKept {
				next[key] = at
			}
		}
		next[id] = now.UTC()
		return next
	}
	if p, shared := t.persister.(contextUpdater); shared {
		var next map[string]time.Time
		if err := p.UpdateContext(ctx, func(raw []byte) ([]byte, error) {
			held, err := decodeTakenReports(raw)
			if err != nil {
				return nil, err
			}
			next = with(held)
			return json.Marshal(next)
		}); err != nil {
			return ErrTakenReports
		}
		t.taken = next
		return nil
	}
	next := with(t.taken)
	if t.persister != nil {
		raw, err := json.Marshal(next)
		if err != nil {
			return ErrTakenReports
		}
		if err := t.persister.Save(raw); err != nil && (!errors.Is(err, blobstore.ErrSavedWithoutAtomicity) || errors.Is(err, blobstore.ErrDurabilityUnconfirmed)) {
			return ErrTakenReports
		}
	}
	t.taken = next
	return nil
}
