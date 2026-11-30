package assetcatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"reflect"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// an_unchanged_catalog_is_not_read_again.go — the shared catalog is fetched and read through only when the
// stored snapshot is not the one this process already holds.
//
// ★★★ EVERY LIST AND EVERY WRITE READ THE WHOLE CATALOG (measured 2026-11-17 and 2026-11-18). A control plane
// that does not lead re-read and re-checked every destination of every organization each time it listed them
// or was asked which configuration is current; the one that leads did the same before each write, to add one.
// With 17,000 destinations: 2.6 MB fetched, 33 ms to read it through, on every call.
//
// A shared store that can say which write its snapshot is from is asked that first. When the answer is the
// write this process last read or made, what it holds in memory is that snapshot, and nothing is fetched.
//
// ★ WHAT IS HELD IS THE SNAPSHOT ONLY WHILE EVERY CHANGE TO IT GOES THROUGH HERE. sharedRevision is set where
// a snapshot is read or written and nowhere else, and is zero — never equal to a stored number — until then.

// revisionStore is what a shared persister adds when it can say which write its snapshot is from.
type revisionStore interface {
	Revision(context.Context) (int64, error)
	LoadWithRevision(context.Context) ([]byte, int64, error)
	UpdateRevisionContext(context.Context, func(revision int64, load func() ([]byte, error)) ([]byte, bool, error)) (int64, error)
}

// loadSharedLocked reads the stored snapshot and, where the store can say, the write it is from.
func (s *Store) loadSharedLocked() ([]byte, int64, error) {
	if p, ok := s.persister.(revisionStore); ok {
		raw, revision, err := p.LoadWithRevision(context.Background())
		if err == nil {
			if cerr := s.notEmptyWhileRowsHoldRecords(raw); cerr != nil {
				return nil, 0, cerr
			}
			return neverWritten(raw), revision, nil
		}
		if !errors.Is(err, blobstore.ErrRevisionUnavailable) {
			return nil, 0, err
		}
	}
	raw, err := s.persister.Load()
	if err == nil {
		if cerr := s.notEmptyWhileRowsHoldRecords(raw); cerr != nil {
			return nil, 0, cerr
		}
	}
	return neverWritten(raw), 0, err
}

// rowsBesideTheSnapshot is what a shared persister adds when it can say how many records it holds as rows.
type rowsBesideTheSnapshot interface {
	RecordsKeptAsRows(context.Context) (int, error)
}

// notEmptyWhileRowsHoldRecords refuses to take a snapshot never written for an empty catalog when the store
// holds records as rows beside it: a snapshot that was lost, with the only copy of the catalog next to it. A
// control plane that opened that as empty would have the next ordinary write make "empty plus one" the catalog
// (fifth review of 2026-11-18). It does not open; a person settles which of the two is the catalog.
func (s *Store) notEmptyWhileRowsHoldRecords(raw []byte) error {
	if neverWritten(raw) != nil {
		return nil
	}
	p, ok := s.persister.(rowsBesideTheSnapshot)
	if !ok {
		return nil
	}
	records, err := p.RecordsKeptAsRows(context.Background())
	if err != nil {
		return err
	}
	if records > 0 {
		log.Printf("asset catalog: the shared snapshot is missing or empty and %d records are held as rows beside it — it is not "+
			"opened as an empty catalog. Restore the snapshot, or make the rows the catalog; until then this control plane "+
			"does not serve the catalog", records)
		return fmt.Errorf("%w: the shared catalog's snapshot is missing or empty and %d records are held as rows beside it", ErrSnapshotUnreadable, records)
	}
	return nil
}

// neverWritten reads a stored snapshot that is exactly an empty object as no snapshot at all. No write of the
// catalog stores that: each stores every list, empty or not. It is what the row made to carry a lock holds,
// and a build of this release committed it when a move between the two forms had nothing to do — after which
// no control plane could start, because an empty object is not a catalog (second review of 2026-11-18).
func neverWritten(raw []byte) []byte {
	if string(bytes.TrimSpace(raw)) == "{}" {
		return nil
	}
	return raw
}

// sharedIsWhatIsHeldLocked reports whether the stored snapshot is the one this process holds. Any doubt —
// a store that cannot say, an error, a snapshot never read — is "no", and the caller reads it.
func (s *Store) sharedIsWhatIsHeldLocked() bool {
	if s.sharedRevision == 0 {
		return false
	}
	p, ok := s.persister.(revisionStore)
	if !ok {
		return false
	}
	revision, err := p.Revision(context.Background())
	return err == nil && revision == s.sharedRevision
}

// mutateSharedByRevision makes one change in the shared catalog, fetching the stored snapshot only when it is
// not the one held. handled is false when the store cannot say which write its snapshot is from; nothing has
// been done then, and the caller makes the change the way it always did.
func mutateSharedByRevision[T any](ctx context.Context, s *Store, p revisionStore, apply func(*Store) (T, error)) (handled bool, result T, err error) {
	var n *Store
	var validation error
	revision, uerr := p.UpdateRevisionContext(ctx, func(stored int64, load func() ([]byte, error)) ([]byte, bool, error) {
		var raw []byte
		held := stored != 0 && stored == s.sharedRevision
		if held {
			// The row is locked and carries the number of the snapshot held: no other write is between them.
			n = s.candidateLocked()
		} else {
			var err error
			if raw, err = load(); err != nil {
				return nil, false, err
			}
			// What the row made to carry a lock holds is no snapshot, here as where the catalog is read.
			raw = neverWritten(raw)
			if isKeptAsRowsMarker(raw) {
				return nil, false, errKeptAsRows
			}
			if n, err = s.sharedCandidateLocked(raw); err != nil {
				return nil, false, err
			}
		}
		result, validation = apply(n)
		if validation != nil {
			return nil, false, validation
		}
		if held && n.generation == s.generation && n.seq == s.seq {
			// Nothing was changed — a record removed that was not there. Every change to the catalog moves
			// its generation; storing the same snapshot again would move its number, and every other control
			// plane would fetch all of it for nothing.
			if checkCandidates && !reflect.DeepEqual(n.authoredStateLocked(), s.authoredStateLocked()) {
				panic("a write left the catalog's generation where it was and changed the catalog")
			}
			return nil, false, nil
		}
		out, err := json.Marshal(n.authoredStateLocked())
		if err != nil {
			return nil, false, err
		}
		return out, held || !bytes.Equal(raw, out), nil
	})
	var zero T
	if n == nil && errors.Is(uerr, blobstore.ErrRevisionUnavailable) {
		return false, zero, nil
	}
	if errors.Is(uerr, errKeptAsRows) {
		return true, zero, errKeptAsRows
	}
	if validation != nil {
		return true, result, validation
	}
	if uerr != nil {
		return true, zero, ErrPersistence
	}
	s.adoptLocked(n)
	s.sharedRevision = revision
	return true, result, nil
}
