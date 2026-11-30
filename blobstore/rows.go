package blobstore

import (
	"context"
	"encoding/json"
	"errors"
)

// rows.go — what a store kept as one row for each record asks of where it is kept. It lives here, beside
// Persister, because more than one store is kept this way and none of them owns the idea.

// RowChange is one record of a store as stored, or the fact that it was removed.
//
// ★ AN ERASED ORGANIZATION IS NOT REMEMBERED. A removed record normally stays as a row saying it was removed,
// so that a reader holding an earlier version learns of it — and that row carries the organization and the
// record's name. Erasing an organization therefore stores one RowChange with Erase set and no kind: every row
// of that organization goes, the notes of removal with them, and every reader holding an earlier version reads
// every record again instead.
type RowChange struct {
	Kind     string
	TenantID string
	ID       string
	Record   json.RawMessage
	Deleted  bool
	Erase    bool
}

// ErrNotKeptAsRows is returned by a RowStore whose store is kept as a snapshot. Nothing has been done.
var ErrNotKeptAsRows = errors.New("the shared store is kept as a snapshot")

// ErrKeptAsRows is returned to a caller that tried to save a snapshot whole over a store kept as rows. Nothing
// was written.
var ErrKeptAsRows = errors.New("the shared store is kept as rows")

// ErrSnapshotUnreadable is a store kept as a snapshot whose snapshot cannot be used: it does not read as the
// store, or it is missing or empty while records are held as rows beside it. Nothing was changed.
var ErrSnapshotUnreadable = errors.New("the stored snapshot cannot be used")

// RowStore is what a shared persister adds when it can keep a store as rows.
type RowStore interface {
	// RowsVersion says whether rows are the store, and the version of them.
	RowsVersion(ctx context.Context) (rows bool, version int64, err error)
	// ReadRows returns what changed after since, and the version that brings a reader to. whole is true when
	// the answer is every record instead — since is zero, or older than the removals still remembered.
	ReadRows(ctx context.Context, since int64) (changes []RowChange, meta []byte, version int64, whole bool, err error)
	// UpdateRows locks the store, tells edit the stored version and gives it ReadRows inside the same
	// transaction, and stores what edit returns. The version after the commit is returned; it is the stored
	// version when edit returned nothing to store.
	UpdateRows(ctx context.Context, edit func(version int64, read func(since int64) ([]RowChange, []byte, bool, error)) ([]RowChange, []byte, error)) (int64, error)
	// MoveToRows and MoveToSnapshot change which of the two is the store, in one transaction.
	MoveToRows(ctx context.Context, convert func(snapshot []byte) ([]RowChange, []byte, error)) error
	// usable is asked about a snapshot that is already the store, before anything left over beside it is
	// removed.
	MoveToSnapshot(ctx context.Context, convert func(rows []RowChange, meta []byte) ([]byte, error), usable func(snapshot []byte) error) error
}

// KeptAsRowsMarker is what a release that only knows the snapshot finds in its place after a move to rows. It
// parses, and it is not any store: the lists such a release requires are absent, so it refuses to load it.
var KeptAsRowsMarker = []byte(`{"kept_as":"rows"}`)

// IsKeptAsRowsMarker reports whether a stored snapshot is the marker a move to rows leaves.
func IsKeptAsRowsMarker(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 256 {
		return false
	}
	var m struct {
		KeptAs string `json:"kept_as"`
	}
	return json.Unmarshal(raw, &m) == nil && m.KeptAs == "rows"
}
