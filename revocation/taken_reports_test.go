package revocation

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
)

func TestTakenReportsAreRemembered(t *testing.T) {
	now := time.Now()
	shared := &automaticSharedStore{}
	for name, store := range map[string]blobstore.Persister{
		"a file": blobstore.FilePersister{Path: filepath.Join(t.TempDir(), "t.json")}, "the shared database": shared} {
		first, err := NewTakenReports(store)
		if err != nil {
			t.Fatal(err)
		}
		other, err := NewTakenReports(store)
		if err != nil {
			t.Fatal(err)
		}
		if err := first.Add(context.Background(), "old", now.Add(-takenReportsKept)); err != nil {
			t.Fatal(err)
		}
		if err := first.Add(context.Background(), "a", now); err != nil {
			t.Fatal(err)
		}
		if name == "a file" {
			if other, err = NewTakenReports(store); err != nil {
				t.Fatal(err)
			}
		}
		if has, err := other.Has("a"); err != nil || !has {
			t.Fatalf("%s: not remembered: %v %v", name, has, err)
		}
		if has, _ := other.Has("old"); has {
			t.Fatalf("%s: kept for ever", name)
		}
	}
	if err := shared.Save([]byte("not json")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTakenReports(shared); !errors.Is(err, ErrTakenReports) {
		t.Fatalf("an unreadable store reads as an empty one: %v", err)
	}
}
