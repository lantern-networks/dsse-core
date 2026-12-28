package logs

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A log large enough that reading it takes a while is read while rows are appended. The appends do not wait for it,
// and the reader gets whole rows: those that were there when it began.
func TestAReaderDoesNotHoldUpWriters(t *testing.T) {
	dir := t.TempDir()
	w, err := NewWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.SetTenantPartitionedFiles("access.log.jsonl")
	const held = 60000
	row := `{"tenant_id":"t","n":1,"x":"` + strings.Repeat("a", 400) + `","m":{"a":1,"b":[1,2,3],"c":"d"}}` + "\n"
	path := filepath.Join(dir, tenantPartitionPath("t", "access.log.jsonl"))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat(row, held)), 0o600); err != nil {
		t.Fatal(err)
	}
	began, reading := time.Now(), make(chan struct{})
	var took time.Duration
	var rows []map[string]any
	go func() {
		defer close(reading)
		rows, err = w.ReadJSONLTenant("t", "access.log.jsonl")
		took = time.Since(began)
	}()
	var slowest time.Duration
	appended := 0
	for done := false; !done; {
		select {
		case <-reading:
			done = true
		default:
			at := time.Now()
			if aerr := w.Append("access.log.jsonl", map[string]any{"tenant_id": "t", "n": 2}); aerr != nil {
				t.Fatal(aerr)
			}
			slowest = max(slowest, time.Since(at))
			appended++
			time.Sleep(time.Millisecond)
		}
	}
	if err != nil || len(rows) < held || len(rows) > held+appended {
		t.Fatalf("read %d rows of %d and %d appended meanwhile: %v", len(rows), held, appended, err)
	}
	if appended < 10 || slowest > took/2 {
		t.Errorf("an append waited %v while a read took %v (%d appended meanwhile)", slowest, took, appended)
	}
	if rows, err = w.ReadJSONLTenant("t", "access.log.jsonl"); err != nil || len(rows) != held+appended {
		t.Errorf("then %d rows, want %d: %v", len(rows), held+appended, err)
	}
}

// Rows are appended and the log is rotated while it is read, over and over: every read gives whole rows.
func TestEveryReadGivesWholeRowsWhileTheLogIsRotated(t *testing.T) {
	w, err := NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.SetRotation(64<<10, 2, true)
	var writing sync.WaitGroup
	for g := 0; g < 4; g++ {
		writing.Add(1)
		go func() {
			defer writing.Done()
			for i := 0; i < 1500; i++ {
				if err := w.Append("a.log.jsonl", map[string]any{"n": i, "x": strings.Repeat("b", 200)}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	written := make(chan struct{})
	go func() { writing.Wait(); close(written) }()
	for {
		if _, err := w.ReadJSONL("a.log.jsonl"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-written:
			return
		default:
		}
	}
}
