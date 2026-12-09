package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
)

func TestABackupArchiveReadsBackEveryEntry(t *testing.T) {
	big := make([]byte, 3*backupPiece+17)
	_, _ = rand.Read(big)
	entries := []struct {
		name string
		mode uint32
		body []byte
	}{{"manifest.json", 0o600, []byte(`{"format":1}`)}, {"database/dsse.dump", 0o600, big}, {"files/authority/root.key", 0o600, nil}, {"files/a/b/c.pem", 0o644, []byte("x")}}
	var out bytes.Buffer
	w, err := newBackupArchiveWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := w.Add(e.name, e.mode, bytes.NewReader(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	i := 0
	err = readBackupArchive(bytes.NewReader(out.Bytes()), func(name string, mode uint32, r io.Reader) error {
		got, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if name != entries[i].name || mode != entries[i].mode || !bytes.Equal(got, entries[i].body) {
			t.Fatalf("entry %d read back as %s %o (%d bytes)", i, name, mode, len(got))
		}
		i++
		return nil
	})
	if err != nil || i != len(entries) {
		t.Fatalf("read %d of %d: %v", i, len(entries), err)
	}
	// An entry the reader does not read is skipped, and the next one is still found.
	seen := 0
	if err := readBackupArchive(bytes.NewReader(out.Bytes()), func(string, uint32, io.Reader) error { seen++; return nil }); err != nil || seen != len(entries) {
		t.Fatalf("skipping entries: %d %v", seen, err)
	}
}

func TestABackupArchiveRefusesNamesOutsideItsDirectory(t *testing.T) {
	for _, bad := range []string{"", "/etc/passwd", "../x", "a/../../x", "a/./b", `a\b`, "a//b"} {
		if err := checkBackupEntryName(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	var out bytes.Buffer
	w, _ := newBackupArchiveWriter(&out)
	if err := w.Add("../escape", 0o600, bytes.NewReader(nil)); err == nil {
		t.Fatal("an entry outside the directory was written")
	}
}

func TestABackupArchiveThatEndsEarlyIsRefused(t *testing.T) {
	var out bytes.Buffer
	w, _ := newBackupArchiveWriter(&out)
	_ = w.Add("manifest.json", 0o600, bytes.NewReader([]byte("{}")))
	// No Close: no end mark, and the compressed stream is not finished.
	_ = w.buf.Flush()
	_ = w.gz.Flush()
	if err := readBackupArchive(bytes.NewReader(out.Bytes()), func(string, uint32, io.Reader) error { return nil }); err == nil {
		t.Fatal("an archive without its end was read as complete")
	}
}
