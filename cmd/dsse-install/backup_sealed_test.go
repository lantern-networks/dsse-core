package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sealForTest(t *testing.T, key, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := newSealedBackupWriter(&out, key)
	if err != nil {
		t.Fatal(err)
	}
	// Written in uneven pieces, as a tar stream writes.
	for rest := plain; len(rest) > 0; {
		n := min(len(rest), 777_777)
		if _, err := w.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func openForTest(sealed, key []byte) ([]byte, error) {
	r, err := newSealedBackupReader(bytes.NewReader(sealed), key)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func testKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, sealedBackupKeyBytes)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestASealedBackupOpensToWhatWasWritten(t *testing.T) {
	key := testKey(t)
	for _, size := range []int{0, 1, sealedBackupChunk - 1, sealedBackupChunk, sealedBackupChunk + 1, 3 * sealedBackupChunk} {
		plain := make([]byte, size)
		_, _ = rand.Read(plain)
		got, err := openForTest(sealForTest(t, key, plain), key)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("size %d: opened to something else", size)
		}
	}
}

func TestASealedBackupRefusesWhatWasChanged(t *testing.T) {
	key := testKey(t)
	plain := make([]byte, 3*sealedBackupChunk+100)
	_, _ = rand.Read(plain)
	sealed := sealForTest(t, key, plain)
	chunk := sealedBackupChunk + 16
	body := sealed[sealedBackupHeaderLen:]
	cases := map[string][]byte{
		"cut at a chunk boundary":  sealed[:sealedBackupHeaderLen+2*chunk],
		"cut inside a chunk":       sealed[:len(sealed)-50],
		"cut after the header":     sealed[:sealedBackupHeaderLen],
		"last chunk dropped":       sealed[:sealedBackupHeaderLen+3*chunk],
		"two chunks swapped":       append(append(append(append([]byte(nil), sealed[:sealedBackupHeaderLen]...), body[chunk:2*chunk]...), body[:chunk]...), body[2*chunk:]...),
		"a byte changed":           flipped(sealed, sealedBackupHeaderLen+chunk+10),
		"the nonce prefix changed": flipped(sealed, len(sealedBackupMagic)+sealedBackupKeyIDLen),
	}
	for name, bad := range cases {
		if _, err := openForTest(bad, key); err == nil {
			t.Errorf("%s: opened without an error", name)
		}
	}
	if _, err := openForTest(sealed, testKey(t)); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Errorf("another key: %v", err)
	}
	if _, err := openForTest([]byte("not a backup at all, but long enough to have a header......"), key); err == nil {
		t.Error("something that is not a backup was opened")
	}
}

func flipped(b []byte, at int) []byte {
	out := append([]byte(nil), b...)
	out[at] ^= 0x01
	return out
}

func TestABackupKeyIsWrittenOnceAndReadBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.key")
	if err := writeNewBackupKey(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the key file is not readable by its owner only: %v %v", info.Mode(), err)
	}
	if err := writeNewBackupKey(path); err == nil {
		t.Fatal("a key was written over an existing one")
	}
	key, err := readBackupKey(path)
	if err != nil || len(key) != sealedBackupKeyBytes {
		t.Fatalf("read back: %v", err)
	}
	if err := os.WriteFile(path, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBackupKey(path); err == nil {
		t.Fatal("something that is not a key was read as one")
	}
}
