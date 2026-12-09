package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func toolTrustTestRoot(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pemHolds(body, der []byte) bool {
	for rest := body; len(rest) > 0; {
		b, tail := pem.Decode(rest)
		if b == nil {
			return false
		}
		if bytes.Equal(b.Bytes, der) {
			return true
		}
		rest = tail
	}
	return false
}

// The 2026-12-05 shape: the file was written at install with the old root; the organization switched, the new
// root is in LocalMachine\Root, and the file has to follow.
func TestTheToolCAFileFollowsANewRootThisMachineTrusts(t *testing.T) {
	public, oldRoot, newRoot := toolTrustTestRoot(t, "public"), toolTrustTestRoot(t, "old"), toolTrustTestRoot(t, "new")
	path := filepath.Join(t.TempDir(), toolTrustBundleName)
	installed := composeToolTrustBundle([][]byte{public, oldRoot})
	if err := os.WriteFile(path, installed, 0o644); err != nil {
		t.Fatal(err)
	}
	store := [][]byte{public, oldRoot, newRoot}
	read := func() ([][]byte, error) { return store, nil }
	announced := []string{sha256Hex(oldRoot), sha256Hex(newRoot)}

	got, held, err := refreshToolTrustBundle(path, announced, read)
	if err != nil || got != toolTrustWritten || held != 2 {
		t.Fatalf("outcome=%s held=%d err=%v, want written with 2 roots held", got, held, err)
	}
	body, _ := os.ReadFile(path)
	for name, der := range map[string][]byte{"public": public, "old": oldRoot, "new": newRoot} {
		if !pemHolds(body, der) {
			t.Fatalf("the rewritten file lacks the %s root", name)
		}
	}
	if got, _, _ := refreshToolTrustBundle(path, announced, read); got != toolTrustUnchanged {
		t.Fatalf("second pass = %s, want unchanged", got)
	}

	// The old root is retired and taken out of the store: it leaves the file too.
	store = [][]byte{public, newRoot}
	if got, _, _ := refreshToolTrustBundle(path, announced, read); got != toolTrustWritten {
		t.Fatalf("after retirement = %s, want written", got)
	}
	body, _ = os.ReadFile(path)
	if pemHolds(body, oldRoot) || !pemHolds(body, newRoot) {
		t.Fatal("after retirement the file must hold the new root and not the old one")
	}
}

// ★ Fifth review, P2-9 (2026-12-07): an administrator takes the only interception root out of LocalMachine\Root.
// The store was read and none of the announced roots is in it: the file is rewritten without the root, so a tool
// started afterwards no longer trusts it. (It used to be left as it was.)
func TestRemovingTheOnlyRootFromTheStoreTakesItOutOfTheToolCAFile(t *testing.T) {
	public, root := toolTrustTestRoot(t, "public"), toolTrustTestRoot(t, "the only root")
	path := filepath.Join(t.TempDir(), toolTrustBundleName)
	if err := os.WriteFile(path, composeToolTrustBundle([][]byte{public, root}), 0o644); err != nil {
		t.Fatal(err)
	}
	got, held, err := refreshToolTrustBundle(path, []string{sha256Hex(root)}, func() ([][]byte, error) { return [][]byte{public}, nil })
	if err != nil || got != toolTrustWritten || held != 0 {
		t.Fatalf("outcome=%s held=%d err=%v, want written with no announced root held", got, held, err)
	}
	body, _ := os.ReadFile(path)
	if pemHolds(body, root) {
		t.Fatal("the removed root is still in the tool CA file")
	}
	if !pemHolds(body, public) {
		t.Fatal("the rest of the store left the file with it")
	}
}

// Each case where the file must be left exactly as it is.
func TestTheToolCAFileIsLeftAloneWithoutEvidence(t *testing.T) {
	public, oldRoot, newRoot := toolTrustTestRoot(t, "public"), toolTrustTestRoot(t, "old"), toolTrustTestRoot(t, "new")
	installed := composeToolTrustBundle([][]byte{public, oldRoot})
	cases := []struct {
		name      string
		announced []string
		read      func() ([][]byte, error)
		want      toolTrustOutcome
	}{
		{"nothing announced", nil, func() ([][]byte, error) { return [][]byte{public, newRoot}, nil }, toolTrustNothingAnnounced},
		{"store unreadable", []string{sha256Hex(newRoot)}, func() ([][]byte, error) { return nil, errors.New("access denied") }, toolTrustStoreUnreadable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), toolTrustBundleName)
			if err := os.WriteFile(path, installed, 0o644); err != nil {
				t.Fatal(err)
			}
			got, _, _ := refreshToolTrustBundle(path, c.announced, c.read)
			if got != c.want {
				t.Fatalf("outcome=%s, want %s", got, c.want)
			}
			body, _ := os.ReadFile(path)
			if !bytes.Equal(body, installed) {
				t.Fatal("the file was changed without evidence")
			}
		})
	}
}

// A machine the installer never wrote the file for is not given one.
func TestNoToolCAFileIsCreated(t *testing.T) {
	newRoot := toolTrustTestRoot(t, "new")
	path := filepath.Join(t.TempDir(), toolTrustBundleName)
	got, _, _ := refreshToolTrustBundle(path, []string{sha256Hex(newRoot)}, func() ([][]byte, error) { return [][]byte{newRoot}, nil })
	if got != toolTrustNotInstalled {
		t.Fatalf("outcome=%s, want not_installed", got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the file was created")
	}
}
