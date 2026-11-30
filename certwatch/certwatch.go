// Package certwatch notices that a certificate a process was started with has been renewed on disk.
//
// The deployment's certificates are renewed in place by the renewal service (B4, decided 2026-11-21): the file a
// process reads holds a later certificate for the same key. A process that keeps its own copy of a certificate (the
// pair a node serves, kept in its state directory) watches the deployment's file and takes each renewal into its
// copy while it runs.
package certwatch

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Leaves are the paths among candidates whose file holds a certificate that is no authority — a node's or a
// service's own — and none under any of skip (a process's own state, where it writes certificates itself).
func Leaves(candidates []string, skip ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		under := false
		for _, s := range skip {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			if sa, err := filepath.Abs(s); err == nil && (abs == sa || strings.HasPrefix(abs, sa+string(filepath.Separator))) {
				under = true
			}
		}
		if under {
			continue
		}
		if leaf := leafIn(c); leaf != nil {
			out = append(out, c)
		}
	}
	return out
}

func leafIn(path string) *x509.Certificate {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return leafOf(raw)
}

// leafOf is the leaf certificate raw holds, or nil.
func leafOf(raw []byte) *x509.Certificate {
	if len(raw) > 1<<20 || bytes.Contains(raw, []byte("PRIVATE KEY")) {
		return nil
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || c.IsCA {
		return nil
	}
	return c
}

func digest(path string) [32]byte {
	raw, _ := os.ReadFile(path)
	return sha256.Sum256(raw)
}

// Watch looks at files every interval and calls renewed with each whose certificate has changed and reads as a
// certificate again — a file read half-written is looked at again next time. A change is counted as taken only when
// renewed answers nil: one it could not take (a full disk, a listener that would not read it) is offered again at the
// next look (0.5.0 candidate review — it used to be counted before it was taken, and never offered again).
// What each file holds when Watch is called counts as taken. It returns at once and watches in the background until
// stop is closed.
func Watch(files []string, interval time.Duration, stop <-chan struct{}, renewed func(path string) error) {
	watch(files, interval, stop, renewed, true)
}

// WatchFromTheStart is Watch with nothing counted as taken at the start: the first look offers every file, and a file
// stays offered at each look until renewed answers nil for what it holds. For a caller that may have to leave a change
// waiting across a restart — the Edge keeps the deployment's renewal waiting while an operator's replacement is
// served, and takes it once the deployment's pair is back (0.5.0 candidate re-review) — and whose renewed answers nil
// at once when there is nothing to take.
func WatchFromTheStart(files []string, interval time.Duration, stop <-chan struct{}, renewed func(path string) error) {
	watch(files, interval, stop, renewed, false)
}

func watch(files []string, interval time.Duration, stop <-chan struct{}, renewed func(path string) error, takenAtStart bool) {
	if len(files) == 0 || renewed == nil {
		return
	}
	taken := make(map[string][32]byte, len(files))
	if takenAtStart {
		for _, f := range files {
			taken[f] = digest(f)
		}
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
			}
			for _, f := range files {
				// ★ ONE READ DECIDES BOTH what the file holds and whether it reads as a certificate. Read twice, a
				// file being written between the two was recorded as its half-written self and offered as the whole
				// one — and the whole one was then offered again at the next look (seen on a loaded machine).
				raw, err := os.ReadFile(f)
				if err != nil {
					continue
				}
				now := sha256.Sum256(raw)
				if seen, ok := taken[f]; ok && seen == now {
					continue
				}
				if leafOf(raw) != nil && renewed(f) == nil {
					taken[f] = now
				}
			}
		}
	}()
}
