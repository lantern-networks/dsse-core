//go:build windows

package main

import (
	"io"
	"os"
	"strings"
	"sync"
	"testing"
)

// The tests place their files at made-up paths (C:\Apps\tool.exe), so by default every place counts as one only
// administrators can change. The tests of the place itself (exclusionLocation) use the real check or usePlaces.
func init() {
	exclusionLocationOf = func(string) exclusionLocation { return exclusionLocation{ok: true} }
}

// usePlaces makes the places named changeable (or unconfirmable) until the test ends; every other place is fine.
type fakePlaces struct {
	mu  sync.Mutex
	bad map[string]exclusionLocation
}

func usePlaces(t *testing.T) *fakePlaces {
	t.Helper()
	p := &fakePlaces{bad: map[string]exclusionLocation{}}
	prev := exclusionLocationOf
	exclusionLocationOf = func(nt string) exclusionLocation {
		p.mu.Lock()
		defer p.mu.Unlock()
		if l, ok := p.bad[strings.ToLower(nt)]; ok {
			return l
		}
		return exclusionLocation{ok: true}
	}
	notExcludedSeen.Range(func(k, _ any) bool { notExcludedSeen.Delete(k); return true })
	t.Cleanup(func() { exclusionLocationOf = prev })
	return p
}

func (p *fakePlaces) changeable(nt, where string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bad[strings.ToLower(nt)] = exclusionLocation{where: where, detail: "Users can change it"}
}

func (p *fakePlaces) fine(nt string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.bad, strings.ToLower(nt))
}

// captureStdouterr runs fn with os.Stdout and os.Stderr sent to one pipe and returns what they printed.
func captureStdouterr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	so, se := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	os.Stdout, os.Stderr = so, se
	_ = w.Close()
	return <-done
}
