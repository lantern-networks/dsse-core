package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func rememberedAnnouncement(t *testing.T, announced string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "transport-trust.json")
	raw, err := json.Marshal(transportTrustStoreState{SchemaVersion: "1", Serial: 4, AnnouncedInterception: announced})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const fingerprintForTest = "a9fcdf232d23caa9a1916ae5aee4a1efe845a2a133db50c10ffe7c1b35049eb2"

func TestWhatTheLastAnnouncementPromisedIsReadFromThisNodesStore(t *testing.T) {
	none := rememberedTransportNamePromises(rememberedAnnouncement(t,
		"recovery-sni=recovery.example.test,"+fingerprintForTest+",tenant_a="+fingerprintForTest))
	if !none.known || len(none.promised) != 0 {
		t.Fatalf("an announcement naming no organization's name: %+v", none)
	}
	some := rememberedTransportNamePromises(rememberedAnnouncement(t,
		"tenant_a@a.example.test,tenant_b@b.example.test,recovery-sni=recovery.example.test"))
	if !some.known || len(some.promised) != 2 || !strings.Contains(strings.Join(some.promised, " "), "a.example.test") {
		t.Fatalf("an announcement naming two organizations' names: %+v", some)
	}
	for name, path := range map[string]string{
		"no record yet":   filepath.Join(t.TempDir(), "transport-trust.json"),
		"a shared store":  "postgres",
		"no store at all": "",
	} {
		if got := rememberedTransportNamePromises(path); got.known {
			t.Errorf("%s was read as a known announcement: %+v", name, got)
		}
	}
}

// fakeClock moves only when the loop pauses, so a window of 60 s costs the test nothing.
type fakeClock struct{ at time.Time }

func (c *fakeClock) now() time.Time                      { return c.at }
func (c *fakeClock) pause(d time.Duration)               { c.at = c.at.Add(d) }
func (c *fakeClock) waited(from time.Time) time.Duration { return c.at.Sub(from) }

// Measured on three Regions (2026-11-16): an Edge whose control plane rightly had no organization's material
// waited the whole minute before serving, and its Region's entrance answered nothing for 69 seconds.
func TestAnEmptyAnswerIsTakenAtOnceWhenNothingWasPromised(t *testing.T) {
	c := &fakeClock{at: time.Date(2026, 11, 16, 5, 47, 3, 0, time.UTC)}
	start := c.at
	fetches := 0
	attempts := awaitTransportMaterial(func() error { fetches++; return nil }, func() int64 { return 0 },
		transportMaterialPromiseState{known: true}, time.Minute, c.pause, c.now)
	if attempts != 1 || fetches != 1 || c.at != start {
		t.Fatalf("attempts=%d fetches=%d waited=%v, want one answer and no wait", attempts, fetches, c.waited(start))
	}
}

// The case the wait exists for (2026-09-02): names were promised, and a control plane still assembling answers
// empty. The node keeps asking until the answer names organizations.
func TestAnEmptyAnswerIsNotTakenWhileOrganizationsWerePromisedNames(t *testing.T) {
	c := &fakeClock{at: time.Date(2026, 11, 16, 5, 47, 3, 0, time.UTC)}
	fetches := 0
	installed := int64(0)
	attempts := awaitTransportMaterial(func() error {
		fetches++
		if fetches == 4 {
			installed = 3 // the control plane has assembled
		}
		return nil
	}, func() int64 { return installed }, transportMaterialPromiseState{known: true, promised: []string{"tenant_a was promised a.example.test"}},
		time.Minute, c.pause, c.now)
	if attempts != 4 {
		t.Fatalf("attempts=%d, want the fourth, the first that named organizations", attempts)
	}
	// And when the answer never names them, the window still ends and the fleet guard judges.
	c2 := &fakeClock{at: c.at}
	start := c2.at
	attempts = awaitTransportMaterial(func() error { return nil }, func() int64 { return 0 },
		transportMaterialPromiseState{known: true, promised: []string{"x"}}, time.Minute, c2.pause, c2.now)
	if c2.at.Sub(start) < time.Minute || c2.at.Sub(start) > time.Minute+2*time.Second {
		t.Fatalf("waited %v over %d attempts, want the minute", c2.at.Sub(start), attempts)
	}
}

// A node with no record of what was promised — one starting for the first time — keeps the cautious wait.
func TestANodeWithoutARecordStillWaitsForANonEmptyAnswer(t *testing.T) {
	c := &fakeClock{at: time.Date(2026, 11, 16, 5, 47, 3, 0, time.UTC)}
	start := c.at
	awaitTransportMaterial(func() error { return nil }, func() int64 { return 0 },
		transportMaterialPromiseState{}, time.Minute, c.pause, c.now)
	if c.at.Sub(start) < time.Minute {
		t.Fatalf("a node with no record took an empty answer after %v", c.at.Sub(start))
	}
}

// A control plane that does not answer yet is waited for whatever was promised: nothing has been heard.
func TestAControlPlaneThatDoesNotAnswerIsWaitedFor(t *testing.T) {
	c := &fakeClock{at: time.Date(2026, 11, 16, 5, 47, 3, 0, time.UTC)}
	fetches := 0
	attempts := awaitTransportMaterial(func() error {
		fetches++
		if fetches < 3 {
			return errors.New("connection refused")
		}
		return nil
	}, func() int64 { return 0 }, transportMaterialPromiseState{known: true}, time.Minute, c.pause, c.now)
	if attempts != 3 {
		t.Fatalf("attempts=%d, want the third, the first answer", attempts)
	}
}

// Through the store's own write path, not a hand-made file: what this node served is what it reads back.
func TestThePromisesAreReadBackFromWhatTheStoreWrote(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transport-trust.json")
	pem := string(makeBundleTestCA(t, "promises"))
	store, err := openTransportTrustStore(path, pem, 1, func(string, int64) (func(), error) { return func() {}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AdvanceForAnnouncement([]string{"tenant_a@a.example.test", "recovery-sni=recovery.example.test"}, "test"); err != nil {
		t.Fatal(err)
	}
	if got := rememberedTransportNamePromises(path); !got.known || len(got.promised) != 1 {
		t.Fatalf("read back %+v from what the store wrote (%s)", got, store.Announced())
	}
	if _, _, err := store.AdvanceForAnnouncement([]string{"recovery-sni=recovery.example.test"}, "test"); err != nil {
		t.Fatal(err)
	}
	if got := rememberedTransportNamePromises(path); !got.known || len(got.promised) != 0 {
		t.Fatalf("after the names were retracted: %+v", got)
	}
}
