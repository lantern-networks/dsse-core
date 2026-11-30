package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 0.4.3 acceptance (2026-11-15), item 9: before the old product is removed, its logs are moved out of the install
// directory, each under its own name and the moment it was kept, so the old product's removal — which removes them
// by name — finds nothing to remove. A second upgrade keeps the next ones beside the first. A full uninstall
// removes them.
func TestTheLogsOfTheVersionReplacedAreKept(t *testing.T) {
	install, kept := t.TempDir(), filepath.Join(t.TempDir(), "DSSE", logsKeptDirName)
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(install, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("dsse-steer.log", "the version before\n")
	write("dsse-watchdog.log", "its watchdog\n")
	first := time.Date(2026, 11, 15, 3, 4, 5, 0, time.UTC)
	names, err := keepLogsThroughAnUpgrade(install, kept, first)
	if err != nil || len(names) != 2 {
		t.Fatalf("kept %v (%v)", names, err)
	}
	for _, name := range logsKeptThroughAnUpgrade {
		if _, err := os.Stat(filepath.Join(install, name)); !os.IsNotExist(err) {
			t.Fatalf("%s is still where the old product's removal deletes it", name)
		}
	}
	if body, err := os.ReadFile(filepath.Join(kept, "dsse-steer-20261115T030405Z.log")); err != nil || string(body) != "the version before\n" {
		t.Fatalf("the kept log: %q (%v)", body, err)
	}
	// The next upgrade keeps the next ones beside the first.
	write("dsse-steer.log", "the version after\n")
	if names, err := keepLogsThroughAnUpgrade(install, kept, first.Add(24*time.Hour)); err != nil || len(names) != 1 {
		t.Fatalf("the second upgrade kept %v (%v)", names, err)
	}
	entries, _ := os.ReadDir(kept)
	if len(entries) != 4 {
		t.Fatalf("kept after two upgrades: %d (three logs and the record)", len(entries))
	}
	// 0.5.0 integration walk: what was kept is recorded beside it, one line per upgrade, because the installer's
	// own log does not carry the output of the step that keeps them.
	record, err := os.ReadFile(filepath.Join(kept, logsKeptRecordName))
	if err != nil {
		t.Fatal(err)
	}
	want := "2026-11-15T03:04:05Z kept from " + install + ": dsse-steer-20261115T030405Z.log dsse-watchdog-20261115T030405Z.log\n" +
		"2026-11-16T03:04:05Z kept from " + install + ": dsse-steer-20261116T030405Z.log\n"
	if string(record) != want {
		t.Fatalf("the record of what was kept:\n%s\nwant:\n%s", record, want)
	}
	// Nothing to keep is not an error, and adds no line.
	if names, err := keepLogsThroughAnUpgrade(install, kept, first.Add(48*time.Hour)); err != nil || len(names) != 0 {
		t.Fatalf("with no logs: %v (%v)", names, err)
	}
	if again, _ := os.ReadFile(filepath.Join(kept, logsKeptRecordName)); string(again) != want {
		t.Fatalf("an upgrade that kept nothing changed the record: %s", again)
	}
	// A full uninstall removes them; removing them again is not an error.
	for range 2 {
		if err := removeLogsKeptThroughUpgrades(kept); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(kept); !os.IsNotExist(err) {
		t.Fatal("the uninstall left the kept logs")
	}
}

// A log that could not be kept is recorded too: the upgrade goes on, and afterwards the record says which and why.
func TestALogThatCouldNotBeKeptIsRecorded(t *testing.T) {
	install, kept := t.TempDir(), filepath.Join(t.TempDir(), "DSSE", logsKeptDirName)
	now := time.Date(2026, 11, 23, 10, 49, 21, 0, time.UTC)
	// What stands where the steer log should be cannot be moved onto the name it would be kept under, which is
	// taken: a directory onto a directory that is not empty, on every platform.
	if err := os.MkdirAll(filepath.Join(install, "dsse-steer.log"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(kept, "dsse-steer-20261123T104921Z.log", "taken"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(install, "dsse-watchdog.log"), []byte("its watchdog\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	names, err := keepLogsThroughAnUpgrade(install, kept, now)
	if err == nil || len(names) != 1 {
		t.Fatalf("kept %v, error %v; want the watchdog log kept and the steer log refused", names, err)
	}
	record, rerr := os.ReadFile(filepath.Join(kept, logsKeptRecordName))
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !strings.Contains(string(record), "2026-11-23T10:49:21Z kept from "+install+": dsse-watchdog-20261123T104921Z.log\n") ||
		!strings.Contains(string(record), "2026-11-23T10:49:21Z not kept: dsse-steer.log: ") {
		t.Fatalf("the record does not say what was kept and what was not:\n%s", record)
	}
}
