package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Measured 2026-11-17 on three regions: an upgrade rewrote haproxy-edge.cfg, reported the services replaced, and
// every door went on running the configuration it had started with. The door is an upstream HAProxy pinned by
// digest; `up -d` replaces a container whose image or definition changed, and the file it reads is neither.

const composeWithADoor = `services:
  dsse-edge:
    image: haproxy
    volumes:
      # the door's configuration
      - "./haproxy-edge.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro"
      - "./haproxy-resource-entrypoint.sh:/usr/local/bin/dsse-haproxy-resources:ro"
  dsse-postgres:
    image: haproxy
    volumes:
      - "./haproxy-postgres.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro"
  dsse-edge-a:
    image: ${DSSE_IMAGE}
    volumes:
      - "./start-edge.sh:/start-edge.sh:ro"
      - "./management.crt:/deployment/management.crt:ro"
volumes:
  dsse-edge:
    name: not-a-service
`

// machineWithADoor is installedMachine with the files a door, a database proxy and an Edge read.
func machineWithADoor(t *testing.T) string {
	t.Helper()
	dir := installedMachine(t, true)
	for name, body := range map[string]string{
		composeFileName():                composeWithADoor,
		"haproxy-edge.cfg":               "old door\n",
		"haproxy-resource-entrypoint.sh": "#!/bin/sh\n",
		"haproxy-postgres.cfg":           "database proxy\n",
		"start-edge.sh":                  "#!/bin/sh\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// rewritingTheDoor makes the regeneration write a door configuration that differs from the one in place.
func rewritingTheDoor(rec *recordedUpgrade) upgradeDeps {
	deps := rec.deps("")
	deps.derived = func(dir string) error {
		rec.derivedRan++
		return os.WriteFile(filepath.Join(dir, "haproxy-edge.cfg"), []byte("new door\n"), 0o600)
	}
	return deps
}

func TestUpgradeReplacesTheServiceWhoseFileItRewrote(t *testing.T) {
	dir := machineWithADoor(t)
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 18), Timeout: time.Minute}, rewritingTheDoor(rec), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if len(rec.composed) != 3 {
		t.Fatalf("compose ran %d times, want fetch, the door, everything: %q", len(rec.composed), rec.composed)
	}
	if !strings.HasSuffix(rec.composed[1], "up -d --force-recreate --no-deps dsse-edge") {
		t.Errorf("the door, and only the door, was not replaced for its rewritten file: %q", rec.composed[1])
	}
	if !strings.HasSuffix(rec.composed[2], "up -d --remove-orphans") {
		t.Errorf("the rest was not brought to this release after it: %q", rec.composed[2])
	}
}

func TestUpgradeThatRewritesNoFileAServiceReadsReplacesNothingByForce(t *testing.T) {
	dir := machineWithADoor(t)
	rec := &recordedUpgrade{}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: upgradeManifest(t, t.TempDir(), 18), Timeout: time.Minute}, rec.deps(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, call := range rec.composed {
		if strings.Contains(call, "--force-recreate") {
			t.Errorf("a service was replaced by force although no file it reads changed: %q", call)
		}
	}
}

// An upgrade that wrote the files and then failed has changed nothing more when it is run again; the copy it kept
// still says what the services were started with.
func TestAResumedUpgradeStillReplacesTheServiceWhoseFileWasRewritten(t *testing.T) {
	dir := machineWithADoor(t)
	manifest := upgradeManifest(t, t.TempDir(), 18)
	first := &recordedUpgrade{failUp: true}
	var out, errOut bytes.Buffer
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: manifest, Timeout: time.Minute}, rewritingTheDoor(first), &out, &errOut); code == 0 {
		t.Fatal("the first run was meant to fail while replacing the services")
	}
	second := &recordedUpgrade{}
	out.Reset()
	errOut.Reset()
	if code := runUpgrade(upgradeInput{Dir: dir, Manifest: manifest, Timeout: time.Minute}, rewritingTheDoor(second), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, errOut.String(), out.String())
	}
	found := false
	for _, call := range second.composed {
		found = found || strings.HasSuffix(call, "up -d --force-recreate --no-deps dsse-edge")
	}
	if !found {
		t.Errorf("the run that finished the upgrade did not replace the door: %q", second.composed)
	}
}

func TestServicesReadingRewrittenFilesReadsTheComposeFileAsItIsWritten(t *testing.T) {
	dir, kept := t.TempDir(), t.TempDir()
	write := func(base, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(base, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(dir, composeFileName(), composeWithADoor)
	for name, bodies := range map[string][2]string{
		"haproxy-edge.cfg":     {"old", "new"},
		"haproxy-postgres.cfg": {"same", "same"},
		"start-edge.sh":        {"old", "new"},
	} {
		write(kept, name, bodies[0])
		write(dir, name, bodies[1])
	}
	// New with this release: nothing was running with an older one.
	write(dir, "haproxy-resource-entrypoint.sh", "new")
	got := strings.Join(servicesReadingRewrittenFiles(dir, kept), " ")
	if got != "dsse-edge dsse-edge-a" {
		t.Errorf("services reading a rewritten file = %q, want the door and the Edge, not the database proxy and not the volume named like a service", got)
	}
}
