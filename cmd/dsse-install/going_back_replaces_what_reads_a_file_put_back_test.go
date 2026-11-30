package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Found in review. The upgrade replaces a service whose generated file changed; the command it prints for
// going back copied the previous file over it and ran a plain `up -d`, which replaces nothing whose image and
// definition are the same — so the door went on running this release's configuration.
func TestGoingBackReplacesTheServicesThatReadAFilePutBack(t *testing.T) {
	dir, keep := t.TempDir(), t.TempDir()
	compose := "services:\n  frontdoor:\n    image: haproxy@sha256:aaaa\n    volumes:\n      - \"./haproxy-edge.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro\"\n" +
		"  dsse-edge-a:\n    image: edge@sha256:bbbb\n  added-by-this-release:\n    image: x@sha256:cccc\n    volumes:\n      - \"./haproxy-edge.cfg:/etc/x.cfg:ro\"\n"
	keptCompose := strings.Replace(compose, "  added-by-this-release:\n    image: x@sha256:cccc\n    volumes:\n      - \"./haproxy-edge.cfg:/etc/x.cfg:ro\"\n", "", 1)
	for name, body := range map[string][2]string{
		composeFileName():  {compose, keptCompose},
		"haproxy-edge.cfg": {"default-server inter 2s\n", "default-server inter 5s\n"},
		"deployment.env":   {"A=1\n", "A=1\n"},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body[0]), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(keep, name), []byte(body[1]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := goBackCommand(dir, keep, "dsse")
	want := "docker compose -p dsse --env-file deployment.env up -d --force-recreate --no-deps frontdoor && docker compose -p dsse --env-file deployment.env up -d"
	if !strings.HasSuffix(got, want) {
		t.Fatalf("the command for going back is\n  %s\nwant it to end\n  %s", got, want)
	}
	if strings.Contains(got, "added-by-this-release") {
		t.Fatal("the command names a service the kept release does not define")
	}
	if !strings.HasPrefix(got, "cp -p "+keep+"/* "+dir+"/ && cd "+dir+" && ") {
		t.Fatalf("the files are not put back before anything is started: %s", got)
	}

	// With no generated file different, the command is the one it always was.
	if err := os.WriteFile(filepath.Join(keep, "haproxy-edge.cfg"), []byte("default-server inter 2s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := goBackCommand(dir, keep, "dsse"); strings.Contains(got, "force-recreate") {
		t.Fatalf("nothing was rewritten and the command replaces services: %s", got)
	}
}
