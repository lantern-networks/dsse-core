package updateplatform

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A Mac whose configuration names no update_publisher_team_id used to install on the strength of the manifest
// signature alone. It now refuses (0.5.2, decision C15), before either tool is asked, and says why and what to do.
func TestAMacThatNamesNoPublisherInstallsNothing(t *testing.T) {
	calls := 0
	note, err := verifyPublisherWithTool("test.pkg", PublisherRequirement{}, func(string, ...string) (string, error) {
		calls++
		return realPkgutil, nil
	})
	if err == nil || note != "" {
		t.Fatalf("a device that names no publisher accepted a package: note=%q", note)
	}
	if !errors.Is(err, ErrPublisherNotNamed) {
		t.Fatalf("the refusal is not the no-publisher refusal: %v", err)
	}
	for _, want := range []string{"update_publisher_team_id", "Reinstall"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not say %q: %v", want, err)
		}
	}
	if calls != 0 {
		t.Fatalf("the tools were asked (%d) about a package this device will not install anyway", calls)
	}

	// The configuration says which state it is in: no publisher, a publisher, or unreadable (refused elsewhere).
	dir := t.TempDir()
	path := filepath.Join(dir, "agent_config.json")
	if err := os.WriteFile(path, []byte(`{"edge_url":"https://edge.example.invalid"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !PublisherNotNamed(path) {
		t.Fatal("a configuration without update_publisher_team_id was not recognised as naming no publisher")
	}
	if _, err := VerifyPublisherFromConfig(path, "test.pkg"); !errors.Is(err, ErrPublisherNotNamed) {
		t.Fatalf("installing from a configuration that names no publisher was not refused: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"update_publisher_team_id":"`+realTeam+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if PublisherNotNamed(path) {
		t.Fatal("a configuration that names the publisher was taken for one that does not")
	}
	if PublisherNotNamed(filepath.Join(dir, "absent.json")) {
		t.Fatal("an unreadable configuration was taken for one that names no publisher")
	}
}
