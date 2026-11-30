package main

import (
	"os"
	"strings"
	"testing"
)

// The tray is a mirror of the service's state, not a switch. A "quit" item reads as "turn DSSE off" to a person
// who cannot turn it off, so the menu offers none. Read from the source so the check runs on every platform the
// repository is tested on, not only Windows.
func TestTheTrayMenuOffersNoWayToQuit(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"(Quit)", "idQuit"} {
		if strings.Contains(string(src), s) {
			t.Errorf("the tray menu still offers a way to quit (%q is in main.go)", s)
		}
	}
	if !strings.Contains(string(src), "(Show status)") {
		t.Error("the status item is gone too; the check above would pass on an empty menu")
	}
}
