package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// dsse-install -backup and -restore ask an image's control plane binary whether it closes what a restored
// database brings back, by this exact name (restore_aware_control_plane.go in dsse-install), and the binary closes it before it
// serves (main.go calls the first stage before any store reads the database).
func TestTheBinarySaysItClosesARestoredDatabase(t *testing.T) {
	if !slices.Contains(binaryCapabilities, "closes-a-restored-database") {
		t.Fatalf("capabilities %v", binaryCapabilities)
	}
	installer, err := os.ReadFile("../dsse-install/restore_aware_control_plane.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(installer), `capabilityClosesARestoredDatabase = "closes-a-restored-database"`) {
		t.Fatal("the installer asks under another name")
	}
	main, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(main), "finishFirstStageOfRestores(restoreCtx, cpStateBlobDB, time.Now())") {
		t.Fatal("the binary says it closes a restored database but no longer does")
	}
}
