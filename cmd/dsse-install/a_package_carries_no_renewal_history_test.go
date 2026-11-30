package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 0.5.0 candidate acceptance: a package made after the minting machine renewed its certificates carried
// certificates-before-renewal/ with what was in it — the minting machine's own earlier certificates. The record of
// what was issued for the receiving machine took them as that machine's, and the next renewal signed the minting
// machine's keys a second time, under the other machine's name (the lab's look handed in 27 certificates before the
// package and 55 after). The directory travels, empty: the receiving machine's renewal service mounts it.
func TestAPackageMadeAfterARenewalCarriesNoRenewalHistory(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	plan := installFromPlan(t, "../../docs/plans/three-regions.json", source)
	founding := plan.foundingRegion().controlPlane().Name
	var other string
	for _, name := range plan.MachineNames() {
		if name != founding {
			other = name
			break
		}
	}
	now := time.Now().UTC().Add(time.Minute)
	if _, _, _, err := renewWhatThisMachineSigns(source, now, true, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	history, _ := os.ReadDir(filepath.Join(source, certificatesBeforeRenewalDir))
	if len(history) == 0 {
		t.Fatal("the renewal kept nothing it replaced; there is no history for the package to leave behind")
	}

	archive := filepath.Join(t.TempDir(), "machine.tar.gz")
	if err := carryPlanMachine(plan, source, archive, other); err != nil {
		t.Fatal(err)
	}
	var dirCarried bool
	var underIt []string
	for _, name := range tarNames(t, archive) {
		switch {
		case name == certificatesBeforeRenewalDir+"/":
			dirCarried = true
		case strings.HasPrefix(name, certificatesBeforeRenewalDir+"/"):
			underIt = append(underIt, name)
		}
	}
	if !dirCarried {
		t.Fatalf("the package has no %s/ for the receiving machine's renewal service to mount", certificatesBeforeRenewalDir)
	}
	if len(underIt) > 0 {
		t.Fatalf("the package carries the minting machine's renewal history: %v", underIt)
	}
	var recorded []string
	_ = filepath.WalkDir(filepath.Join(source, authorityDirName, issuedLedgerDirName, other), func(path string, d os.DirEntry, err error) error {
		if err == nil && strings.Contains(filepath.ToSlash(path), "/"+certificatesBeforeRenewalDir+"/") {
			recorded = append(recorded, path)
		}
		return nil
	})
	if len(recorded) > 0 {
		t.Fatalf("the record of what was issued for %s holds the minting machine's history: %v", other, recorded)
	}
}

func tarNames(t *testing.T, archive string) []string {
	t.Helper()
	f, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, hdr.Name)
	}
}
