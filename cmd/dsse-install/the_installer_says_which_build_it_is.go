package main

// the_installer_says_which_build_it_is.go — `dsse-install -version`.
//
// A release builds this binary with the same stamp as every other binary of the release (scripts/build_stamp.sh,
// used by scripts/build_installer_release.sh and deploy/Dockerfile), and that stamp has always included
// -X main.buildVersion and -X main.buildCommit. This package had no such variables, so the linker dropped the
// values without a word, and "-version" was an undefined flag: the installer an operator runs first could not
// say which release or source commit it was.
//
// The names, the defaults and the line printed follow dsse-edge (cmd/dsse-edge/version.go). The defaults are what
// an unstamped (plain `go build`) binary reports, and they say so rather than claiming a version.

import (
	"fmt"
	"runtime"
)

var (
	buildVersion = "0.0.0-dev"
	buildCommit  = "unknown"
	buildDate    = "unknown"
)

// buildDirty is "true" when the release build's working tree had uncommitted changes: such a binary is not
// reproducible from any commit, which is the point of stamping, so it is reported loudly.
var buildDirty = "unknown"

// versionString is the one line -version prints.
func versionString() string {
	s := fmt.Sprintf("dsse-install %s (commit %s, built %s, %s/%s, %s)",
		buildVersion, buildCommit, buildDate, runtime.GOOS, runtime.GOARCH, runtime.Version())
	if buildDirty == "true" {
		s += " [DIRTY WORKING TREE — not reproducible from a commit]"
	}
	return s
}
