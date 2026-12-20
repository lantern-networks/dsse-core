package main

import (
	"os"
	"regexp"
	"testing"
)

// A device enrolled with a token that names no group must not land in a group the organization never created
// (2026-12-14: every such device showed "default" on a tenant with no device groups).
func TestADeviceEnrolledWithoutAGroupHasNone(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`flag\.String\("enroll-default-group", "([^"]*)"`).FindSubmatch(src)
	if m == nil {
		t.Fatal("the enroll-default-group flag is no longer declared in main.go; move this test with it")
	}
	if got := string(m[1]); got != "" {
		t.Fatalf("a device enrolled without a group is placed in %q by default; it should have no group", got)
	}
}
