//go:build windows

package main

import (
	"os"
	"regexp"
	"testing"
	"time"
)

// The courier carries a package of tens of megabytes. transportHTTPClient limits the WHOLE request, body
// included, to 10 seconds, which cut every download off on a link slower than about 30 Mbit/s (measured
// 2026-12-08: "context deadline exceeded ... while reading body", ten seconds in, every pass). The courier must
// use a client whose only bound is its own 30-minute context.
func TestTheArtifactCourierIsNotCutOffAfterTenSeconds(t *testing.T) {
	if c := transportStreamingClient(transportConfig{}); c.Timeout != 0 || c.Transport == nil {
		t.Fatalf("streaming client: Timeout=%v Transport=%v, want no total limit over the (T) transport", c.Timeout, c.Transport)
	}
	// The documents keep theirs.
	if c := transportHTTPClient(transportConfig{}); c.Timeout != 10*time.Second {
		t.Fatalf("transportHTTPClient Timeout=%v, want 10s unchanged", c.Timeout)
	}
	b, err := os.ReadFile("main_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`artifacts := &artifactCourier\{\s*client:\s*transportStreamingClient\(transport\),`).Match(b) {
		t.Fatal("the update-artifact courier must be built with transportStreamingClient")
	}
	if artifactStageTimeout <= 0 {
		t.Fatal("the courier's own context must still bound the download")
	}
}
