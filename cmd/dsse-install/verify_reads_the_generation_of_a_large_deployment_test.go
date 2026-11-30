package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Measured 2026-11-17: a deployment with seventeen thousand destinations has a 3.8 MB bundle, the reader stopped
// at one mebibyte, and -verify reported that the control plane "would not tell this credential which generation it
// is publishing".

func bundleOfSize(t *testing.T, generation uint64, padding int) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"generation": generation, "epoch": "e1", "padding": strings.Repeat("x", padding)})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(map[string]string{"payload_b64": base64.StdEncoding.EncodeToString(payload)})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func TestTheGenerationIsReadFromTheFleetViewNotFromTheWholeBundle(t *testing.T) {
	bundleAsked := 0
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/fleet/config-status":
			_, _ = w.Write([]byte(`{"control_plane_generation": 17255, "control_plane_epoch": "e9", "edges": []}`))
		case "/admin/config-bundle":
			bundleAsked++
			_, _ = w.Write(bundleOfSize(t, 1, 10))
		default:
			http.NotFound(w, r)
		}
	}))
	defer cp.Close()
	generation, epoch, ok := controlPlaneGeneration(cp.Client(), cp.URL, "", "named-token", true)
	if !ok || generation != 17255 || epoch != "e9" {
		t.Fatalf("generation %d epoch %q ok %v, want what the fleet view states", generation, epoch, ok)
	}
	if bundleAsked != 0 {
		t.Errorf("the whole bundle was fetched %d time(s) for one number", bundleAsked)
	}
}

// A control plane whose fleet view does not state the number is asked for the bundle, and a bundle larger than a
// mebibyte is read to its end.
func TestABundleLargerThanAMebibyteStillTellsItsGeneration(t *testing.T) {
	big := bundleOfSize(t, 4242, 3<<20)
	if len(big) < 3<<20 {
		t.Fatalf("the test bundle is only %d bytes", len(big))
	}
	for name, status := range map[string]string{
		"no fleet view":                   "",
		"a fleet view without the number": `{"edges": []}`,
	} {
		t.Run(name, func(t *testing.T) {
			cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/admin/fleet/config-status" && status != "":
					_, _ = w.Write([]byte(status))
				case r.URL.Path == "/admin/config-bundle":
					_, _ = w.Write(big)
				default:
					http.NotFound(w, r)
				}
			}))
			defer cp.Close()
			generation, epoch, ok := controlPlaneGeneration(cp.Client(), cp.URL, "", "named-token", true)
			if !ok || generation != 4242 || epoch != "e1" {
				t.Fatalf("generation %d epoch %q ok %v, want 4242 from a %d-byte bundle", generation, epoch, ok, len(big))
			}
		})
	}
}
