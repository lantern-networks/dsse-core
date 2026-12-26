package main

import (
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/hostpattern"
	"github.com/lantern-networks/dsse-core/inspectionposture"
	"github.com/lantern-networks/dsse-core/interception"
	"github.com/lantern-networks/dsse-core/knownbypass"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// Every numbered host of the built-in list is one that hostpattern knows.
func TestTheBuiltInListAndTheNumberedHostsAgree(t *testing.T) {
	found := 0
	for _, g := range inspectionposture.AuthDecryptGroups {
		for _, p := range g.Patterns {
			if !strings.HasPrefix(p, "*.") && strings.Contains(p, "*") {
				found++
				if !hostpattern.Numbered(p) {
					t.Errorf("%s: %s is not matched under any number", g.Name, p)
				}
			}
		}
	}
	if found != 5 {
		t.Fatalf("%d numbered hosts in the list", found)
	}
}

// A bypass given when the Edge starts never took a "*" inside a name for a number. An upgrade does not make it do so,
// whatever host it names: that would take the host out of inspection.
func TestAStaticBypassWithAStarInsideANameStillMatchesNothing(t *testing.T) {
	engine := edgeplane.NewNetworkExtensionLabTLSInterceptionMatchOnly([]string{"*"})
	apply := newTenantInspectionApplier(engine, inspectionposture.NewStore(), policyrule.NewStore(), assetcatalog.NewStore(),
		knownbypass.NewOverrideStore(), func() []knownbypass.Group { return nil }, []string{"*"},
		[]string{"push.clients*.google.com", " PUSH.clients*.google.com. ", "node*.example.com", "raw.example.com"})
	apply("")
	for host, inspected := range map[string]bool{"push.clients6.google.com": true, "node7.example.com": true, "raw.example.com": false} {
		if got := engine.Matches(edgeplane.NetworkExtensionRuntimeCopyTCPRoute{Host: host, Port: 443}); got != inspected {
			t.Errorf("%s inspected: %v, want %v", host, got, inspected)
		}
	}
}

// Gemini takes a file at push.clients6.google.com. Under another number the same service is still counted, and
// still inspected when only the AI services are.
func TestANumberedAIHostIsMatchedUnderAnyNumber(t *testing.T) {
	patterns := edgeplane.NormalizedNetworkExtensionLabTLSHostPatterns(inspectionposture.EffectiveInterceptHosts(
		inspectionposture.Posture{Mode: inspectionposture.ModeBypassDefault, DecryptAllowlistGroups: []string{"google_gemini"}}))
	for host, want := range map[string]bool{
		"push.clients6.google.com":  true,
		"push.clients4.google.com":  true,
		"push.clients11.google.com": true,
		"push.clientsx.google.com":  false,
		"clients4.google.com":       false,
	} {
		if got := interception.HostMatchesPatterns(host, patterns); got != want {
			t.Errorf("%s inspected: %v, want %v", host, got, want)
		}
		service, _ := aiUsageServiceFromDestination(map[string]any{"destination": host}, nil)
		if got := service != ""; got != want {
			t.Errorf("%s counted as %q, want counted %v", host, service, want)
		}
	}
}
