package main

import "testing"

// ★ COPILOT ANSWERED AND THE REPORT SAID 0 B (2026-12-14 and 12-15, the labs). The consumer Copilot now talks
// to copilot.com: on 12-15 a question from Chrome made 16 requests to copilot.com and 1 to
// copilot.microsoft.com, the only name the AI catalog knew. The report counted one access and no bytes.
func TestCopilotsOwnDomainIsCountedAsCopilot(t *testing.T) {
	for _, host := range []string{"copilot.com", "www.copilot.com", "copilot.microsoft.com"} {
		_, name := aiUsageServiceFromDestination(map[string]any{"tenant_id": "t1", "destination": host}, nil)
		if name != "Microsoft Copilot" {
			t.Errorf("%s is reported as %q, want Microsoft Copilot", host, name)
		}
	}
	if _, name := aiUsageServiceFromDestination(map[string]any{"tenant_id": "t1", "destination": "notcopilot.com"}, nil); name != "" {
		t.Errorf("notcopilot.com is reported as %q, want no AI service", name)
	}
}
