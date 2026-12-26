package main

import "testing"

// A rule saves a built-in destination by its ID. These are the hosts the IDs named in 0.5.3 for the services whose
// lists have grown since; after an update a saved rule must still mean the same host.
func TestABuiltInDestinationKeepsItsID(t *testing.T) {
	endpoints, _ := builtInCatalogAssets()
	hosts := map[string]string{}
	for _, e := range endpoints {
		hosts[e.ID] = e.Address
	}
	for id, host := range map[string]string{
		"bi-ep-openai-0":            "chatgpt.com",
		"bi-ep-openai-1":            "chat.openai.com",
		"bi-ep-openai-2":            "api.openai.com",
		"bi-ep-openai-3":            "platform.openai.com",
		"bi-ep-anthropic-0":         "claude.ai",
		"bi-ep-anthropic-1":         "*.claude.ai",
		"bi-ep-anthropic-4":         "anthropic.com",
		"bi-ep-anthropic-5":         "*.anthropic.com",
		"bi-ep-google_gemini-0":     "gemini.google.com",
		"bi-ep-google_gemini-1":     "aistudio.google.com",
		"bi-ep-google_gemini-2":     "generativelanguage.googleapis.com",
		"bi-ep-microsoft_copilot-0": "copilot.microsoft.com",
		"bi-ep-microsoft_copilot-1": "*.copilot.microsoft.com",
		"bi-ep-microsoft_copilot-2": "copilot.com",
		"bi-ep-microsoft_copilot-3": "*.copilot.com",
		"bi-ep-mistral-0":           "chat.mistral.ai",
		"bi-ep-mistral-1":           "*.mistral.ai",
		"bi-ep-xai_grok-0":          "grok.com",
		"bi-ep-xai_grok-1":          "*.grok.com",
		"bi-ep-xai_grok-2":          "x.ai",
		"bi-ep-xai_grok-3":          "api.x.ai",
	} {
		if hosts[id] != host {
			t.Errorf("%s names %q, want %q", id, hosts[id], host)
		}
	}
}
