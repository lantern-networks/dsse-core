package main

import (
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/hotstore"
)

// AI service usage names the person assigned to a device's OS account, and keeps the OS account beside it.
func TestAIUsageNamesTheAssignedPerson(t *testing.T) {
	rows := []map[string]any{
		{"tenant_id": "aoba", "destination": "claude.ai", "device_id": "win-1", "user_id": `WIN-1\alice`, "subject_user_id": "alice-subject", "timestamp": "2026-12-14T03:41:37Z"},
		{"tenant_id": "aoba", "destination": "chatgpt.com", "device_id": "mac-1", "user_id": "bob-subject", "subject_user_id": "bob-subject", "timestamp": "2026-12-14T03:42:00Z"},
	}
	r := buildAIUsageReport(accessRowsForTenant(rows, "aoba"), nil, "2026-12-14T04:00:00Z")
	found := map[string]aiUsageActivityEntry{}
	for _, a := range r.ByActivity {
		found[a.Device] = a
	}
	if a := found["win-1"]; a.CorporateUser != "alice-subject" || a.OSAccount != `WIN-1\alice` {
		t.Fatalf("steered row: corporate user %q, OS account %q; want the assigned person and the OS account", a.CorporateUser, a.OSAccount)
	}
	if a := found["mac-1"]; a.CorporateUser != "bob-subject" || a.OSAccount != "" {
		t.Fatalf("signed-in row: corporate user %q, OS account %q; want the person and no separate OS account", a.CorporateUser, a.OSAccount)
	}
}

// Two sources' people with one subject are two people (0.5.2, parked item A8): the report keeps their rows apart and
// names each one's source, whether it is built from rows or from a store's grouping.
func TestAIUsageNamesThePersonsSource(t *testing.T) {
	row := func(source, at string) map[string]any {
		return map[string]any{"tenant_id": "aoba", "destination": "claude.ai", "device_id": "win-1", "user_id": "kim", "subject_user_id": "kim", "timestamp": at,
			"metadata": map[string]any{"person_source": source}}
	}
	rows := []map[string]any{row("corp", "2026-12-14T03:41:37Z"), row("partner", "2026-12-14T03:42:00Z"), row("", "2026-12-14T03:43:00Z")}
	check := func(t *testing.T, name string, r aiUsageReport) {
		t.Helper()
		var sources []string
		for _, a := range r.ByActivity {
			if a.CorporateUser != "kim" {
				t.Fatalf("%s: activity names %q", name, a.CorporateUser)
			}
			sources = append(sources, a.CorporateUserSource)
		}
		if len(sources) != 3 || sources[0] != "" || sources[1] != "corp" || sources[2] != "partner" {
			t.Fatalf("%s: activity sources = %q, want one row each for no source, corp and partner", name, sources)
		}
		var identities []string
		for _, u := range r.ByIdentity {
			if u.Identity != "kim" {
				t.Fatalf("%s: identity %q", name, u.Identity)
			}
			identities = append(identities, u.CorporateUserSource)
		}
		if len(identities) != 3 || identities[0] != "" || identities[1] != "corp" || identities[2] != "partner" {
			t.Fatalf("%s: identity sources = %q", name, identities)
		}
	}
	scoped := accessRowsForTenant(rows, "aoba")
	t.Run("rows", func(t *testing.T) { check(t, "rows", buildAIUsageReport(scoped, nil, "2026-12-14T04:00:00Z")) })
	var groups []hotstore.FieldGroup
	for _, r := range scoped {
		fields := map[string]string{}
		for _, spec := range aiUsageGroupFields {
			for _, path := range spec.Paths {
				if v := stringFromRow(r, path); v != "" {
					fields[spec.Name] = v
				} else if md, ok := r["metadata"].(map[string]any); ok && strings.HasPrefix(path, "metadata.") {
					if v := stringFromRow(md, strings.TrimPrefix(path, "metadata.")); v != "" {
						fields[spec.Name] = v
					}
				}
			}
		}
		groups = append(groups, hotstore.FieldGroup{Fields: fields, Rows: 1})
	}
	t.Run("store grouping", func(t *testing.T) {
		check(t, "store grouping", buildAIUsageReportFromInputs(aiUsageInputsFromGroups(groups), nil, "2026-12-14T04:00:00Z"))
	})
}
