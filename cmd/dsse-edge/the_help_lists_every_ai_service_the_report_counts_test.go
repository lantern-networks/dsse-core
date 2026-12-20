package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The AI service usage help lists the services the report counts and the addresses counted under each. On
// 2026-12-15 it listed four services while the report counted fifteen, and an address the product had just
// learned was missing from it. Both help pages are read against the catalog the report uses.
func TestTheHelpListsEveryAIServiceTheReportCounts(t *testing.T) {
	for _, page := range []struct{ path, sep string }{
		{filepath.Join("..", "..", "docs", "help", "ai-service-usage.md"), ", "},
		{filepath.Join("..", "..", "docs", "help", "ja", "ai-service-usage.md"), "、"},
	} {
		raw, err := os.ReadFile(page.path)
		if err != nil {
			t.Fatal(err)
		}
		listed := map[string]string{}
		for _, line := range strings.Split(string(raw), "\n") {
			cells := strings.Split(line, "|")
			if len(cells) != 4 || !strings.Contains(cells[2], "`") {
				continue
			}
			listed[strings.TrimSpace(cells[1])] = strings.TrimSpace(cells[2])
		}
		if len(listed) != len(aiUsageDestinationCatalog) {
			t.Errorf("%s lists %d AI services; the report counts %d", page.path, len(listed), len(aiUsageDestinationCatalog))
		}
		for _, entry := range aiUsageDestinationCatalog {
			quoted := make([]string, 0, len(entry.DomainPatterns))
			for _, p := range entry.DomainPatterns {
				quoted = append(quoted, "`"+p+"`")
			}
			if got, want := listed[entry.Name], strings.Join(quoted, page.sep); got != want {
				t.Errorf("%s, %s: the help lists %q; the report counts %q", page.path, entry.Name, got, want)
			}
		}
	}
}
