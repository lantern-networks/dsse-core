package main

import "testing"

// 0.5.0 integration walk: the Mac reported "region-a" and the Windows machine "agents.region-a.int.lab050.test" for
// the same region, and the devices list showed both. The report is named by region where the region map names it.
func TestTheActiveRegionIsNamedOneWayWhicheverAgentReportsIt(t *testing.T) {
	catalog, err := parseRegionEndpoints("region-a=https://agents.region-a.int.lab050.test;" +
		"region-b=https://agents.region-b.int.lab050.test;region-b=https://agents-2.region-b.int.lab050.test:8443;" +
		"region-c=https://agents.region-c.int.lab050.test")
	if err != nil {
		t.Fatal(err)
	}
	for reported, want := range map[string]string{
		"region-a":                                 "region-a", // the macOS agent
		"REGION-A":                                 "region-a",
		"agents.region-a.int.lab050.test":          "region-a", // the Windows agent
		"agents.region-a.int.lab050.test:443":      "region-a",
		"https://agents.region-c.int.lab050.test/": "region-c",
		"agents-2.region-b.int.lab050.test":        "region-b",  // a second door of a region
		"bootstrap":                                "bootstrap", // the macOS seed before its first signed list
		"agents.somewhere-else.example.test":       "agents.somewhere-else.example.test",
		"":                                         "",
	} {
		if got := activeRegionName(catalog, reported); got != want {
			t.Errorf("activeRegionName(%q) = %q, want %q", reported, got, want)
		}
	}
	if got := activeRegionName(nil, "agents.region-a.int.lab050.test"); got != "agents.region-a.int.lab050.test" {
		t.Errorf("with no region map the report is kept as reported, got %q", got)
	}
}
