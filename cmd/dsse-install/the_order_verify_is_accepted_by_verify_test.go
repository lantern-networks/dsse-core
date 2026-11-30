package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Found on the 0.5.0 candidate's one-region-three-nodes lab: -up stopped at its own last step, because the -verify
// command the order wrote gave the region's agents name at each of its three machines' addresses, and -verify
// refuses one name given two ways to reach it. For every published plan, the doors the order's -verify names are
// accepted by -verify's own check.
func TestTheOrdersVerifyIsAcceptedByVerify(t *testing.T) {
	plans, _ := filepath.Glob("../../docs/plans/*.json")
	if len(plans) == 0 {
		t.Fatal("no published plans")
	}
	for _, path := range plans {
		p, err := LoadPlan(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		founding := p.foundingRegion()
		cp := "https://" + p.PlaneNamesFor(founding.ID)["admin"]
		console := "https://" + p.PlaneNamesFor(founding.ID)["console"]
		if err := doorNamesThatAreAmbiguous(cp, strings.Join(p.verifyControlPlanes(), ","), strings.Join(p.verifyEdgeAdmins(), ","),
			strings.Join(p.verifyEdges(), ","), console); err != nil {
			t.Fatalf("%s: the order's -verify is refused by -verify: %v", filepath.Base(path), err)
		}
	}
}
