package main

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// A device on a hosts file resolves nothing it was not given. Every certificate of a deployment that publishes its
// own revocation lists names where they are, and a client that requires an online answer — Windows — refuses the
// first certificate it is shown when that name does not resolve. -print-names listed the name; the hosts lines
// -client-hosts writes did not carry it.
func TestTheHostsLinesCarryTheNameTheRevocationListsAreReadFrom(t *testing.T) {
	for _, file := range []string{"one-region-three-independent-entries.json", "three-regions-multi-edge.json", "one-region-multi-edge.json"} {
		p, err := LoadPlan("../../docs/plans/" + file)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if strings.TrimSpace(p.DeploymentCRLHTTPListen) == "" || len(p.DeploymentCRLOrigins) == 0 {
			t.Fatalf("%s: the shipped plan no longer publishes its own revocation lists, so this test proves nothing", file)
		}
		u, err := url.Parse(p.DeploymentCRLOrigins[0])
		if err != nil {
			t.Fatal(err)
		}
		name := strings.ToLower(u.Hostname())

		// One public address per machine that takes one, the founding machine's known.
		ips, i := map[string]string{}, 0
		for _, r := range p.Regions {
			for _, m := range r.Machines {
				if p.dedicatedMultiEdge() && m.Name != r.controlPlane().Name {
					continue
				}
				i++
				ips[m.Name] = fmt.Sprintf("203.0.113.%d", 10+i)
			}
		}
		founding := ips[p.foundingRegion().controlPlane().Name]
		entry := ips[p.sharedEntryMachine().Name]
		hosts, err := p.RenderClientHostsWithNodeIPs(entry, ips, nil)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if !strings.Contains(hosts, "\n"+founding+" "+name+"\n") {
			t.Fatalf("%s: the hosts lines do not put %s on the founding machine (%s):\n%s", file, name, founding, hosts)
		}
		// And the report of names says the same machine, so the two cannot send a reader to different places.
		if at := p.clientHostsAddresses()[name]; at == "" {
			t.Fatalf("%s: the address table behind -print-names does not carry %s", file, name)
		}
	}
}

// A list published somewhere else is the operator's DNS: the hosts lines do not invent an address for it.
func TestAListPublishedElsewhereIsNotGivenAnAddress(t *testing.T) {
	p, err := LoadPlan("../../docs/plans/three-regions-multi-edge.json")
	if err != nil {
		t.Fatal(err)
	}
	p.DeploymentCRLHTTPListen = ""
	if names := p.deploymentCRLHostNames(); len(names) != 0 {
		t.Fatalf("names given for lists this deployment does not answer: %v", names)
	}
}
