package main

import "fmt"

// ★★★ EVERY SERVICE THE DOOR NAMES KEEPS ITS ADDRESS (0.4.3 acceptance, 2026-11-15). The door resolves the
// services behind it by name and keeps the last address it resolved. A service recreated by an upgrade took a
// new address from the network's range, and the address the door still held for the Edge was given to the
// Console, recreated at the same moment: for a few seconds devices' connections reached the Console, whose
// certificate they refused, and the door's check — which does not verify whom it reached — counted the Console
// as a healthy Edge. Measured: 60 connections on one upgrade, 100 on each of two in another.
//
// So each service the door names has an address this file decides, outside the range the network hands out
// (DSSE_SUBNET_RANGE is x.x.1.0/24; these are x.x.0.20 to .23, beside the door's own .5 and clear of the region
// address .10 the Edges' certificates carry, composeRegionAddress). A recreated service comes back
// on the same address, and an address the door holds for one service is never another's.
var fixedServiceAddressSuffixes = []struct {
	key    string
	suffix int
}{
	{"DSSE_EDGE_A_ADDRESS", 20},
	{"DSSE_CONSOLE_ADDRESS", 21},
	{"DSSE_CP_A_ADDRESS", 22},
	{"DSSE_CP_UNAVAILABLE_ADDRESS", 23},
}

// fixedServiceAddresses is, for the region whose subnet is 10.<octet>.0.0/16, the address of each service its door
// names.
func fixedServiceAddresses(octet int) map[string]string {
	out := make(map[string]string, len(fixedServiceAddressSuffixes))
	for _, s := range fixedServiceAddressSuffixes {
		out[s.key] = fmt.Sprintf("10.%d.0.%d", octet, s.suffix)
	}
	return out
}
