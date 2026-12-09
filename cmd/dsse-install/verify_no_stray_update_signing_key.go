package main

import (
	"fmt"
	"strings"
)

// verify_no_stray_update_signing_key.go — this machine holds no private update-signing key but the deployment's.
//
// ★ THIS MACHINE ONLY, AND IT SAYS SO (fourteenth review, R14-7). The question is about files, and no node answers
// for its files over the network: the pin comparison in verify_every_node_pins_the_same_update_key.go asks each
// node what it TRUSTS, which a leftover private key does not change. So -verify reads the machine it runs on, and
// the others are covered where they run: each machine's own -upgrade, and a region joining, refuse to go on while
// one holds such a key (updateSigningKeyRepairBlocker, regionInstall).
func verifyNoStrayUpdateSigningKey(dir string) []verifyResult {
	const name = "this machine holds no update-signing key but the deployment's"
	stray, unchecked := updateSigningKeyFindings(dir)
	if len(stray) > 0 {
		return []verifyResult{{name: name, note: fmt.Sprintf("%s. That key authorises running code on devices: one "+
			"installed from a kit that trusted its public half can be sent code it signs. Move it off this machine "+
			"and make sure no device was installed from a kit naming its public half",
			strings.Join(stray, "; "))}}
	}
	// Not knowing is not a pass (fifteenth review, R14-7): a place that could not be read may hold the key.
	if len(unchecked) > 0 {
		return []verifyResult{{name: name, note: "could not look where such a key would be, so this machine is not " +
			"known to hold none: " + strings.Join(unchecked, "; ") + ". Run -verify as the user the installer runs as"}}
	}
	return []verifyResult{{ok: true, name: name, note: "only this machine's files were read — -verify cannot see " +
		"the others'; each machine's own -upgrade, and a region joining, refuse to go on while one holds a key " +
		"that is not the deployment's"}}
}
