package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/lantern-networks/dsse-core/agentpolicy"
)

// verify_every_node_pins_the_same_update_key.go — every control plane and Edge of one deployment trusts the SAME
// update-signing key.
//
// ★★★ AN UPGRADE GAVE ONE DEPLOYMENT THREE UPDATE KEYS AND -verify PASSED (2026-12-08 lab, three Regions). The
// upgrade minted a key pair on the two machines that had been carried a public key only, and wrote the new public
// half over the deployment's. Every node came up, every check here passed, and the deployment pinned three
// different keys — until a release signed with the deployment's key was refused by the leader. What that loses:
//   - the key that authorises RUNNING CODE on every device was meant to exist in one place (the founding
//     machine's authority/, or a token), and two operating nodes had one each;
//   - a device installed with a kit from one of those nodes trusts that node's key, not the deployment's;
//   - an Edge verifies every release against its own pin before it offers it, so a node pinning another key
//     silently withholds every release from the devices it serves.
//
// ★ ASKED OF EVERY NODE, NOT READ FROM THIS ONE. Each node reads its own copy of agent-update-signing.pub, so the
// file on the machine running -verify says nothing about the others — that is exactly how the three keys passed.
// The control planes and the Edges answer for themselves (GET /admin/agent-updates names what each pins), and the
// founding machine's file is compared with them.
func verifyEveryNodePinsTheSameUpdateKey(client *http.Client, doors []string, token, localPin string) []verifyResult {
	const name = "every node trusts the same update-signing key"
	out := func(ok bool, skipped bool, format string, args ...any) []verifyResult {
		return []verifyResult{{name: name, ok: ok, skipped: skipped, note: fmt.Sprintf(format, args...)}}
	}
	asked := []string{}
	seenDoor := map[string]bool{}
	for _, d := range doors {
		if d = strings.TrimRight(strings.TrimSpace(d), "/"); d != "" && !seenDoor[d] {
			seenDoor[d] = true
			asked = append(asked, d)
		}
	}
	if len(asked) == 0 {
		return out(false, true, "no control plane or Edge was named, so no node could be asked what it trusts")
	}

	pins := map[string]string{} // door -> its pinned set, joined
	for _, door := range asked {
		code, body, err := get(client, door+"/admin/agent-updates", token)
		if err != nil || code != http.StatusOK {
			return out(false, false, "%s did not answer (%d %v) — a node that cannot be asked what it trusts cannot be "+
				"shown to trust the deployment's key", door, code, err)
		}
		var payload struct {
			Pinned *[]string `json:"pinned_update_keys"`
		}
		if json.Unmarshal(body, &payload) != nil {
			return out(false, false, "%s answered something this check cannot read", door)
		}
		if payload.Pinned == nil {
			return out(false, false, "%s does not say which update-signing key it trusts — it runs a release older "+
				"than this check. Upgrade it and run -verify again", door)
		}
		pins[door] = joinPins(*payload.Pinned)
	}

	local := joinPins([]string{localPin})
	// ★ A VALUE THE VERIFIER CANNOT USE IS NOT A KEY, however many nodes agree on it (fourteenth review, R14-7).
	// The update signature verifier drops such an entry without a word (agentpolicy.AcceptedPublicKeyHex is its
	// rule), so nodes that all pin one pin nothing a release can be checked against.
	bad := []string{}
	for _, src := range append([][2]string{{"this machine's " + agentUpdateSigningPublicFile, local}}, pinSources(asked, pins)...) {
		for _, k := range strings.Split(src[1], ",") {
			if k != "" && !agentpolicy.AcceptedPublicKeyHex(k) {
				bad = append(bad, fmt.Sprintf("%s pins %q", src[0], k))
			}
		}
	}
	if len(bad) > 0 {
		return out(false, false, "a pinned update-signing key is not a key the update signature verifier accepts "+
			"(a hex Ed25519 or ECDSA-P256 public key): %s. The verifier drops such a value, so a release can never be "+
			"checked against it. Put the deployment's public key back on every node and restart the control plane "+
			"and Edge there", strings.Join(bad, "; "))
	}
	groups := map[string][]string{}
	for _, door := range asked {
		groups[pins[door]] = append(groups[pins[door]], door)
	}
	if len(groups) > 1 || pins[asked[0]] != local {
		parts := []string{"this machine's " + agentUpdateSigningPublicFile + " pins " + describePins(local)}
		keys := make([]string, 0, len(groups))
		for k := range groups {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s pin %s", strings.Join(groups[k], ", "), describePins(k)))
		}
		return out(false, false, "the nodes of this deployment trust different update-signing keys: %s. A release "+
			"signed with one key is refused, or withheld from devices, by every node that pins another; a device "+
			"installed from a kit made on such a node trusts that node's key; and a private key that authorises "+
			"running code may sit on an operating node. Put the deployment's public key back on every node, move any "+
			"private update key off the operating nodes, and restart the control plane and Edge there",
			strings.Join(parts, "; "))
	}
	if local == "" {
		return out(false, false, "no node trusts any update-signing key, so no release can ever reach a device")
	}
	return out(true, false, "%d node(s) were asked and every one trusts %s, the key in this machine's %s",
		len(asked), describePins(local), agentUpdateSigningPublicFile)
}

// pinSources pairs each asked node with the pinned set it answered, in the order asked.
func pinSources(asked []string, pins map[string]string) [][2]string {
	out := make([][2]string, 0, len(asked))
	for _, door := range asked {
		out = append(out, [2]string{door, pins[door]})
	}
	return out
}

// joinPins normalises a set of pinned keys into one comparable string.
func joinPins(keys []string) string {
	norm := []string{}
	seen := map[string]bool{}
	for _, k := range keys {
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "" && !seen[k] {
			seen[k] = true
			norm = append(norm, k)
		}
	}
	sort.Strings(norm)
	return strings.Join(norm, ",")
}

// describePins names a pinned set by the first 16 hex of each key — enough to tell two keys apart in a report.
func describePins(joined string) string {
	if joined == "" {
		return "no key"
	}
	short := []string{}
	for _, k := range strings.Split(joined, ",") {
		if len(k) > 16 {
			k = k[:16] + "…"
		}
		short = append(short, k)
	}
	return strings.Join(short, " + ")
}
