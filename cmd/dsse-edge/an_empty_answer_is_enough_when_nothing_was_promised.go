package main

import (
	"encoding/json"
	"log"
	"os"
	"strings"
	"time"
)

// an_empty_answer_is_enough_when_nothing_was_promised.go — how long an Edge that is starting waits for its
// organizations' transport material.
//
// ★★★ AN EDGE WAITED A MINUTE FOR AN ANSWER THAT WAS ALREADY RIGHT (2026-11-16, measured on three Regions).
// On a cold start an Edge asks the control plane on its machine for each organization's transport material,
// and waits for a NON-EMPTY answer for up to 60 seconds: a control plane restarted at the same moment answers
// empty while it is still assembling, and an Edge that took that as the answer was refused by the fleet guard
// for names the fleet had promised devices (2026-09-02). In a deployment whose organizations have no transport
// authority of their own the empty answer is the true one, and every Edge restart waited the whole minute
// before serving. Upgrading one machine of three Regions, its Region's entrance answered nothing for 69
// seconds, against the 30 seconds an upgrade is allowed to interrupt.
//
// ★ SO THE WAIT IS FOR WHAT WAS PROMISED. The only thing that per-organization material lets this node keep is
// an organization's transport name in the announcement devices hold, and this node remembers the announcement
// it last served. When that names no organization, an empty answer cannot make the fleet guard refuse, and it
// is taken at once. When it names one, or this node has no record yet, the wait is as before.

// transportMaterialPromiseState says what this node's remembered announcement promised devices.
type transportMaterialPromiseState struct {
	known    bool     // false: no record to read (a node starting for the first time, or a shared store)
	promised []string // the organizations' names the announcement promises
}

// rememberedTransportNamePromises reads the announcement this node last served from its own transport trust
// store. Only a file is read here: a control plane keeps the store in the shared database and does not ask
// itself for material.
func rememberedTransportNamePromises(storePath string) transportMaterialPromiseState {
	path := strings.TrimSpace(storePath)
	if path == "" || storeBackend(path) == "postgres" {
		return transportMaterialPromiseState{}
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return transportMaterialPromiseState{}
	}
	var st transportTrustStoreState
	if err := json.Unmarshal(raw, &st); err != nil {
		return transportMaterialPromiseState{} // unreadable: the cautious wait, and the store says why later
	}
	// The fleet guard's own reading of the announcement, with this node serving no organization's name and
	// keeping every other promise: what is left is exactly what material would have to keep.
	promised := fleetPromisesThisNodeCannotKeep(canonicalAnnouncement(st.AnnouncedInterception),
		func(string) bool { return false }, func(string) bool { return true })
	return transportMaterialPromiseState{known: true, promised: promised}
}

// awaitTransportMaterial fetches until the control plane answers in a way this node can start from: an
// answer naming organizations; an empty answer when nothing was promised; or, once the window has passed,
// whatever this node already holds, for the fleet guard to judge.
func awaitTransportMaterial(fetch func() error, installed func() int64, promises transportMaterialPromiseState,
	window time.Duration, pause func(time.Duration), now func() time.Time) (attempts int) {
	deadline := now().Add(window)
	emptyIsTheAnswer := promises.known && len(promises.promised) == 0
	for attempt := 1; ; attempt++ {
		ferr := fetch()
		if ferr == nil && installed() == 0 && !emptyIsTheAnswer && now().Before(deadline) {
			if attempt == 1 {
				reason := "this node has no record of what the fleet has promised"
				if promises.known {
					reason = "this node's last announcement promised devices " + strings.Join(promises.promised, "; ")
				}
				log.Printf("tenant_transport_material: the control plane answered with NO organizations — "+
					"retrying for up to %s, because a control plane that is still assembling answers exactly like a "+
					"deployment that has none, and %s", window, reason)
			}
			pause(2 * time.Second)
			continue
		}
		if ferr == nil {
			switch {
			case installed() == 0 && emptyIsTheAnswer:
				log.Printf("tenant_transport_material: no organization's material, and this node's last " +
					"announcement promised devices no organization's name — starting now")
			case attempt > 1:
				log.Printf("tenant_transport_material: fetched on attempt %d (%d organization(s)) — the "+
					"control plane was not ready when this node started", attempt, installed())
			}
			return attempt
		}
		if !now().Before(deadline) {
			log.Printf("tenant_transport_material first fetch still failing after %d attempt(s) (%v) — "+
				"continuing with whatever this node already holds; the fleet guard will refuse to join "+
				"if that is not enough", attempt, ferr)
			return attempt
		}
		if attempt == 1 {
			log.Printf("tenant_transport_material first fetch failed (%v) — retrying until the control "+
				"plane answers, because a node that starts before it must still be able to join", ferr)
		}
		pause(2 * time.Second)
	}
}
