package main

// what_the_authority_holds.go — what an Edge knows the control plane holds of what the Edge reports to it.
//
// ★★★ ONLY THE CONTROL PLANE'S WHOLE SET SAYS WHAT IT HOLDS (eighteenth review of 2026-11-20). An Edge reports what it
// made — the grants it minted, the delegated grants it revoked — and must not report again what the control plane
// already holds, or every tick would resend the fleet. It kept "the control plane holds this" from three sources: the
// control plane's configuration, the answer to a report, and the answer to a request for one device's grants. The
// answers were the trouble. An answer is from the control plane that gave it, at the moment it gave it: a success from
// the control plane that led before a failover, arriving after the new one's whole set had been applied, was added to
// the new one's record, and the new one — missing that grant — was never sent it; a revocation the control plane took
// was recorded as taken forever, so a control plane restored from before it was never told again.
//
// The rules are those of anti-entropy between a replica and its authority:
//
//  1. What the control plane holds is the last whole set it sent. Each whole set replaces the record, and is an epoch.
//  2. An answer — a report taken, a grant the authority minted, one device's grants — is evidence for the epoch in
//     which its request was made, and only until the next whole set. An answer to a request made in an earlier epoch
//     is not recorded at all: a later whole set has spoken since.
//  3. A thing is sent unless the control plane holds it as it is here: in the last whole set, or answered in this
//     epoch. Sending twice is harmless — every report is idempotent — and not sending is the failure.

import (
	"sync"
)

// authorityView is what an Edge knows the control plane holds of one kind of thing it reports, by key, by version.
//
// restart-durability: ephemeral — after a restart the next whole set from the control plane says again what it holds;
// until it arrives every thing is reported once more, which every report takes as the same thing again.
// populated-by: side_effect — the configuration's whole set as it is applied (config_bundle_grants.go,
// config_bundle_sync.go), and the control plane's answers on the report and refresh paths (grant_cp_report.go,
// auth_grant_refresh.go, auth_grant_authority.go, delegated_revocation_report.go).
type authorityView struct {
	mu       sync.Mutex
	epoch    uint64
	held     map[string][32]byte
	answered map[string]answeredIn
}

// answeredIn is a version the control plane answered for, and the epoch the request was made in.
type answeredIn struct {
	version [32]byte
	epoch   uint64
}

func newAuthorityView() *authorityView {
	return &authorityView{held: map[string][32]byte{}, answered: map[string]answeredIn{}}
}

// Epoch is the number of whole sets applied: taken when a request is made, and given back with its answer.
func (v *authorityView) Epoch() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.epoch
}

// HoldsExactly records a whole set: the control plane holds these, as they are, and nothing else. It begins an
// epoch, and the answers of the one before no longer speak (rules 1 and 2).
func (v *authorityView) HoldsExactly(versions map[string][32]byte) {
	held := make(map[string][32]byte, len(versions))
	for k, version := range versions {
		held[k] = version
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.held = held
	v.answered = map[string]answeredIn{}
	v.epoch++
}

// Answered records that the control plane answered for key at version, to a request made in epoch. An answer to a
// request made before the last whole set is not recorded (rule 2).
func (v *authorityView) Answered(epoch uint64, key string, version [32]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if epoch != v.epoch {
		return
	}
	v.answered[key] = answeredIn{version: version, epoch: epoch}
}

// Holds reports whether the control plane holds key at version: in its last whole set, or answered in this epoch.
func (v *authorityView) Holds(key string, version [32]byte) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if held, ok := v.held[key]; ok && held == version {
		return true
	}
	a, ok := v.answered[key] // every answer here is of this epoch: a whole set clears them, and Answered takes no other
	return ok && a.version == version
}

// InTheWholeSet reports whether the control plane's last whole set holds key, at any version.
func (v *authorityView) InTheWholeSet(key string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.held[key]
	return ok
}

// Forget keeps the record to the keys the Edge still holds.
func (v *authorityView) Forget(present map[string]bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for k := range v.held {
		if !present[k] {
			delete(v.held, k)
		}
	}
	for k := range v.answered {
		if !present[k] {
			delete(v.answered, k)
		}
	}
}
