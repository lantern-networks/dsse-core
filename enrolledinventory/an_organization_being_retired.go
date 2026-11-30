package enrolledinventory

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// an_organization_being_retired.go — a retirement whose write was not confirmed goes on refusing what it retired.
//
// When the write of an organization's retirement cannot be confirmed, this control plane was still asked to stop
// admitting its devices, and does: until the retirement is written, the devices it was retiring are refused
// here.
//
// ★★★ WHAT IS KEPT IS WHAT THE STORE HELD, NEVER WHAT IS HELD HERE (after seven reviews of 2026-11-19). The
// first forms remembered, device by device, what was restricted here beside what the store held, and the two
// were mixed in every order of events a review tried. The sixth kept only the organization's name, and so
// could not tell a device it had failed to retire from one somebody decided about afterwards. What is kept is
// the devices of the organization not yet retired, AS THE STORE HELD THEM when the retirement failed — read
// under the store's lock — and since when each was being retired.
//
// ★★★ AND "DECIDED ABOUT SINCE" IS TOLD BY DECISIONS, NEVER BY THE REST OF THE ENTRY (eighth review). The
// seventh form let a device go when any field of it differed from what was read: a device group saved on
// another control plane, the machine a device reported — neither of them a decision to admit anything — let a
// device of a retirement that failed be admitted here again. And the other way: an organization erased and a
// device registered again in the same second, every field the same, went on being refused here after another
// control plane admitted it. A value cannot say whether it was decided again; this is the ABA of every
// compare-and-swap, and its answer is the one every compare-and-swap takes: a mark that is new each time.
// Entry.Decision is made new by every act that admits an identity — making it, enabling it, permitting it to
// enrol again — and carried unchanged by every write that only describes it. An act that refuses changes whether
// the device is admitted, which is compared as well (a retired or removed device keeps no mark); coming back
// from it takes an act that admits.
//
// The rules, and where each is kept:
//
//  1. A DEVICE IS DECIDED ABOUT SINCE (decidedSince) when the store no longer holds it, holds it in another
//     organization, enabled or not otherwise, removed or not otherwise, with another re-enrolment grant, or with
//     another mark. Nothing else of the entry counts.
//
//  2. WHAT IS HELD IS WHAT THE STORE HOLDS, WITH ONE PURE CHANGE: a device the failed retirement read, which the
//     store holds not decided about since, is shown as retired since the retirement first included it
//     (refuseRetiringLocked). Applied twice it does nothing; it depends on nothing but the entries and what the
//     retirement read.
//
//  3. WHAT A WRITE READ FROM THE STORE BECOMES WHAT IS KEPT, WHETHER OR NOT THE WRITE THEN SUCCEEDED. A
//     retirement that fails has just read, under the store's lock, every device of the organization, and those
//     are kept; a retry that fails again keeps what it read, and for a device kept already, the time it was
//     first retired (eighth review: a device registered at noon was shown retired since nine, when the
//     retirement that failed first had not known of it).
//
//  4. EVERY READ OF THE STORE IS FOLLOWED FOR WHAT IT BRINGS (followTheStoreLocked): a whole read for every
//     device kept, a reading of what changed since a version for the devices those changes name — an
//     organization erased names all of its devices (eighth review: a device permitted to enrol again elsewhere
//     was admitted here and still refused before enrolment, because only whole reads were followed). A device
//     decided about since is not kept any more: by this control plane or another, every other reader of the
//     store follows it and this one does too. A device registered since was not read, is not kept, and is
//     followed the same way. When no device is kept, the organization is not being retired here any more.
//     While any organization is being retired, every write starts from the whole of the store.
//
//  5. AN ORDINARY CHANGE MADE HERE TO A DEVICE OF AN ORGANIZATION BEING RETIRED IS REFUSED, with
//     ErrOrganizationBeingRetired, until the retirement is retried: this control plane was asked to retire the
//     organization and has not, and a change it made now would be undone by the retry it is waiting for, or
//     left out of it. The refusal is made INSIDE each operation that changes a device — notWhileBeingRetiredLocked,
//     asked after the operation has established that the caller may see the device and before anything else is
//     decided about it — so a caller who may not see the device is answered as always, and the answer is the
//     same for a ledger kept as rows, as a snapshot or in a file. What passes is what retires or removes: the
//     retirement itself, its retry, a removal, an erasure.
//
// The organization stops being retired here when its retirement or its erasure is written by this control
// plane — noted under the same lock as the write's result is taken, so that two retirements of one organization
// finishing in either order leave what the last write to the store decided — or by rule 4. It is kept in memory
// only, as the restriction it replaces was: a control plane that restarts reads the store.

// ErrOrganizationBeingRetired refuses a change to a device of an organization whose retirement was asked for
// here and has not been written yet. Retrying the retirement is what clears it.
var ErrOrganizationBeingRetired = errors.New("this organization is being retired and the retirement has not been written yet; retry it")

// retirement is an organization whose retirement was asked for here and not written: each of its devices the
// retirement was retiring.
type retirement struct {
	pending map[string]pendingRetirement
}

// pendingRetirement is one device a retirement that failed was retiring: as the store held it, and since when it
// is shown retired.
type pendingRetirement struct {
	was   Entry
	since string
}

// newDecision is a mark no act has made before (rule 1).
func newDecision() string { return newMark() }

// newMark is eight random bytes: what a decision and a registration are each named by (Entry).
func newMark() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// decidedSince reports whether the store, holding now, has decided about a device since it held was (rule 1):
// whether it is admitted is otherwise, or an act that admits has been made since.
func decidedSince(was, now Entry) bool {
	return now.Decision != was.Decision ||
		now.Enabled != was.Enabled ||
		now.isTombstone() != was.isTombstone() ||
		now.ReenrolmentNonce != was.ReenrolmentNonce ||
		!sameGroupTenant(strings.TrimSpace(now.TenantID), strings.TrimSpace(was.TenantID))
}

// isRetired reports whether an entry is a retired device: removed, and not enabled.
func (e Entry) isRetired() bool { return e.isTombstone() && !e.Enabled }

// unretiredOf is every device of the organization in entries that is not retired, as entries hold it.
func unretiredOf(entries map[string]Entry, tenant string) map[string]Entry {
	out := map[string]Entry{}
	for k, e := range entries {
		if sameGroupTenant(e.TenantID, tenant) && !e.isRetired() {
			out[k] = e
		}
	}
	return out
}

// beginRetiringLocked notes that an organization's retirement was asked for and not written, and refuses here
// the devices it was retiring.
//
// read is the organization's devices not yet retired, as the store held them when the retirement was
// calculated. fromTheStore says they were read from it under its lock, and so replace what was kept: a retry
// that fails again was asked for later, and retires what the store holds now. A device kept already, which the
// store holds not decided about since, keeps the time it was first retired; every other device is retired from
// now (rule 3). A ledger kept in place reads its own entries, which for an organization already being retired
// show its devices as retired; it keeps what it noted the first time.
func (l *Ledger) beginRetiringLocked(tenant, now string, read map[string]Entry, fromTheStore bool) {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return
	}
	if l.retiring == nil {
		l.retiring = map[string]retirement{}
	}
	r, already := l.retiring[tenant]
	if !already || fromTheStore {
		pending := make(map[string]pendingRetirement, len(read))
		for id, e := range read {
			since := now
			if kept, ok := r.pending[id]; ok && !decidedSince(kept.was, e) {
				since = kept.since
			}
			pending[id] = pendingRetirement{was: e, since: since}
		}
		r.pending = pending
	}
	if len(r.pending) == 0 {
		// Nothing of it was left to retire: the store holds it retired already.
		delete(l.retiring, tenant)
		return
	}
	l.retiring[tenant] = r
	if l.refuseRetiringLocked(l.entries) {
		l.generation.Add(1)
	}
}

// notWhileBeingRetiredLocked refuses an ordinary change that concerns any of these organizations while one of
// them is being retired here (rule 5). It is asked inside the operation, on the ledger the operation runs on:
// this one, or the private copy of what the store holds that a write to a shared store is calculated on, which
// is given the same organizations.
func (l *Ledger) notWhileBeingRetiredLocked(tenants ...string) error {
	if len(l.retiring) == 0 {
		return nil
	}
	for _, tenant := range tenants {
		if l.isBeingRetiredLocked(tenant) {
			return ErrOrganizationBeingRetired
		}
	}
	return nil
}

// retiredLocked notes that an organization's retirement, or its erasure, was written.
func (l *Ledger) retiredLocked(tenant string) {
	delete(l.retiring, strings.TrimSpace(tenant))
}

// followTheStoreLocked is given what the store holds, as just read from it or just written to it, and keeps of
// each organization being retired only the devices the store holds not decided about since (rule 4). touched
// names the devices a reading of what changed brought, the removed ones included; nil is a whole read, which
// says something of every device. An organization with none left is not being retired here any more.
//
// What is held here does not say it: the devices kept are shown in it as retired by this control plane itself.
func (l *Ledger) followTheStoreLocked(storeHolds map[string]Entry, touched map[string]bool) {
	for tenant, r := range l.retiring {
		for id, p := range r.pending {
			if touched != nil && !touched[id] {
				continue
			}
			if now, ok := storeHolds[id]; !ok || decidedSince(p.was, now) {
				delete(r.pending, id)
			}
		}
		if len(r.pending) == 0 {
			delete(l.retiring, tenant)
		}
	}
}

// touchedBy names the devices a reading of what changed brings, against what was held before it: each row of a
// device, and every device held of an organization the reading erases.
func touchedBy(changes []blobstore.RowChange, held map[string]Entry) map[string]bool {
	touched := map[string]bool{}
	for _, row := range changes {
		switch {
		case row.Erase:
			for id, e := range held {
				if e.TenantID == row.TenantID {
					touched[id] = true
				}
			}
		case row.Kind == rowEntry:
			touched[row.ID] = true
		}
	}
	return touched
}

func (l *Ledger) isBeingRetiredLocked(tenant string) bool {
	if len(l.retiring) == 0 || strings.TrimSpace(tenant) == "" {
		return false
	}
	_, ok := l.retiring[strings.TrimSpace(tenant)]
	return ok
}

// retiredAs is a device as a retirement leaves it. Like a removal it keeps no decision: what it is, removed, is
// what is compared, and coming back from it takes an act that admits. Like a removal it keeps the registration it
// is the end of.
func retiredAs(e Entry, since string) Entry {
	return Entry{Identity: e.Identity, TenantID: e.TenantID, Enabled: false,
		RemovedAt: since, UpdatedAt: since, ReenrolmentNonce: e.ReenrolmentNonce, Registration: e.Registration}
}

// refuseRetiringLocked shows every device kept, where entries hold it not decided about since, as retired since
// the retirement first included it (rule 2), and reports whether that changed any.
func (l *Ledger) refuseRetiringLocked(entries map[string]Entry) (changed bool) {
	for _, r := range l.retiring {
		for id, p := range r.pending {
			if e, ok := entries[id]; ok && !decidedSince(p.was, e) {
				entries[id] = retiredAs(e, p.since)
				changed = true
			}
		}
	}
	return changed
}

// changesAnOrganizationBeingRetiredLocked reports whether a change — from what the store held to what would be
// written — leaves a device of an organization being retired anything but retired. It is rule 5 asked of the
// result rather than of the operation, for a write to a shared store: whatever an operation did not ask,
// nothing is written here that changes such a device. Removing an entry, or retiring it, passes.
func (l *Ledger) changesAnOrganizationBeingRetiredLocked(before, after map[string]Entry) bool {
	if len(l.retiring) == 0 {
		return false
	}
	for id, e := range after {
		if !l.isBeingRetiredLocked(e.TenantID) || e.isRetired() {
			continue
		}
		if old, held := before[id]; !held || old != e {
			return true
		}
	}
	return false
}

// holdsAnAdmissibleDeviceBeingRetiredLocked reports whether what is held, about to be saved in place, has a
// device kept by a retirement that is not shown as retired. Every operation that could make one asks
// notWhileBeingRetiredLocked first, so this is not reached by them; it is the last check before a save.
func (l *Ledger) holdsAnAdmissibleDeviceBeingRetiredLocked() bool {
	for _, r := range l.retiring {
		for id, p := range r.pending {
			if e, ok := l.entries[id]; ok && !decidedSince(p.was, e) {
				return true
			}
		}
	}
	return false
}
