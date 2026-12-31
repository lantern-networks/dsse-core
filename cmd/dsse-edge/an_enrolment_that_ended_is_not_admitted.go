package main

import (
	"crypto/x509"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/deviceca"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

// an_enrolment_that_ended_is_not_admitted.go — a certificate of an enrolment that a permission to enrol again ended
// is admitted by no door.
//
// ★★★ THE DOORS ADMITTED ON THE NAME (2026-12-30). An administrator removes a device that was lost: its
// certificate, good for weeks yet, is refused by every door. The replacement is to have the same name, so the
// administrator permits the name to enrol again — the operation the help gives for it — and the ledger entry is
// an admitted one from that moment. So was the lost device's certificate: every door asked whether the NAME was
// enrolled and enabled, and it was. It stayed admitted after the replacement enrolled, and POST /enroll/renew
// signed it a new certificate whenever it asked.
//
// ★★ A CERTIFICATE NAMES THE ENROLMENT IT IS OF, AND THE LEDGER COUNTS THE PERMISSIONS. Every certificate this
// release issues says how many permissions to enrol again its name had been given when the device enrolled
// (deviceca.Signer.SignForEnrolment), a renewal carries that on, and the ledger entry holds the count now
// (enrolledinventory.Entry.ReenrolmentNonce). A certificate that names a smaller count is of an enrolment a later
// permission ended. Nothing else in a certificate says it: the key is new at every renewal on the macOS agent and
// the Connector, and the date told them apart only to within the minute a certificate is back-dated by — a
// certificate issued or renewed in the half minute before the permission passed, and could then be renewed for
// good (review of the first form of this check, the same day).
//
// ★ ONE ISSUED BEFORE CERTIFICATES NAMED THEIR ENROLMENT IS JUDGED BY ITS DATE. It names no count, and the
// permission is dated (Entry.ReenrolmentAllowedAt): dated before the permission, it is the earlier enrolment's.
// Its renewal names the count in force, so the date is asked of certificates issued before this release and of
// an organization's own, and of no other.
//
// ★ AN EDGE THAT HAS NOT HEARD OF THE NEW ENROLMENT STILL ADMITS IT. An enrolment reaches the other Edges a poll
// after it happens, and a door that refused a name it knows as "permitted, not yet enrolled" would refuse every
// device in the seconds after it enrols again. The permission reaches an Edge before any enrolment made under it
// can, and the count it brings is all this needs.

// certificateDatingMargin is how far before its issue a certificate that names no enrolment may be dated and
// still count as issued after a permission: a certificate is dated one minute before it is signed
// (deviceca.Signer.Sign), and the machine that signs it and the one that dated the permission need not agree to
// the second.
const certificateDatingMargin = time.Minute + 30*time.Second

// ofAnEnrolmentThatEnded says why a device certificate is refused because its name was permitted to enrol again
// after the enrolment the certificate is of, or "" when it is not.
func ofAnEnrolmentThatEnded(leaf *x509.Certificate, identity string, ledger *enrolledinventory.Ledger) string {
	if leaf == nil || ledger == nil {
		return ""
	}
	entry, known := ledger.EntryFor(identity)
	if !known {
		return ""
	}
	if generation, named := deviceca.EnrolmentGenerationOf(leaf); named {
		if generation >= entry.ReenrolmentNonce {
			return ""
		}
		return fmt.Sprintf("the certificate is of the enrolment made when %q had been permitted to enrol again %d "+
			"time(s), and it has been permitted %d time(s) now: that enrolment has ended — the device enrols again "+
			"with a new token", identity, generation, entry.ReenrolmentNonce)
	}
	allowed, ok := ledger.ReenrolmentAllowedAtOf(identity)
	if !ok || !leaf.NotBefore.Add(certificateDatingMargin).Before(allowed) {
		return ""
	}
	return fmt.Sprintf("the certificate is dated %s, and %q was permitted to enrol again at %s: it is of the "+
		"enrolment that permission ended — the device enrols again with a new token",
		leaf.NotBefore.UTC().Format(time.RFC3339), identity, allowed.UTC().Format(time.RFC3339))
}

// enrolmentGenerationToRenew is the enrolment a renewal of presented is of: the one presented names, or — for a
// certificate issued before certificates named theirs — the count of permissions the ledger holds for identity
// now. named is false where there is no ledger to ask, and the renewal then names none.
func enrolmentGenerationToRenew(presented *x509.Certificate, identity string, ledger *enrolledinventory.Ledger) (generation int, named bool) {
	if generation, named := deviceca.EnrolmentGenerationOf(presented); named {
		return generation, true
	}
	if ledger == nil {
		return 0, false
	}
	entry, known := ledger.EntryFor(identity)
	if !known {
		return 0, false
	}
	return entry.ReenrolmentNonce, true
}

// endedEnrolmentFlowsSaid keeps the refusal of an open connection's flows to one line for each certificate.
// restart-durability: ephemeral — a restart says it once more for a connection made after it.
// populated-by: the steer-mux handler, when it refuses a flow of a certificate whose enrolment ended.
var endedEnrolmentFlowsSaid sync.Map

// refuseAnEnrolmentThatEnded is the check the doors run: refused, logged under the door's name, and recorded for
// the administrator (refused_at_the_door.go).
func refuseAnEnrolmentThatEnded(door string, leaf *x509.Certificate, chains [][]*x509.Certificate, identity string,
	ledger *enrolledinventory.Ledger) error {
	why := ofAnEnrolmentThatEnded(leaf, identity, ledger)
	if why == "" {
		return nil
	}
	log.Printf("%s_denied reason=of_an_enrolment_that_ended identity=%q — %s", door, identity, why)
	refusedAtTheDoor.observe(identity, leaf, chains, time.Now())
	return fmt.Errorf("%s: identity %q: %s", door, identity, why)
}
