package enrolledinventory

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"strings"
)

// a_claim_and_a_report_name_their_registration.go — the one-time claim on a name, and the report of an
// enrolment, are each of one registration of the name (Entry.Registration), and are taken and recorded where the
// registration is: on the control plane's entry for the name, in the same write as everything else of it.
//
// ★ TENTH REVIEW OF 2026-11-19. The registration was sent to Edges, and an Edge told one registration of a name
// from the next — but the claim and the report keyed on the name alone. A name registered again starts its count
// of permissions again, and the claim of the registration that ended refused the new one; a report delayed past a
// permission to enrol again, or past the name being registered again, was recorded on the registration that
// stood when it arrived.
//
// ★★ ELEVENTH REVIEW OF 2026-11-20: AND THE CLAIM LIVES ON THE ENTRY. The tenth round kept the claim in a table of
// its own and named its registration: the control plane looked at its ledger in one step and wrote the table in
// another, so a claim was taken for a device disabled or registered again in between; an erasure cleared the
// table after the ledger, by name, and could clear a claim of the name registered again meanwhile; an issuer
// writing the table directly passed none of the checks. A claim is now a field of the entry it is on, written
// under the store's lock with the checks it depends on — the registration, enabled, the permission in force, not
// enrolled or claimed under it already — and it goes when the entry goes. The table is left to issuers that have
// no control plane, and is not of any registration (enrolled_identity_claim_postgres.go).
//
// ★ TWELFTH REVIEW OF 2026-11-20. A claim of no name registered an entry no start could read, so the name is asked
// for first, and every entry is checked as the reader checks it before any store is written (entryHolds). A claim
// taken on a device no organization owns yet was given back only by its owner, and it has none until its report;
// the claim and its release ask the same of the organization now. And the claims of an erased organization, in an
// issuer's own table, are taken by the table's erasure, not given back as if by the node that took them.

// ErrRegistrationEnded refuses a claim, or a report, made for a registration of a name, or under a permission to
// enrol it, that is not the one in force: the name was removed, registered again, or its organization erased, or
// an administrator has permitted it to enrol again since. A report refused for it is settled: there is nothing to
// record it on.
var ErrRegistrationEnded = errors.New("the registration or the permission this was made under is not the one in force: the name has been removed, registered again, or permitted to enrol again since")

// claimRefusal says why an issuer may not take the claim on e for an enrolment into tenant under the registration
// sent ("" where the issuer holds none) and the permission grant — nil where it may.
func claimRefusal(e Entry, tenant, sent string, grant int) error {
	sent = strings.TrimSpace(sent)
	switch {
	case !ownerAdmits(e, tenant):
		return ErrIdentityOwnedByAnotherTenant
	case e.isTombstone():
		return ErrIdentityRemoved
	case !e.Enabled:
		return ErrIdentityDisabled
	case sent != "" && e.Registration != "" && sent != e.Registration:
		return ErrRegistrationEnded
	case grant != e.ReenrolmentNonce:
		return ErrRegistrationEnded
	case strings.TrimSpace(e.DeviceEnrolledAt) != "" && e.DeviceEnrolledNonce >= grant:
		return ErrIdentityClaimedElsewhere
	case strings.TrimSpace(e.ClaimedAt) != "" && e.ClaimedNonce >= grant:
		return ErrIdentityClaimedElsewhere
	}
	return nil
}

// ownerAdmits reports whether an enrolment into tenant may be of e: no organization owns it yet — the operator has
// let it enrol, and its report will say whose it is — or tenant owns it. A claim and its release ask the same, so
// that a claim taken on a device owned by nobody can be given back (twelfth review).
func ownerAdmits(e Entry, tenant string) bool {
	owner := strings.TrimSpace(e.TenantID)
	return owner == "" || sameGroupTenant(owner, tenant)
}

// claimIsFor reports whether a claim standing on e, if any, was taken for tenant: one taken for another organization
// is that organization's to give back or to settle, whoever owns the device now.
//
// A claim that names no organization was taken before claims named theirs: it is the owner's, and one on a device
// nobody owns is nobody's to give back or settle (fourteenth review of 2026-11-20: it matched every organization).
// An administrator's permission to enrol again is the way past it.
func claimIsFor(e Entry, tenant string) bool {
	if strings.TrimSpace(e.ClaimedAt) == "" {
		return true
	}
	if for_ := strings.TrimSpace(e.ClaimedFor); for_ != "" {
		return sameGroupTenant(for_, strings.TrimSpace(tenant))
	}
	owner := strings.TrimSpace(e.TenantID)
	return owner != "" && sameGroupTenant(owner, strings.TrimSpace(tenant))
}

// claimStandsFor reports whether a claim stands on e, taken for tenant.
func claimStandsFor(e Entry, tenant string) bool {
	return strings.TrimSpace(e.ClaimedAt) != "" && strings.TrimSpace(e.ClaimedFor) != "" &&
		sameGroupTenant(strings.TrimSpace(e.ClaimedFor), strings.TrimSpace(tenant))
}

// voidClaim takes the claim off e and follows the permission it was taken under with another: a report of the
// enrolment it was for is then not of the permission in force, and is not recorded (fourteenth review).
func voidClaim(e Entry) Entry {
	e.ClaimedAt, e.ClaimedNonce, e.ClaimedFor = "", 0, ""
	e.ReenrolmentNonce++
	return e
}

// WithoutItsClaim is e as an administrator is shown it: the claim an issuer took on it is the deployment's, and
// names an organization that may not be the one looking (fourteenth review of 2026-11-20).
func (e Entry) WithoutItsClaim() Entry {
	e.ClaimedAt, e.ClaimedNonce, e.ClaimedFor = "", 0, ""
	return e
}

// errNoOrganization refuses a claim that names no organization: whose it is could not be told (fourteenth review).
var errNoOrganization = errors.New("a claim names the organization the device enrols into")

// errNoName refuses a claim that names no device.
var errNoName = errors.New("a claim names the device it is for")

// claimLocked takes the claim on id for an issuer, on this ledger as it is held — the private copy of a write to a
// shared store, or the ledger itself. A name not registered is registered by the claim, which names its
// registration: the device enrolling is the one the report will be of. refused is the answer when the claim is
// not taken; err is a failure.
func (l *Ledger) claimLocked(tenant, id, sent string, grant int, now string) (named string, refused, err error) {
	k := NormalizeIdentity(id)
	if k == "" {
		return "", nil, errNoName
	}
	if strings.TrimSpace(tenant) == "" {
		return "", nil, errNoOrganization
	}
	e, exists := l.entries[k]
	if !exists {
		if strings.TrimSpace(sent) != "" {
			// A registration of a name that is no longer registered.
			return "", ErrRegistrationEnded, nil
		}
		if grant != 0 {
			return "", ErrRegistrationEnded, nil
		}
		made, err := l.enrollGroupMutateLocked(k, tenant, "", "registered by a claim to enrol it", now, false, false, func(e *Entry) {
			e.ClaimedAt, e.ClaimedNonce, e.ClaimedFor = now, 0, strings.TrimSpace(tenant)
		})
		if errors.Is(err, ErrOrganizationBeingRetired) {
			return "", err, nil
		}
		if err != nil {
			return "", nil, err
		}
		return made.Registration, nil, nil
	}
	// The organization that owns the device and the one that asks: a device nobody owns has no owner to ask, and an
	// organization being retired took claims on such devices (fifteenth review of 2026-11-20).
	if err := l.notWhileBeingRetiredLocked(e.TenantID, tenant); err != nil {
		return "", err, nil
	}
	if reason := claimRefusal(e, tenant, sent, grant); reason != nil {
		return "", reason, nil
	}
	e.ClaimedAt, e.ClaimedNonce, e.ClaimedFor = now, grant, strings.TrimSpace(tenant)
	l.entries[k] = e
	return e.Registration, nil, nil
}

// ClaimForAnIssuer takes, on this ledger — the control plane's — the one-time claim an issuing Edge asks for to
// enrol a device as id in tenant, under the registration it holds (sent, "" where it holds none) and the
// re-enrolment permission grant. claimed is false, with the reason, where it may not be taken: that is an answer,
// not a failure. named is the registration it was taken under, which the Edge keeps and reports the enrolment
// with.
func (l *Ledger) ClaimForAnIssuer(ctx context.Context, tenant, id, sent string, grant int, now string) (claimed bool, named string, reason, err error) {
	err = l.writeForAnIssuer(ctx, func(c *Ledger) (bool, error) {
		var e error
		named, reason, e = c.claimLocked(tenant, id, sent, grant, now)
		return e == nil && reason == nil, e
	})
	switch {
	case errors.Is(err, ErrOrganizationBeingRetired):
		return false, "", err, nil
	case errors.Is(err, errAnswered):
		return false, "", reason, nil
	case err != nil:
		return false, "", nil, err
	}
	return true, named, nil, nil
}

// ReleaseForAnIssuer gives back a claim an issuer took on id and could not honour: the device was not enrolled.
// Only a claim of the same registration and permission is given back. The entry a claim registered stays
// registered.
func (l *Ledger) ReleaseForAnIssuer(ctx context.Context, tenant, id, registration string, grant int) error {
	err := l.writeForAnIssuer(ctx, func(c *Ledger) (bool, error) {
		k := NormalizeIdentity(id)
		e, ok := c.entries[k]
		// The registration exactly: a release that names none gives back no claim of one that is named (eleventh
		// review: one queued before the name was registered again gave back the new registration's claim).
		// A claim settled by its report is no longer on the entry, and is not given back. The organization is
		// asked as the claim asked it: one taken on a device nobody owns is given back too (twelfth review).
		if k == "" || !ok || !ownerAdmits(e, tenant) || !claimIsFor(e, tenant) || strings.TrimSpace(e.ClaimedAt) == "" || e.ClaimedNonce != grant ||
			e.Registration != strings.TrimSpace(registration) {
			return false, nil
		}
		e.ClaimedAt, e.ClaimedNonce, e.ClaimedFor = "", 0, ""
		c.entries[k] = e
		return true, nil
	})
	if errors.Is(err, errAnswered) {
		return nil
	}
	return err
}

// RecordClaimsOffered records, of the claims an issuing Edge offers as it starts — the devices it has enrolled —
// those the control plane can tell are of the registration and the permission in force, and not yet enrolled or
// claimed under it: a report of each is on its way. An offer of a registration that ended is not recorded (an Edge
// that was away while its organization was erased and made again offered them, and they refused the devices
// registered since), nor is one that names no registration where the control plane names one: which registration
// it is of cannot be told. A name not registered is left to its report.
func (l *Ledger) RecordClaimsOffered(ctx context.Context, claims []IdentityClaim, now string) (int, error) {
	if len(claims) == 0 {
		return 0, nil
	}
	recorded := 0
	err := l.writeForAnIssuer(ctx, func(c *Ledger) (bool, error) {
		recorded = 0
		for _, offer := range claims {
			k := NormalizeIdentity(offer.Identity)
			e, ok := c.entries[k]
			if k == "" || strings.TrimSpace(offer.TenantID) == "" || !ok || (strings.TrimSpace(offer.Registration) == "" && e.Registration != "") {
				continue
			}
			if c.notWhileBeingRetiredLocked(e.TenantID, offer.TenantID) != nil || claimRefusal(e, offer.TenantID, offer.Registration, offer.Grant) != nil {
				continue
			}
			e.ClaimedAt, e.ClaimedNonce, e.ClaimedFor = now, offer.Grant, strings.TrimSpace(offer.TenantID)
			c.entries[k] = e
			recorded++
		}
		return recorded > 0, nil
	})
	if errors.Is(err, errAnswered) {
		return 0, nil
	}
	return recorded, err
}

// ErasedClaimForgetter is a claim store kept apart from the entries its claims are of — the issuers' table, where a
// deployment has no control plane (enrolled_identity_claim_postgres.go). The claims an Edge takes through a control
// plane are on the control plane's entries, and go with them; there is nothing to take elsewhere.
//
// ★★★ AN ERASURE TAKES THE INCARNATION IT IS OF, NOT A MOMENT (eighteenth review of 2026-11-20). Six rounds placed an
// erasure among an organization's claims by a moment — when it began, when the organization was deleted, a moment the
// claim store fixed once per deletion — and each was broken by something a moment cannot carry: a deletion re-sent
// after the organization was gone, two databases' clocks, a moment rounded between stores, a migration in the middle
// of an erasure, a claim committed after it was counted. A claim now names the incarnation of the organization it was
// taken in, and an erasure takes exactly the claims of the incarnation the deletion names; nothing is decided by when
// a claim was taken (cmd/dsse-edge/organization_incarnation.go has the rules). And a failure to take them is said to
// the caller (ErrClaimsNotForgotten); the erasure run again takes them.
type ErasedClaimForgetter interface {
	// ForgetTheClaimsOfAnIncarnation closes incarnation of tenantID — no claim is taken in it afterwards — and takes
	// its claims, as one step of the claim store.
	ForgetTheClaimsOfAnIncarnation(ctx context.Context, tenantID, incarnation string) error
	// ClaimsOfAnIncarnation counts the claims of tenantID taken in incarnation: what an erasure of it leaves.
	ClaimsOfAnIncarnation(ctx context.Context, tenantID, incarnation string) (int64, error)
}

// ClaimsErasedThrough names the incarnation of the organization an erasure is of.
type ClaimsErasedThrough struct {
	// Incarnation is the incarnation the organization's deletion deleted; "" names none — the deletion was of an
	// organization the registry held no record of, or was recorded before incarnations existed — and nothing is
	// taken or counted.
	Incarnation string
}

type claimsErasedThroughKey struct{}

// ErasingTheIncarnation is ctx for an erasure of the organization's incarnation ("" names none: nothing is taken).
func ErasingTheIncarnation(ctx context.Context, incarnation string) context.Context {
	return context.WithValue(ctx, claimsErasedThroughKey{}, ClaimsErasedThrough{Incarnation: strings.TrimSpace(incarnation)})
}

// ClaimsErasedThroughOf is the incarnation ctx names, and whether it names one.
func ClaimsErasedThroughOf(ctx context.Context) (ClaimsErasedThrough, bool) {
	t, ok := ctx.Value(claimsErasedThroughKey{}).(ClaimsErasedThrough)
	return t, ok
}

// ErrClaimsNotForgotten says that an erasure of an organization did not take its claims from the issuers' table:
// erased devices' names stay claimed until the erasure is run again.
var ErrClaimsNotForgotten = errors.New("the organization's claims in the issuers' claim store were not taken with it: " +
	"erase the organization again")

// claimForgetterLocked is this ledger's claim store kept apart from the entries, or nil.
func (l *Ledger) claimForgetterLocked() ErasedClaimForgetter {
	f, _ := l.claimer.(ErasedClaimForgetter)
	return f
}

// erasureOfClaims is an erasure's work on a claim store kept apart from the entries: the incarnation it takes, done
// when the ledger's erasure is.
type erasureOfClaims struct {
	store       ErasedClaimForgetter
	incarnation string
	ctx         context.Context
}

// beginErasureOfClaims is the erasure of the claims of the incarnation ctx names; nothing is taken where it names
// none or there is no store kept apart.
func beginErasureOfClaims(ctx context.Context, f ErasedClaimForgetter, tenantID string) (erasureOfClaims, error) {
	through, _ := ClaimsErasedThroughOf(ctx)
	if f == nil || through.Incarnation == "" {
		return erasureOfClaims{}, nil
	}
	return erasureOfClaims{store: f, incarnation: through.Incarnation, ctx: ctx}, nil
}

// finish takes the claims of the incarnation.
func (e erasureOfClaims) finish(tenantID string) error {
	if e.store == nil {
		return nil
	}
	if err := e.store.ForgetTheClaimsOfAnIncarnation(e.ctx, tenantID, e.incarnation); err != nil {
		log.Printf("enrolled_inventory: organization %q was erased, but its claims in the issuers' claim store were "+
			"NOT taken (%v) — its devices' names stay claimed until the organization is erased again", tenantID, err)
		return fmt.Errorf("%w (%v)", ErrClaimsNotForgotten, err)
	}
	return nil
}

// ClaimsAnErasureLeaves is what the erasure of the incarnation ctx names leaves of its claims in the claim store kept
// apart from the entries, counted where they are. counted is false where there is no such store, or ctx names no
// incarnation to count them by.
func (l *Ledger) ClaimsAnErasureLeaves(ctx context.Context, tenantID string) (n int64, counted bool, err error) {
	if l == nil {
		return 0, false, nil
	}
	l.mu.Lock()
	f := l.claimForgetterLocked()
	l.mu.Unlock()
	through, _ := ClaimsErasedThroughOf(ctx)
	if f == nil || through.Incarnation == "" {
		return 0, false, nil
	}
	n, err = f.ClaimsOfAnIncarnation(ctx, strings.TrimSpace(tenantID), through.Incarnation)
	return n, err == nil, err
}

// ClaimsNoErasureTakes counts tenantID's claims in the claim store kept apart from the entries that name no
// incarnation — taken before incarnations existed, or where no registry was held — which no erasure takes, so that a
// footprint can say they are there. counted is false where the store cannot count them.
func (l *Ledger) ClaimsNoErasureTakes(ctx context.Context, tenantID string) (n int64, counted bool, err error) {
	if l == nil {
		return 0, false, nil
	}
	l.mu.Lock()
	c, ok := l.claimer.(interface {
		ClaimsOfNoIncarnation(ctx context.Context, tenantID string) (int64, error)
	})
	l.mu.Unlock()
	if !ok {
		return 0, false, nil
	}
	n, err = c.ClaimsOfNoIncarnation(ctx, strings.TrimSpace(tenantID))
	return n, err == nil, err
}

// ClaimerThatRefusesEveryClaim is a claim store that, as its node is set up, takes no claim: an enrolment is refused
// before anything is spent on it.
type ClaimerThatRefusesEveryClaim interface {
	RefusesEveryClaim() error
}

// errAnswered ends a write that has nothing to write: what was asked is answered without a change.
var errAnswered = errors.New("answered without a change")

// writeForAnIssuer makes a change an issuer asks the control plane for. In a shared store it is calculated on what
// the store holds, under its lock, and written there in the same write; in a ledger kept alone it is made under
// this ledger's lock and saved, and taken back if it is not saved. change reports whether it changed anything;
// one that did not is answered errAnswered, and nothing is written.
func (l *Ledger) writeForAnIssuer(ctx context.Context, change func(c *Ledger) (bool, error)) error {
	if l == nil {
		return errors.New("no ledger takes the claim")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if p, shared := l.persister.(contextUpdater); shared {
		return l.mutateSharedLocked(ctx, p, func(c *Ledger) error {
			changed, err := change(c)
			if err == nil && !changed {
				return errAnswered
			}
			return err
		})
	}
	held, heldGroups := maps.Clone(l.entries), maps.Clone(l.groups)
	changed, err := change(l)
	if err != nil || !changed {
		l.entries, l.groups = held, heldGroups
		if err == nil {
			err = errAnswered
		}
		return err
	}
	l.generation.Add(1)
	if l.persister != nil {
		if perr := l.persistCheckedLocked(); perr != nil {
			l.entries, l.groups = held, heldGroups
			l.generation.Add(1)
			return perr
		}
	}
	return nil
}

// MadeUnder is what a report of an enrolment says it was made under: the registration the issuer held (or was
// named in the claim), and the re-enrolment permission the claim was taken under. Grant nil is not said — a
// report queued by a release before these were said.
type MadeUnder struct {
	Registration string
	Grant        *int
	// DeviceKeySHA256 is the public key of the certificate the enrolment issued (Entry.DeviceKeySHA256); "" from
	// an issuer of a release before it was said.
	DeviceKeySHA256 string
	// ConnectorSite is the Site the enrolment was a Connector's of (Entry.ConnectorSite); "" for a device's, and
	// from an issuer of a release before it was said.
	ConnectorSite string
}

// reportIsForTheStandingRegistration says whether a report of an enrolment, made under registration and the
// permission grant (nil: not said), is of the registration of the name that stands and the permission in force.
// held and exists are the name as this ledger holds it.
//
// A report that does not say what it was made under is recorded only where nothing can tell it apart: a name not
// registered, or one registered without a registration (seeded). Where the name is registered under one, the
// report cannot be told to be of it (eleventh review: a report queued before the name was registered again, or
// with no registration named, was recorded on the new one).
func reportIsForTheStandingRegistration(held Entry, exists bool, registration string, grant *int) error {
	registration = strings.TrimSpace(registration)
	if !exists || held.isTombstone() {
		// ★ A NAME NOT REGISTERED HAS NO REGISTRATION TO RECORD A REPORT ON (fifteenth review of 2026-11-20). The claim
		// an issuer takes before it enrols registers the name; a report of a name the ledger does not hold comes
		// after the registration ended — the name removed, its organization erased — however little it says.
		// Taken as a first report when it said nothing of what it was made under, a late one made the device again
		// in an organization erased since.
		return ErrRegistrationEnded
	}
	if held.Registration != "" && (registration == "" || grant == nil) {
		return ErrRegistrationEnded
	}
	if registration != "" && held.Registration != "" && registration != held.Registration {
		return ErrRegistrationEnded
	}
	if grant != nil && *grant != held.ReenrolmentNonce {
		// Enrolled under a permission that has been followed by another: the device that enrols under the new
		// one is the one to record.
		return ErrRegistrationEnded
	}
	return nil
}

// SharedByEveryControlPlane reports whether this ledger is kept in a store every control plane of the deployment
// reads and writes under one lock — the one place a claim on a name can be taken for all of them. A ledger kept on
// one machine is not: control planes that take turns leading would each take claims on their own, and the one that
// leads next would not see the claims the last one took (twelfth review).
func (l *Ledger) SharedByEveryControlPlane() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, shared := l.persister.(contextUpdater)
	return shared
}
