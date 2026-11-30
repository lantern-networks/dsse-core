package main

// organization_incarnation.go — each lifetime of an organization has a name of its own, and what was taken in one
// lifetime is told from what is taken in the next by that name, never by a time.
//
// ★★★ AN ERASURE TAKES THE INCARNATION IT IS OF (eighteenth review of 2026-11-20). Six rounds asked where an erasure
// of an organization stops among the issuers' claims, and each answer was a moment: when the erasure began, when the
// organization was deleted, a moment the claim store fixed once per deletion. Every one was broken by something a
// moment cannot carry — a deletion re-sent after the organization was gone made a new deletion and a new moment; a
// moment read in one database and compared in another; a moment rounded on its way between stores; a migration that
// lost the moment of an erasure in progress; a claim committed after the moment was counted. The claims were never
// "before" or "after" anything: they were of one lifetime of the organization or of another, and the stores had no
// name for a lifetime. Now they have one.
//
// The rules, which are those of any generation number:
//
//  1. An incarnation is made where the organization is made — on the node that authors the organization registry —
//     and nowhere else: an Edge that follows a control plane keeps the one it is sent. A request to change an
//     organization never sets it.
//  2. Every change to an organization keeps it. Deleting the organization keeps it with the record of the deletion;
//     making the organization again under the same id makes a new one.
//  3. A claim names the incarnation it was taken in, looked up when it is taken. An organization that is deleted
//     takes no claim; one this node holds no record of has no lifecycle here and its claims name none.
//  4. An erasure is of the incarnation its deletion record names, and takes exactly that incarnation's claims. A
//     deletion of an organization that was already gone names none, and takes nothing: re-sending a deletion after
//     its erasure completed cannot reach a claim taken since.
//  5. In the claim store, a claim holds its incarnation's row shared while it is written, and the erasure closes
//     the row before it takes the claims: a claim lands before the erasure takes it, or finds the incarnation
//     closed and is refused. Nothing is decided by a clock.
//  6. A claim, or a deletion record, made before incarnations existed names none, and no erasure takes it — the
//     safe direction: such a name stays claimed, and an administrator's permission to enrol again is the way back.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/lantern-networks/dsse-core/grantstore"
)

// newOrganizationIncarnation is a new incarnation's name: 128 random bits, never derived from a time or a count.
func newOrganizationIncarnation() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("organization incarnation: the system's random source failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// organizationLifetime is what the registry knows of an organization's lifetime, for a claim being taken in it.
type organizationLifetime struct {
	// Incarnation is the live organization's incarnation; "" when the registry holds no live record of it.
	Incarnation string
	// Deleted says the organization's deletion is recorded and no live record stands: no claim is taken in it.
	Deleted bool
	// DeletedIncarnation is the incarnation the recorded deletion deleted; "" where it names none.
	DeletedIncarnation string
	// MadeHere says the lifetime above was made by this registry rather than carried from the authoring one: a
	// node's own seed of the organization before its control plane was heard, no lifetime of the authority's.
	MadeHere bool
}

// organizationLifetimeReader is a registry that can say an organization's lifetime: the authoring stores can.
type organizationLifetimeReader interface {
	OrganizationLifetime(ctx context.Context, tenantID string) (organizationLifetime, error)
}

type carriedIncarnationKey struct{}

// withTheIncarnationsCarried is ctx for writing organizations as the authoring registry sent them: the incarnation
// each carries is kept as it is. Only an Edge applying its control plane's registry writes so (rule 1).
func withTheIncarnationsCarried(ctx context.Context) context.Context {
	return context.WithValue(ctx, carriedIncarnationKey{}, true)
}

// incarnationsAreCarried says whether ctx writes organizations as the authoring registry sent them.
func incarnationsAreCarried(ctx context.Context) bool {
	carried, _ := ctx.Value(carriedIncarnationKey{}).(bool)
	return carried
}

// theIncarnationToWrite is the incarnation a write of an organization keeps: the one carried, where the write is
// the authoring registry's own; otherwise the standing record's, or a new one where none stands (rules 1 and 2).
func theIncarnationToWrite(ctx context.Context, incoming string, standing adminTenantModel, stands bool) string {
	if incarnationsAreCarried(ctx) {
		return strings.TrimSpace(incoming)
	}
	if stands && strings.TrimSpace(standing.Incarnation) != "" {
		return strings.TrimSpace(standing.Incarnation)
	}
	return newOrganizationIncarnation()
}

// theLiveIncarnation is what the registry this node authors says of tenantID's lifetime now: the live incarnation;
// gone where the organization is deleted, or erased — a standing erasure order with no live record; and judged false
// where the registry cannot say (no registry, or one that keeps no lifetimes), so that nothing is refused on a
// question that could not be asked. An organization the registry never held is live in no incarnation ("").
func theLiveIncarnation(ctx context.Context, registry adminTenantModelRuntimeStore, tenantID string) (live string, gone, judged bool, err error) {
	tenantID = strings.TrimSpace(tenantID)
	reader, ok := registry.(organizationLifetimeReader)
	if !ok || tenantID == "" {
		return "", false, false, nil
	}
	lifetime, err := reader.OrganizationLifetime(ctx, tenantID)
	if err != nil {
		return "", false, false, err
	}
	if lifetime.Incarnation != "" {
		return lifetime.Incarnation, false, true, nil
	}
	if lifetime.Deleted {
		return "", true, true, nil
	}
	if carrier, ok := tenantModelFleetCarrier(registry); ok && tenantPurgeOrderStands(carrier, tenantID) {
		return "", true, true, nil
	}
	return "", false, true, nil
}

// theLifetimeHeldHere is the lifetime of tenantID whose records this node holds: the live organization's, or, where
// the organization is deleted here, the one its deletion deleted (live false); "" where the registry holds no record
// of a lifetime. madeHere says this registry made that lifetime rather than took it from the authoring one — on an
// Edge, its own seed of the organization before its control plane was heard. judged is false where the registry
// cannot say.
func theLifetimeHeldHere(ctx context.Context, registry adminTenantModelRuntimeStore, tenantID string) (held string, live, madeHere, judged bool, err error) {
	tenantID = strings.TrimSpace(tenantID)
	reader, ok := registry.(organizationLifetimeReader)
	if !ok || tenantID == "" {
		return "", false, false, false, nil
	}
	lifetime, err := reader.OrganizationLifetime(ctx, tenantID)
	if err != nil {
		return "", false, false, false, err
	}
	if lifetime.Incarnation != "" {
		return lifetime.Incarnation, true, lifetime.MadeHere, true, nil
	}
	return strings.TrimSpace(lifetime.DeletedIncarnation), false, lifetime.MadeHere, true, nil
}

// anOrderIsOfTheLifetimeHeldHere says an erasure order of the lifetime ordered erases what this node holds, of the
// lifetime held: only that lifetime's (final review of 2026-11-20), whoever made it. Where this node holds no
// lifetime of the organization, there is no other lifetime's for the order to take. An order naming no lifetime
// erases nothing where one is held.
func anOrderIsOfTheLifetimeHeldHere(ordered, held string) bool {
	ordered, held = strings.TrimSpace(ordered), strings.TrimSpace(held)
	return held == "" || (ordered != "" && ordered == held)
}

// anErasureIsApprovedFor says the configuration is signed and carries the operator's order to erase tenantID's
// lifetime incarnation: the one thing that lets a node erase that lifetime (final review of 2026-11-20).
func anErasureIsApprovedFor(payload configBundlePayload, tenantID, incarnation string) bool {
	tenantID, incarnation = strings.TrimSpace(tenantID), strings.TrimSpace(incarnation)
	if !payload.signatureVerified || payload.Tenants == nil || tenantID == "" || incarnation == "" {
		return false
	}
	for _, order := range payload.Tenants.PurgeOrders {
		if strings.TrimSpace(order.TenantID) == tenantID && strings.TrimSpace(order.Incarnation) == incarnation {
			return true
		}
	}
	return false
}

// theOrganizationIsGone says whether the registry holds tenantID as deleted or erased.
func theOrganizationIsGone(ctx context.Context, registry adminTenantModelRuntimeStore, tenantID string) (bool, error) {
	_, gone, _, err := theLiveIncarnation(ctx, registry, tenantID)
	return gone, err
}

// aGrantIsOfTheLiveOrganization holds a grant to the lifetime of its organization that is live: refused (410) where
// the organization is deleted or erased, and (409) where the grant names another incarnation than the live one — the
// organization was deleted and made again since (rule 4, for grants). It answers the status to refuse with.
func aGrantIsOfTheLiveOrganization(ctx context.Context, registry adminTenantModelRuntimeStore, g grantstore.Grant) (int, error) {
	live, gone, judged, err := theLiveIncarnation(ctx, registry, g.TenantID)
	switch {
	case err != nil:
		return http.StatusServiceUnavailable, fmt.Errorf("the organization registry could not be read")
	case !judged:
		return http.StatusOK, nil
	case gone:
		return http.StatusGone, fmt.Errorf("the grant names an organization that was deleted")
	case strings.TrimSpace(g.TenantIncarnation) != live:
		return http.StatusConflict, fmt.Errorf("the grant is of another lifetime of the organization than the live one")
	}
	return http.StatusOK, nil
}
