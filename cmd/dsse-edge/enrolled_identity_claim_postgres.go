package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	enrolledinventory "github.com/lantern-networks/dsse-core/enrolledinventory"
	migrationstore "github.com/lantern-networks/dsse-core/migrations"
)

// enrolled_identity_claim_postgres.go — one-time consumption of a device identity, decided in one place.
//
// ★ EVERY ISSUER WAS ANSWERING FROM ITS OWN MEMORY (2026-08-13, twenty-fourth review). "Has this identity
// already enrolled?" came from an in-memory ledger saved back as a whole blob, so two Edges holding a device
// CA each answered from the state they happened to load and the second issued a certificate for a name the
// first had already used. Giving each node its own file made it worse, not better: the markers then cannot
// reach each other at all.
//
// A conditional UPDATE is what a one-time decision looks like when more than one process can take it. The
// grant counter is the administrator's permission to enrol again, and it is the same rule the in-memory merge
// applies — a claim may only be taken under a grant NEWER than the one the standing claim was taken under —
// so a re-imaged machine still gets back in through the operator, and two racing issuers under the same grant
// produce exactly one winner because exactly one UPDATE reports a row.
type postgresEnrolledIdentityClaims struct {
	db     *sql.DB
	nodeID string
	// lifetimes is the organization registry this node authors, asked which incarnation a claim is taken in
	// (organization_incarnation.go). nil: this node holds no registry, and its claims name no incarnation.
	lifetimes organizationLifetimeReader
}

const enrolledIdentityClaimTimeout = 5 * time.Second

// ClaimIdentity records that this node is issuing for (tenant, identity) under grant. It reports whether the
// claim was taken: false means somebody already holds it under this grant or a newer one, which is a refusal to
// issue rather than an error.
//
// ★ THIS TABLE IS FOR ISSUERS WITHOUT A CONTROL PLANE, AND IT IS OF NO REGISTRATION (eleventh review of
// 2026-11-20). An Edge that follows a control plane takes its claim on the control plane's entry for the name
// (enrolledinventory.Ledger.ClaimForAnIssuer), with the registration. Issuers that take their claims here keep
// ledgers of their own, each naming its own registrations, so a registration here would let each take a claim
// the other holds: the claim stays the organization, the name and the permission, and registration is passed
// back as it was sent.
func (c postgresEnrolledIdentityClaims) ClaimIdentity(ctx context.Context, tenantID, identity, registration string, grant int) (bool, string, error) {
	if c.db == nil {
		return false, "", fmt.Errorf("enrolled identity claims: no database")
	}
	tenantID, identity = canonicalClaimTenant(tenantID), strings.TrimSpace(identity)
	if identity == "" {
		return false, "", fmt.Errorf("enrolled identity claims: identity is required")
	}
	// A claim names its organization, here as on a control plane's ledger (fifteenth review of 2026-11-20): one of no
	// organization is of nobody to give back, and no erasure of an organization takes it.
	if tenantID == "" {
		return false, "", fmt.Errorf("enrolled identity claims: the organization the device enrols into is required")
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledIdentityClaimTimeout)
	defer cancel()
	// ★ IN THE INCARNATION OF THE ORGANIZATION IT IS TAKEN IN (eighteenth review of 2026-11-20). A claim names the
	// lifetime of its organization, so an erasure takes exactly the claims of the lifetime it is of — never one of
	// the organization made again — and nothing is decided by when the claim was taken (organization_incarnation.go).
	lifetime, err := c.lifetimeOf(ctx, tenantID)
	if err != nil {
		return false, "", err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", fmt.Errorf("claim identity %q: %w", identity, err)
	}
	defer tx.Rollback() //nolint:errcheck // committed below; rollback is the failure path
	if err := theIncarnationTakesClaims(ctx, tx, tenantID, lifetime.Incarnation); err != nil {
		return false, "", fmt.Errorf("claim identity %q: %w", identity, err)
	}
	// INSERT when nobody holds it; UPDATE only when this grant is strictly newer than the standing one. The
	// WHERE on the conflict path is what makes this atomic: PostgreSQL evaluates it while holding the row.
	res, err := tx.ExecContext(ctx, enrolledIdentityClaimUpsert, tenantID, strings.ToLower(identity), grant, c.nodeID, lifetime.Incarnation)
	if err != nil {
		return false, "", fmt.Errorf("claim identity %q: %w", identity, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		// A driver that cannot report this cannot be read as success: issuing on an unknown outcome is the
		// thing the claim exists to prevent.
		return false, "", fmt.Errorf("claim identity %q: the database did not report whether the claim was taken: %w", identity, err)
	}
	if err := tx.Commit(); err != nil {
		return false, "", fmt.Errorf("claim identity %q: %w", identity, err)
	}
	return n > 0, registration, nil
}

// lifetimeOf is the lifetime of tenantID a claim is taken in. An organization whose deletion is recorded takes no
// claim: that is an error, and the enrolment is refused before anything is issued.
func (c postgresEnrolledIdentityClaims) lifetimeOf(ctx context.Context, tenantID string) (organizationLifetime, error) {
	if c.lifetimes == nil {
		return organizationLifetime{}, nil
	}
	lifetime, err := c.lifetimes.OrganizationLifetime(ctx, tenantID)
	if err != nil {
		return organizationLifetime{}, fmt.Errorf("the organization %q could not be read, so no claim is taken: %w", tenantID, err)
	}
	if lifetime.Deleted {
		return organizationLifetime{}, fmt.Errorf("the organization %q is deleted: no device enrols into it", tenantID)
	}
	return lifetime, nil
}

// errTheIncarnationIsClosed says that an erasure has closed the incarnation a claim was to be taken in.
var errTheIncarnationIsClosed = fmt.Errorf("the organization was erased in this incarnation, and takes no claim")

// theIncarnationTakesClaims holds, in tx, the row of tenantID's incarnation shared until tx ends, and refuses when an
// erasure has closed it: an erasure closes the row before it takes the incarnation's claims, waiting for every claim
// that holds it, so a claim either lands before the erasure takes it or is refused here. A claim of no incarnation
// holds nothing (organization_incarnation.go, rule 5).
func theIncarnationTakesClaims(ctx context.Context, tx *sql.Tx, tenantID, incarnation string) error {
	if strings.TrimSpace(incarnation) == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO enrolled_identity_claim_incarnations (tenant_id, incarnation) VALUES ($1, $2)
		ON CONFLICT (tenant_id, incarnation) DO NOTHING`, tenantID, incarnation); err != nil {
		return err
	}
	var closed bool
	if err := tx.QueryRowContext(ctx, `SELECT closed_at IS NOT NULL FROM enrolled_identity_claim_incarnations
		WHERE tenant_id = $1 AND incarnation = $2 FOR SHARE`, tenantID, incarnation).Scan(&closed); err != nil {
		return err
	}
	if closed {
		return errTheIncarnationIsClosed
	}
	return nil
}

// enrolledIdentityClaimUpsert takes a claim: $1 tenant, $2 identity, $3 grant, $4 claimant, $5 the incarnation of
// the organization it is taken in ("" for none).
const enrolledIdentityClaimUpsert = `INSERT INTO enrolled_identity_claims (tenant_id, identity, reenrolment_grant, claimed_at, claimed_by, incarnation)
	 VALUES ($1, $2, $3, now(), $4, NULLIF($5, ''))
	 ON CONFLICT (tenant_id, identity) DO UPDATE
	   SET reenrolment_grant = EXCLUDED.reenrolment_grant, claimed_at = now(), claimed_by = EXCLUDED.claimed_by,
	       incarnation = EXCLUDED.incarnation
	   WHERE enrolled_identity_claims.reenrolment_grant < EXCLUDED.reenrolment_grant`

// setupPostgresEnrolledIdentityClaims applies migration 035 and returns the claim.
//
// The migration is applied HERE rather than assumed, for the reason every other component here applies its
// own: an Edge given a DSN whose schema predates this table would otherwise fail on the first enrolment of
// the deployment — the moment furthest from anyone watching a startup log.
func setupPostgresEnrolledIdentityClaims(ctx context.Context, db *sql.DB, migrationDir string, runMigrations bool, nodeID string) (postgresEnrolledIdentityClaims, error) {
	if db == nil {
		return postgresEnrolledIdentityClaims{}, fmt.Errorf("enrolled identity claims require -postgres-dsn")
	}
	if runMigrations {
		migrations, err := migrationstore.LoadDir(migrationDir)
		if err != nil {
			return postgresEnrolledIdentityClaims{}, fmt.Errorf("load enrolled identity claim migrations: %w", err)
		}
		migrations, err = selectPostgresComponentMigrations(migrations, "enrolled identity claims",
			postgresEnrolledIdentityClaimMigrationVersions()...)
		if err != nil {
			return postgresEnrolledIdentityClaims{}, err
		}
		if err := migrationstore.Apply(ctx, db, migrations); err != nil {
			return postgresEnrolledIdentityClaims{}, fmt.Errorf("apply enrolled identity claim migrations: %w", err)
		}
	}
	return postgresEnrolledIdentityClaims{db: db, nodeID: nodeID}, nil
}

// ReleaseIdentity gives back a claim this node took and could not honour. It only removes a claim at the SAME
// grant it was taken under, so it can never undo a newer administrator decision that arrived in between.
func (c postgresEnrolledIdentityClaims) ReleaseIdentity(ctx context.Context, tenantID, identity, _ string, grant int) error {
	if c.db == nil {
		return fmt.Errorf("enrolled identity claims: no database")
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledIdentityClaimTimeout)
	defer cancel()
	_, err := c.db.ExecContext(ctx,
		`DELETE FROM enrolled_identity_claims
		  WHERE tenant_id = $1 AND identity = $2 AND reenrolment_grant = $3 AND claimed_by = $4`,
		canonicalClaimTenant(tenantID), strings.ToLower(strings.TrimSpace(identity)), grant, c.nodeID)
	if err != nil {
		return fmt.Errorf("release claim on %q: %w", identity, err)
	}
	return nil
}

// ForgetTheClaimsOfAnIncarnation closes tenantID's incarnation and takes its claims, whichever node wrote them — a
// release's taker, an offer at start-up written as "<node> (backfill)", another issuer — in one transaction. The
// close waits for every claim holding the incarnation's row, so the claims it takes are every one that landed, and a
// claim after it is refused (theIncarnationTakesClaims). A claim of another incarnation — of the organization made
// again — is not of this erasure, however often it is run or re-sent (organization_incarnation.go, rules 4 and 5).
//
// It is the only erasure of the table: the erasure of an organization's rows across the database leaves it to this
// (admin_tenant_purge.go; fourteenth review of 2026-11-20: that erasure took them by organization alone).
func (c postgresEnrolledIdentityClaims) ForgetTheClaimsOfAnIncarnation(ctx context.Context, tenantID, incarnation string) error {
	if c.db == nil {
		return fmt.Errorf("enrolled identity claims: no database")
	}
	tenantID, incarnation = canonicalClaimTenant(tenantID), strings.TrimSpace(incarnation)
	if incarnation == "" {
		return nil // no incarnation named: nothing is of this erasure (rule 6)
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledIdentityClaimTimeout)
	defer cancel()
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("take the claims of erased organization %q: %w", tenantID, err)
	}
	defer tx.Rollback() //nolint:errcheck // committed below; rollback is the failure path
	if _, err := tx.ExecContext(ctx, `INSERT INTO enrolled_identity_claim_incarnations (tenant_id, incarnation, closed_at)
		VALUES ($1, $2, now())
		ON CONFLICT (tenant_id, incarnation) DO UPDATE
		  SET closed_at = COALESCE(enrolled_identity_claim_incarnations.closed_at, EXCLUDED.closed_at)`, tenantID, incarnation); err != nil {
		return fmt.Errorf("close the incarnation of erased organization %q: %w", tenantID, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM enrolled_identity_claims WHERE tenant_id = $1 AND incarnation = $2`,
		tenantID, incarnation); err != nil {
		return fmt.Errorf("take the claims of erased organization %q: %w", tenantID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("take the claims of erased organization %q: %w", tenantID, err)
	}
	return nil
}

// ClaimsOfAnIncarnation counts, where the claims are, the claims of tenantID taken in incarnation: the purge asks it
// of the claim store itself, not of the administrators' database, which may be another (sixteenth review of
// 2026-11-20).
func (c postgresEnrolledIdentityClaims) ClaimsOfAnIncarnation(ctx context.Context, tenantID, incarnation string) (int64, error) {
	if c.db == nil {
		return 0, fmt.Errorf("enrolled identity claims: no database")
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledIdentityClaimTimeout)
	defer cancel()
	var n int64
	err := c.db.QueryRowContext(ctx, `SELECT count(*) FROM enrolled_identity_claims WHERE tenant_id = $1 AND incarnation = $2`,
		canonicalClaimTenant(tenantID), strings.TrimSpace(incarnation)).Scan(&n)
	if isUndefinedTableError(err) {
		return 0, nil
	}
	return n, err
}

// ClaimsOfNoIncarnation counts tenantID's claims that name no incarnation — taken before incarnations existed, or
// where no registry was held — which no erasure takes (organization_incarnation.go, rule 6).
func (c postgresEnrolledIdentityClaims) ClaimsOfNoIncarnation(ctx context.Context, tenantID string) (int64, error) {
	if c.db == nil {
		return 0, fmt.Errorf("enrolled identity claims: no database")
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledIdentityClaimTimeout)
	defer cancel()
	var n int64
	err := c.db.QueryRowContext(ctx, `SELECT count(*) FROM enrolled_identity_claims WHERE tenant_id = $1 AND (incarnation IS NULL OR incarnation = '')`,
		canonicalClaimTenant(tenantID)).Scan(&n)
	if isUndefinedTableError(err) {
		return 0, nil
	}
	return n, err
}

// BackfillClaims records identities this node already knows to be enrolled.
//
// ★ CREATING THE TABLE DOES NOT POPULATE IT (2026-08-13, twenty-fifth review). Every identity enrolled before
// the shared claim existed has no row, so a NEW issuer — which has no local marker for it either — takes the
// empty claim and issues a certificate for a name already in use. The original issuer still refuses from its
// own marker, which is exactly what makes the gap invisible from wherever you happen to be standing.
//
// ★ IT RAISES A STALE GRANT RATHER THAN LEAVING IT (2026-08-13, twenty-sixth review). DO NOTHING looked
// conservative and was the opposite: a node whose ledger predates a re-enrolment backfills grant 0 first, the
// node that knows about grant 1 then does nothing, and the row stays at 0 — after which a ClaimIdentity under
// grant 1 SUCCEEDS and issues a second certificate under a permission that was already spent. The condition is
// the same one ClaimIdentity uses, so a grant only ever moves forward and an operator's re-arm cannot be
// undone by a restart.
func (c postgresEnrolledIdentityClaims) BackfillClaims(ctx context.Context, claims []enrolledinventory.IdentityClaim) (int, error) {
	if c.db == nil {
		return 0, fmt.Errorf("enrolled identity claims: no database")
	}
	if len(claims) == 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledIdentityClaimTimeout*time.Duration(1+len(claims)/50))
	defer cancel()
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("backfill identity claims: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // committed below; rollback is the failure path
	inserted := 0
	// Each organization's lifetime is read once, and its incarnation's row held for the rest of the transaction: an
	// offer in an incarnation an erasure has closed is not written, and one in an organization whose deletion is
	// recorded is not either — the erasure of it is taking, or has taken, its claims (organization_incarnation.go).
	type offerable struct {
		incarnation string
		takes       bool
	}
	lifetimes := map[string]offerable{}
	for _, cl := range claims {
		tenant := canonicalClaimTenant(cl.TenantID)
		if tenant == "" {
			// A device enrolled with no organization — one seeded before organizations were named — is no claim
			// of anybody's here, and is not counted as carried over (fifteenth review of 2026-11-20). Permitting it
			// to enrol again, in an organization, is how it is claimed.
			continue
		}
		o, read := lifetimes[tenant]
		if !read {
			o.takes = true
			if c.lifetimes != nil {
				lifetime, lerr := c.lifetimes.OrganizationLifetime(ctx, tenant)
				if lerr != nil {
					return inserted, fmt.Errorf("backfill claims of %q: the organization could not be read: %w", tenant, lerr)
				}
				o.incarnation, o.takes = lifetime.Incarnation, !lifetime.Deleted
			}
			if o.takes {
				switch err := theIncarnationTakesClaims(ctx, tx, tenant, o.incarnation); {
				case errors.Is(err, errTheIncarnationIsClosed):
					o.takes = false
				case err != nil:
					return inserted, fmt.Errorf("backfill claims of %q: %w", tenant, err)
				}
			}
			lifetimes[tenant] = o
		}
		if !o.takes {
			continue
		}
		res, xerr := tx.ExecContext(ctx, enrolledIdentityClaimUpsert,
			tenant, strings.ToLower(strings.TrimSpace(cl.Identity)), cl.Grant, c.nodeID+" (backfill)", o.incarnation)
		if xerr != nil {
			return inserted, fmt.Errorf("backfill claim on %q: %w", cl.Identity, xerr)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
	}
	if cerr := tx.Commit(); cerr != nil {
		return 0, fmt.Errorf("backfill identity claims: %w", cerr)
	}
	return inserted, nil
}

// Tenant IDs are exact, case-distinct identities. Only surrounding whitespace is
// removed; lowercasing would merge separate organizations' one-time claims.
func canonicalClaimTenant(tenantID string) string {
	return strings.TrimSpace(tenantID)
}

// ensureIdentityClaimBarrier records — or requires — that the EXISTING fleet has been imported into the claim.
//
// contributed is how many identities THIS node just backfilled. A node that contributed some has evidence it
// held part of the legacy fleet, and may declare the migration finished. A node that contributed none has no
// such evidence: during a rolling upgrade that is exactly the new issuer, whose ledger holds no markers, and
// letting it declare would end the migration before the node holding the fleet had run.
//
// freshDeployment is the operator saying there is no fleet to migrate. It is a one-time statement about
// history, not a standing security property — unlike the -enroll-sole-issuer flag this thread removed, which
// asserted something no one could check and that stayed true or false forever.
func ensureIdentityClaimBarrier(ctx context.Context, db *sql.DB, knownEnrolled int, nodeID string, freshDeployment bool) error {
	if db == nil {
		return fmt.Errorf("the identity claim barrier needs a database")
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledIdentityClaimTimeout)
	defer cancel()
	var completedBy string
	var identities int
	err := db.QueryRowContext(ctx, `SELECT completed_by, identities FROM enrolled_identity_claim_barrier WHERE id`).
		Scan(&completedBy, &identities)
	if err == nil {
		log.Printf("enroll: the identity-claim migration is complete (declared by %q, %d identity(ies)) — issuing is permitted",
			completedBy, identities)
		return nil
	}
	if err != sql.ErrNoRows {
		return fmt.Errorf("read the identity claim barrier: %w", err)
	}
	reason, mayDeclare := identityClaimBarrierDecision(knownEnrolled, freshDeployment)
	if !mayDeclare {
		return fmt.Errorf("this Edge issues device certificates, and the deployment's existing identities have " +
			"NOT been imported into the shared claim yet. This node contributed none — its enrolled inventory " +
			"holds no completed enrolments — so it cannot be the one to say the migration is finished: during a " +
			"rolling upgrade that is exactly the new node, and declaring here would end the migration before the " +
			"node holding the fleet has run. Start the Edge that HAS the enrolments first, or pass " +
			"-enrol-claim-fresh-deployment if this deployment has never enrolled anything")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO enrolled_identity_claim_barrier (id, completed_by, identities, reason)
		 VALUES (true, $1, $2, $3) ON CONFLICT (id) DO NOTHING`, nodeID, knownEnrolled, reason); err != nil {
		return fmt.Errorf("record the identity claim barrier: %w", err)
	}
	log.Printf("enroll: identity-claim migration declared complete by this node (%s, %d identity(ies))", reason, knownEnrolled)
	return nil
}

// identityClaimBarrierDecision is WHO may declare the migration finished, and why.
//
// A named decision rather than a switch inside the database call, so the rule can be exercised without a
// database and the test calls the same thing the product does — an earlier version of that test
// re-implemented the condition beside it, which asserts that two copies of an expression agree.
// knownEnrolled is how many identities this node KNOWS are already enrolled — deliberately NOT how many rows
// its backfill inserted. A deployment whose previous release already wrote claim rows inserts none on
// upgrade, and answering the barrier with that number refused startup to the only Edge that could satisfy it.
func identityClaimBarrierDecision(knownEnrolled int, freshDeployment bool) (reason string, mayDeclare bool) {
	switch {
	case knownEnrolled > 0:
		// It holds part of the legacy fleet and has just offered it. Evidence, not a claim.
		return "backfilled from this node's enrolled inventory", true
	case freshDeployment:
		// The operator states there is no fleet. A one-time statement about history, which the barrier row
		// then makes permanent so nobody has to make it again.
		return "operator declared a new deployment with no fleet to migrate", true
	default:
		// The rolling-upgrade case: a new node, an empty ledger, nothing to contribute and no standing to end
		// the migration.
		return "", false
	}
}
