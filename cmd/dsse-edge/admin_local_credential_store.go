package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// First-party admin account onboarding + auth (proprietary control plane). The SaaS issues admin credentials
// itself: an owner invites by email -> single-use short-lived activation link -> the user sets a password and
// enrolls TOTP 2FA -> steady-state login is email + password + TOTP. Coexists with per-tenant IdP federation.
// See docs/admin_first_party_account_onboarding_design.md.

const (
	credentialStatusPending   = "pending_activation"
	credentialStatusActive    = "active"
	credentialStatusSuspended = "suspended"

	totpDigits       = 6
	totpPeriod       = 30 // seconds
	totpSkewSteps    = 1  // accept the previous/next step (clock skew)
	maxFailedLogins  = 5
	loginLockWindow  = 15 * time.Minute
	activationTTL    = 24 * time.Hour
	recoveryCodes    = 8
	minPasswordChars = 12

	// productionBcryptCost is what a real deployment hashes with. 12 is the number under review, and it is a
	// CONSTANT so that the test override below cannot move it: the risk of making hashing cheap for tests is
	// that it quietly becomes cheap for everyone, and that failure has no symptom until someone dumps the
	// store.
	productionBcryptCost = 12
)

// bcryptCost is the cost actually used. A var, and the only reason is the local CI gate.
//
// ★ MEASURED, 2026-08-10: cmd/edge's test suite took ~50 s of a push, and ~41 s of that was nine tests in the
// admin-account and credential paths — each of them hashing passwords at cost 12, which is ~0.3 s a hash by
// design. Those nine were the dominant cost of the pre-push gate on nearly every push, because oss is a
// dependency of main and any oss change invalidates this package's cached results.
//
// Lowering it for tests loses no coverage: not one of those tests asserts anything about how EXPENSIVE the
// hash is. What they exercise is the lifecycle around it. The one property that would be lost — that
// production hashes at a real cost — is asserted directly instead, by a test on productionBcryptCost, which
// is the honest place for it.
var bcryptCost = productionBcryptCost

// --- TOTP (RFC 6238, HMAC-SHA1, 6 digits, 30s period) -----------------------------------------------------

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// newTOTPSecret returns a fresh base32 TOTP shared secret (160 bits).
func newTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return totpBase32.EncodeToString(buf), nil
}

// totpCodeAt computes the TOTP code for a secret at a unix time-step counter.
func totpCodeForCounter(secret string, counter uint64) (string, error) {
	key, err := totpBase32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return "", fmt.Errorf("invalid totp secret")
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset]&0x7f) << 24) | (uint32(sum[offset+1]) << 16) | (uint32(sum[offset+2]) << 8) | uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < totpDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", totpDigits, value%mod), nil
}

// totpVerify checks a code against the secret, tolerating +/- totpSkewSteps of clock skew. It returns the
// time-step counter the code matched (so the caller can record it for replay protection, RFC 6238) and
// whether any step matched. The returned counter is meaningful only when ok is true.
func totpVerify(secret, code string, now time.Time) (matched uint64, ok bool) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return 0, false
	}
	counter := uint64(now.Unix()) / totpPeriod
	for d := -totpSkewSteps; d <= totpSkewSteps; d++ {
		step := counter + uint64(d)
		want, err := totpCodeForCounter(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// totpProvisioningURI builds the otpauth:// URI a TOTP authenticator app imports (rendered as a QR client-side).
func totpProvisioningURI(secret, account, issuer string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", totpDigits))
	q.Set("period", fmt.Sprintf("%d", totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// --- password ---------------------------------------------------------------------------------------------

func hashPassword(pw string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

func passwordMatches(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

// validatePasswordPolicy enforces a minimal password policy (length; not the email/local-part).
func validatePasswordPolicy(pw, email string) error {
	if len(pw) < minPasswordChars {
		return fmt.Errorf("password must be at least %d characters", minPasswordChars)
	}
	if strings.EqualFold(strings.TrimSpace(pw), strings.TrimSpace(email)) {
		return fmt.Errorf("password must not equal the email address")
	}
	return nil
}

// --- credential + store -----------------------------------------------------------------------------------

type localAdminCredential struct {
	PrincipalID         string
	TenantID            string
	Email               string
	Roles               []string
	Status              string
	PasswordHash        string
	TOTPSecret          string
	TOTPEnrolled        bool
	RecoveryCodeHashes  []string
	FailedAttempts      int
	LockedUntil         time.Time
	ActivationTokenHash string
	ActivationExpiresAt time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
	// LastLoginAt is the latest recorded session issuance for this first-party account.
	LastLoginAt time.Time
	// LastTOTPCounter is the TOTP time-step of the most recently CONSUMED code (RFC 6238 replay
	// protection): a code whose matched step is <= this is rejected as a replay, so a captured 6-digit code
	// cannot be reused within its validity window, including after a restart with durable credentials.
	// A newly enrolled TOTP secret starts a separate counter history.
	LastTOTPCounter uint64
	// Revision is the PostgreSQL optimistic concurrency token; zero means a new row.
	Revision int64
}

func (c *localAdminCredential) locked(now time.Time) bool {
	return !c.LockedUntil.IsZero() && now.Before(c.LockedUntil)
}

// credentialPersistence is an optional durable backing store. When set, the in-memory store loads all
// credentials on startup and write-through mirrors every mutation so accounts survive a restart. Implemented
// by postgresCredentialPersistence on the control plane (admin auth authority).
type credentialPersistence interface {
	LoadAll(ctx context.Context) ([]*localAdminCredential, error)
	Upsert(ctx context.Context, cred *localAdminCredential) error
	// Delete removes the observed generation durably; PostgreSQL rejects stale revisions.
	Delete(ctx context.Context, tenantID, email string, revision int64) error
}

// Shared storage updates only the sign-in timestamp and serves the account
// list from the current database view on every control plane.
type sharedAccountActivity interface {
	recordSignIn(context.Context, *localAdminCredential, time.Time) (time.Time, error)
	listAccounts(context.Context, string) ([]adminAccountSummary, error)
}

// localAdminCredentialStore is the first-party admin credential store. Concurrency-safe. `issuer` labels the
// TOTP otpauth URI. `persistence` (optional) makes it durable across restarts.
type localAdminCredentialStore struct {
	mu                      sync.Mutex
	byEmail                 map[string]*localAdminCredential
	issuer                  string
	persistence             credentialPersistence
	pendingLoginRestriction map[string]bool
	authority               atomic.Pointer[map[credentialAuthorityKey]credentialAuthorityRecord]
}

func newLocalAdminCredentialStore(issuer string) *localAdminCredentialStore {
	if strings.TrimSpace(issuer) == "" {
		issuer = "Lantern DSSE"
	}
	return &localAdminCredentialStore{byEmail: map[string]*localAdminCredential{}, issuer: issuer}
}

// newLocalAdminCredentialStoreWithPersistence builds a store backed by a durable persistence layer, loading
// any previously-persisted credentials so a restart preserves accounts. persistence may be nil (in-memory).
func newLocalAdminCredentialStoreWithPersistence(issuer string, persistence credentialPersistence) (*localAdminCredentialStore, error) {
	s := newLocalAdminCredentialStore(issuer)
	s.persistence = persistence
	if persistence != nil {
		ctx, cancel := context.WithTimeout(context.Background(), credentialPersistenceTimeout)
		defer cancel()
		creds, err := persistence.LoadAll(ctx)
		if err != nil {
			return nil, fmt.Errorf("load persisted admin credentials: %w", err)
		}
		for _, c := range creds {
			s.byEmail[credentialEmailKey(c.Email)] = c
		}
		log.Printf("first-party admin credentials: loaded %d account(s) from the durable store", len(creds))
	}
	s.publishAuthorityLocked()
	return s, nil
}

const credentialPersistenceTimeout = 5 * time.Second

var errCredentialConflict = errors.New("administrator credential changed concurrently")

var errCredentialPersistence = fmt.Errorf("admin credential storage is unavailable")

// persistLocked publishes a candidate only after the durable store accepts it.
// Authentication failure counters may already be in memory: keep those restrictions
// even during an outage, but never issue a successful login after a failed save.
func (s *localAdminCredentialStore) persistLocked(cred *localAdminCredential) error {
	if s.persistence != nil {
		ctx, cancel := context.WithTimeout(context.Background(), credentialPersistenceTimeout)
		defer cancel()
		if err := s.persistence.Upsert(ctx, cred); err != nil {
			log.Printf("admin credential persistence failed: %v", err)
			if s.byEmail[credentialEmailKey(cred.Email)] == cred && !errors.Is(err, errCredentialConflict) {
				if s.pendingLoginRestriction == nil {
					s.pendingLoginRestriction = make(map[string]bool)
				}
				s.pendingLoginRestriction[credentialEmailKey(cred.Email)] = true
			}
			s.refreshConflictLocked(ctx, err)
			return errCredentialPersistence
		}
	}
	delete(s.pendingLoginRestriction, credentialEmailKey(cred.Email))
	previous := s.byEmail[credentialEmailKey(cred.Email)]
	s.byEmail[credentialEmailKey(cred.Email)] = cred
	if previous == nil || previous.PrincipalID != cred.PrincipalID || previous.TenantID != cred.TenantID || previous.Status != cred.Status || !slices.Equal(previous.Roles, cred.Roles) {
		s.publishAuthorityLocked()
	}
	return nil
}

// Refresh only for a subsequent request; never retry a destructive/security mutation.
// The caller holds s.mu and supplies the operation's bounded context.
func (s *localAdminCredentialStore) refreshConflictLocked(ctx context.Context, err error) {
	if !errors.Is(err, errCredentialConflict) {
		return
	}
	rows, loadErr := s.persistence.LoadAll(ctx)
	if loadErr != nil {
		log.Printf("admin credential conflict refresh failed: %v", loadErr)
		return
	}
	fresh := make(map[string]*localAdminCredential, len(rows))
	for _, row := range rows {
		fresh[credentialEmailKey(row.Email)] = row
	}
	s.byEmail = fresh
	s.publishAuthorityLocked()
}

func credentialEmailKey(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

func randomToken(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return totpBase32.EncodeToString(buf), nil
}

// Invite creates (or re-invites) a pending admin credential for an email and returns a single-use activation
// token (the raw token is returned once; only its hash is stored).
// errCredentialBelongsToAnotherTenant reports an invite for an address that is already an administrator
// somewhere else. Distinct so the route can answer 409 (a collision the caller can see and reason about)
// rather than 400 (a malformed request, which it is not) — and so that no caller can mistake it for
// "the invite failed, try again".
var errCredentialBelongsToAnotherTenant = fmt.Errorf("this email address is already an administrator in another organization")

// errCredentialAlreadyInUse reports an invite for an address that is already a signed-up administrator HERE.
//
// ★★ AN INVITATION DOES NOT TAKE AN ACCOUNT OVER (2026-12-11, found while writing the Administrators and
// Operators help). Re-inviting an address in this organization was meant for one thing — reissuing a lost
// activation link before it is used — and it did that to every account it was pointed at. Inviting the address
// of an ACTIVE administrator blanked their password and authenticator, put them back to "invited", and handed
// the new link to whoever clicked: one administrator (or one operator, on the Operators screen) could take a
// colleague's account, act under their name, and lock them out, with a screen that said "invited". Only an
// account still waiting for its first sign-in is reissued now; an account in use is removed first, which is a
// separate act the screen confirms, the audit records, and the last-administrator guard watches.
var errCredentialAlreadyInUse = fmt.Errorf("this address is already an administrator here and has signed in; to give them a new link, remove the account first and invite the address again")

func (s *localAdminCredentialStore) Invite(email, tenantID, principalID string, roles []string, now time.Time) (string, error) {
	key := credentialEmailKey(email)
	if key == "" || !strings.Contains(key, "@") {
		return "", fmt.Errorf("a valid email is required")
	}
	rawToken, err := randomToken(32)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cred := cloneCredential(s.byEmail[key])
	// ★ AN EMAIL BELONGS TO A TENANT, AND AN INVITE MAY NOT MOVE IT (2026-08-15). This wrote the caller's
	// tenant, roles and a blank password over whatever was already here, so inviting an address that already
	// belonged to ANOTHER organization silently moved that administrator into the caller's: same principal,
	// new tenant, password erased, roles replaced, and a 201 saying it worked. Measured on the lab, both
	// directions. Inviting roles:["admin"] does not require admin.tenant.admin, so an ordinary tenant admin
	// could do it knowing nothing but the address.
	//
	// Refused HERE rather than in the route, because the route is not the only way in and the next caller
	// would open the same hole again. Re-inviting an address that is already in THIS tenant stays allowed —
	// that is how a lost activation link is reissued.
	if cred != nil && cred.TenantID != "" && strings.TrimSpace(cred.TenantID) != strings.TrimSpace(tenantID) {
		return "", errCredentialBelongsToAnotherTenant
	}
	// ★ A SUSPENDED INVITATION IS INVITED AGAIN (0.5.2). An account suspended before anyone signed in to it could
	// not be reactivated (it has no password or authenticator) and could not be invited again (it was "in use"),
	// so the only way forward was to delete it and invite the address afresh. Nobody has signed in to it, so a new
	// link takes nothing from anybody: it is reissued like any pending invitation, and the account is pending
	// again. An account that completed activation stays refused, suspended or not.
	if cred != nil && cred.Status != "" && cred.Status != credentialStatusPending && !credentialNeverActivatedSuspension(cred) {
		return "", errCredentialAlreadyInUse
	}
	if cred == nil {
		cred = &localAdminCredential{Email: key, CreatedAt: now.UTC()}
	}
	cred.TenantID = tenantID
	// ★★★ A RE-INVITE REISSUES A LINK; IT DOES NOT MAKE A NEW PERSON (2026-08-20, measured on the lab — and
	// this is the cause of a GOTCHA that had been written down as a rule to work around).
	//
	// Re-inviting an address already in this organization is deliberately allowed: it is how a lost activation
	// link is reissued. But it also overwrote the principal id with a freshly minted one, while the principal
	// ALREADY RECORDED for that person keeps the old one. Their identity in this system is (organization, IdP,
	// subject) — the database says so with a unique index on exactly those three — so the next sign-in tried to
	// insert a SECOND principal for the same person, the index refused, and the customer's screen showed
	//
	//     pq: duplicate key value violates unique constraint "admin_principals_subject_unique_idx"
	//
	// From then on that administrator could never sign in again. Measured on a real customer account
	// (tenant_acme) while setting up a cross-tenant isolation run: two ids for one person, an invite apart.
	if strings.TrimSpace(cred.PrincipalID) == "" {
		cred.PrincipalID = principalID
	}
	cred.Roles = append([]string(nil), roles...)
	cred.Status = credentialStatusPending
	cred.PasswordHash = ""
	cred.TOTPSecret = ""
	cred.LastTOTPCounter = 0
	cred.TOTPEnrolled = false
	cred.FailedAttempts = 0
	cred.LockedUntil = time.Time{}
	cred.ActivationTokenHash = adminTokenHash(rawToken)
	cred.ActivationExpiresAt = now.UTC().Add(activationTTL)
	cred.UpdatedAt = now.UTC()
	if err := s.persistLocked(cred); err != nil {
		return "", err
	}
	return rawToken, nil
}

// credentialNeverActivatedSuspension reports an account that was suspended before anyone completed its activation:
// no authenticator was ever enrolled, so nobody has signed in to it.
func credentialNeverActivatedSuspension(cred *localAdminCredential) bool {
	return cred != nil && cred.Status == credentialStatusSuspended && !cred.TOTPEnrolled
}

// credentialForActivation returns the pending credential a valid, unexpired activation token refers to.
func (s *localAdminCredentialStore) credentialForActivation(rawToken string, now time.Time) (*localAdminCredential, error) {
	hash := adminTokenHash(strings.TrimSpace(rawToken))
	for _, cred := range s.byEmail {
		if cred.ActivationTokenHash != "" && subtle.ConstantTimeCompare([]byte(cred.ActivationTokenHash), []byte(hash)) == 1 {
			// ★ A SUSPENDED INVITATION'S LINK STOPS WORKING (0.5.2). Suspending an account kept the link it was
			// invited with, and completing activation set the account active: whoever held the link could undo the
			// suspension and sign in. Only a pending account is activated.
			if cred.Status != credentialStatusPending {
				return nil, fmt.Errorf("activation link is invalid")
			}
			if now.After(cred.ActivationExpiresAt) {
				return nil, fmt.Errorf("activation link has expired")
			}
			return cred, nil
		}
	}
	return nil, fmt.Errorf("activation link is invalid")
}

// ActivationEmail returns the email an activation token is for (for the activation form).
func (s *localAdminCredentialStore) ActivationEmail(rawToken string, now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cred, err := s.credentialForActivation(rawToken, now)
	if err != nil {
		return "", err
	}
	return cred.Email, nil
}

// activationAuditTarget copies only the account identifiers of a valid activation token.
// The bearer is not yet an authenticated administrator; this identifies the target, not the actor.
func (s *localAdminCredentialStore) activationAuditTarget(token string, now time.Time) (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cred, err := s.credentialForActivation(token, now)
	if err != nil {
		return "", ""
	}
	return cred.TenantID, cred.PrincipalID
}

// SetActivationPassword sets the password during activation (policy enforced).
func (s *localAdminCredentialStore) SetActivationPassword(rawToken, newPassword string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cred, err := s.credentialForActivation(rawToken, now)
	if err != nil {
		return err
	}
	cred = cloneCredential(cred)
	if err := validatePasswordPolicy(newPassword, cred.Email); err != nil {
		return err
	}
	hash, err := hashPassword(newPassword)
	if err != nil {
		return err
	}
	cred.PasswordHash = hash
	cred.UpdatedAt = now.UTC()
	if err := s.persistLocked(cred); err != nil {
		return err
	}
	return nil
}

// BeginTOTPEnrollment generates (and stores, not-yet-enrolled) a TOTP secret and returns the otpauth URI.
func (s *localAdminCredentialStore) BeginTOTPEnrollment(rawToken string, now time.Time) (secret, uri string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cred, err := s.credentialForActivation(rawToken, now)
	if err != nil {
		return "", "", err
	}
	cred = cloneCredential(cred)
	if cred.PasswordHash == "" {
		return "", "", fmt.Errorf("set a password before enrolling 2FA")
	}
	secret, err = newTOTPSecret()
	if err != nil {
		return "", "", err
	}
	cred.TOTPSecret = secret
	cred.LastTOTPCounter = 0
	cred.TOTPEnrolled = false
	cred.UpdatedAt = now.UTC()
	if err := s.persistLocked(cred); err != nil {
		return "", "", err
	}
	return secret, totpProvisioningURI(secret, cred.Email, s.issuer), nil
}

// CompleteActivation verifies the first TOTP code, marks the account active, consumes the activation token,
// and returns one-time recovery codes.
func (s *localAdminCredentialStore) CompleteActivation(rawToken, code string, now time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cred, err := s.credentialForActivation(rawToken, now)
	if err != nil {
		return nil, err
	}
	cred = cloneCredential(cred)
	if cred.PasswordHash == "" || cred.TOTPSecret == "" {
		return nil, fmt.Errorf("set a password and start 2FA enrollment first")
	}
	if _, ok := totpVerify(cred.TOTPSecret, code, now); !ok {
		return nil, fmt.Errorf("the 2FA code is incorrect")
	}
	// NOTE: the consumed step is deliberately NOT recorded here. CompleteActivation is already single-use
	// via the activation token (consumed below), and recording would reject the legitimate "enroll then
	// immediately log in with the current code" flow. Replay protection lives on the login path (VerifyTOTP),
	// where the FIRST login records the counter and every later reuse of that code is rejected.
	plain := make([]string, 0, recoveryCodes)
	hashes := make([]string, 0, recoveryCodes)
	for i := 0; i < recoveryCodes; i++ {
		raw, err := randomToken(8)
		if err != nil {
			return nil, err
		}
		plain = append(plain, raw)
		h, err := hashPassword(raw)
		if err != nil {
			return nil, err
		}
		hashes = append(hashes, h)
	}
	cred.TOTPEnrolled = true
	cred.RecoveryCodeHashes = hashes
	cred.Status = credentialStatusActive
	cred.ActivationTokenHash = ""
	cred.ActivationExpiresAt = time.Time{}
	cred.UpdatedAt = now.UTC()
	if err := s.persistLocked(cred); err != nil {
		return nil, err
	}
	return plain, nil
}

// VerifyPassword performs the first login factor. On success it returns the (active) credential; on failure it
// records the attempt and locks the account after maxFailedLogins. The error is intentionally generic.
func (s *localAdminCredentialStore) VerifyPassword(email, password string, now time.Time) (*localAdminCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshLoginCredentialLocked(email); err != nil {
		return nil, err
	}
	cred := s.byEmail[credentialEmailKey(email)]
	if cred == nil || cred.Status != credentialStatusActive {
		return nil, fmt.Errorf("invalid credentials")
	}
	if cred.locked(now) {
		return nil, fmt.Errorf("account temporarily locked")
	}
	if cred.PasswordHash == "" || !passwordMatches(cred.PasswordHash, password) {
		cred.FailedAttempts++
		if cred.FailedAttempts >= maxFailedLogins {
			cred.LockedUntil = now.UTC().Add(loginLockWindow)
			cred.FailedAttempts = 0
		}
		cred.UpdatedAt = now.UTC()
		s.persistLocked(cred)
		return nil, fmt.Errorf("invalid credentials")
	}
	return cloneCredential(cred), nil
}

// VerifyTOTP performs the second login factor (a TOTP code or a one-time recovery code). On repeated failure
// it locks the account.
func (s *localAdminCredentialStore) VerifyTOTP(email, code string, now time.Time) (*localAdminCredential, error) {
	return s.verifyTOTP(email, code, "", now)
}

func (s *localAdminCredentialStore) VerifyLoginChallenge(challenge loginChallenge, code string, now time.Time) (*localAdminCredential, error) {
	if challenge.credentialBinding == "" {
		return nil, fmt.Errorf("invalid credentials")
	}
	return s.verifyTOTP(challenge.email, code, challenge.credentialBinding, now)
}

func (s *localAdminCredentialStore) verifyTOTP(email, code, binding string, now time.Time) (*localAdminCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshLoginCredentialLocked(email); err != nil {
		return nil, err
	}
	cred := s.byEmail[credentialEmailKey(email)]
	if cred == nil || cred.Status != credentialStatusActive || !cred.TOTPEnrolled {
		return nil, fmt.Errorf("invalid credentials")
	}
	if binding != "" && binding != loginCredentialBinding(cred) {
		return nil, fmt.Errorf("invalid credentials")
	}
	if cred.locked(now) {
		return nil, fmt.Errorf("account temporarily locked")
	}
	if step, ok := totpVerify(cred.TOTPSecret, code, now); ok {
		// Replay protection (RFC 6238): a code whose step was already consumed is rejected, so a
		// captured code cannot be reused within its validity window. A never-consumed account has
		// LastTOTPCounter==0; a real TOTP step is always >0, so the "> 0" guard avoids a first-use edge.
		if cred.LastTOTPCounter != 0 && step <= cred.LastTOTPCounter {
			cred.FailedAttempts++
			if cred.FailedAttempts >= maxFailedLogins {
				cred.LockedUntil = now.UTC().Add(loginLockWindow)
				cred.FailedAttempts = 0
			}
			cred.UpdatedAt = now.UTC()
			s.persistLocked(cred)
			return nil, fmt.Errorf("invalid credentials")
		}
		cred = cloneCredential(cred)
		cred.LastTOTPCounter = step
		cred.FailedAttempts = 0
		cred.UpdatedAt = now.UTC()
		if err := s.persistLocked(cred); err != nil {
			return nil, err
		}
		return cloneCredential(cred), nil
	}
	// recovery code fallback (one-time use)
	for i, h := range cred.RecoveryCodeHashes {
		if h != "" && passwordMatches(h, strings.TrimSpace(code)) {
			cred = cloneCredential(cred)
			cred.RecoveryCodeHashes[i] = "" // consume
			cred.FailedAttempts = 0
			cred.UpdatedAt = now.UTC()
			if err := s.persistLocked(cred); err != nil {
				return nil, err
			}
			return cloneCredential(cred), nil
		}
	}
	cred.FailedAttempts++
	if cred.FailedAttempts >= maxFailedLogins {
		cred.LockedUntil = now.UTC().Add(loginLockWindow)
		cred.FailedAttempts = 0
	}
	cred.UpdatedAt = now.UTC()
	s.persistLocked(cred)
	return nil, fmt.Errorf("invalid credentials")
}

// Record the session time only after the session store has accepted it. Keep
// this reporting field separate from TOTP consumption and recovery-code state.
func (s *localAdminCredentialStore) recordSignIn(verified *localAdminCredential, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.byEmail[credentialEmailKey(verified.Email)]
	if current == nil || current.PrincipalID != verified.PrincipalID || current.TenantID != verified.TenantID {
		return errAdminAccountNotFound
	}
	if !at.After(current.LastLoginAt) {
		return nil
	}
	if shared, ok := s.persistence.(sharedAccountActivity); ok {
		ctx, cancel := context.WithTimeout(context.Background(), credentialPersistenceTimeout)
		defer cancel()
		latest, err := shared.recordSignIn(ctx, current, at)
		if err != nil {
			return err
		}
		current.LastLoginAt = latest.UTC()
		return nil
	}
	candidate := cloneCredential(current)
	candidate.LastLoginAt = at.UTC()
	return s.persistLocked(candidate)
}

// --- tenant-scoped admin account management (Administrators view) -----------------------------------------
//
// These power the per-tenant Administrators backend (GET /admin/admins, suspend/reactivate/delete/roles). Every
// method is keyed by (tenantID, principalID) and never reads or mutates an account belonging to another tenant,
// preserving the tenant trust boundary. Mutations write-through to the durable persistence (if any).

// adminAccountSummary is the tenant-scoped, non-secret projection of a first-party admin credential returned by
// the Administrators view. Password/TOTP/recovery/activation material is deliberately excluded.
type adminAccountSummary struct {
	PrincipalID string   `json:"principal_id"`
	Email       string   `json:"email"`
	Roles       []string `json:"roles"`
	Status      string   `json:"status"`
	CreatedAt   string   `json:"created_at,omitempty"`
	LastLoginAt string   `json:"last_login_at,omitempty"`
	// Activated says whether the account completed activation (an authenticator enrolled). A suspended account
	// that never did is invited again rather than reactivated, and the Console offers that instead.
	Activated bool `json:"activated"`
}

// errAdminAccountNotFound is returned when no account matches (tenantID, principalID) — including the case where
// the principal exists in a different tenant (cross-tenant lookups fail closed as not-found).
var errAdminAccountNotFound = fmt.Errorf("admin account is absent")

func adminAccountSummaryOf(c *localAdminCredential) adminAccountSummary {
	summary := adminAccountSummary{
		PrincipalID: c.PrincipalID,
		Email:       c.Email,
		Roles:       append([]string(nil), c.Roles...),
		Status:      c.Status,
		Activated:   c.TOTPEnrolled,
	}
	if !c.CreatedAt.IsZero() {
		summary.CreatedAt = c.CreatedAt.UTC().Format(time.RFC3339)
	}
	if !c.LastLoginAt.IsZero() {
		summary.LastLoginAt = c.LastLoginAt.UTC().Format(time.RFC3339)
	}
	return summary
}

// findByPrincipalLocked resolves the credential for (tenantID, principalID) within tenant scope. Caller holds
// s.mu. Returns nil when the tenant/principal is empty or the principal belongs to another tenant.
func (s *localAdminCredentialStore) findByPrincipalLocked(tenantID, principalID string) *localAdminCredential {
	tenantID = strings.TrimSpace(tenantID)
	principalID = strings.TrimSpace(principalID)
	if tenantID == "" || principalID == "" {
		return nil
	}
	for _, c := range s.byEmail {
		if c.TenantID == tenantID && c.PrincipalID == principalID {
			return c
		}
	}
	return nil
}

// findOrLoadByPrincipalLocked resolves (tenantID, principalID) from this process and, on a miss, from the shared
// store. Caller holds s.mu.
//
// With a shared store this process holds the accounts it loaded at start-up plus those it has written or seen
// sign in since. After a leadership change, an account invited or activated on the previous control plane is
// listed from the database but absent here, so suspend, role change and delete answered "admin account is
// absent" for an account the screen had just shown. A miss is therefore read again from the store, the same way
// sign-in reads the row it is about to check. A hit is not re-read: a stale hit is refused by the revision check
// and refreshed for the next request, so a mutation is never applied silently over a peer's change.
func (s *localAdminCredentialStore) findOrLoadByPrincipalLocked(tenantID, principalID string) (*localAdminCredential, error) {
	if cred := s.findByPrincipalLocked(tenantID, principalID); cred != nil {
		return cred, nil
	}
	p, ok := s.persistence.(interface {
		LoadCredentialForPrincipal(context.Context, string, string) (*localAdminCredential, error)
	})
	tenantID, principalID = strings.TrimSpace(tenantID), strings.TrimSpace(principalID)
	if !ok || tenantID == "" || principalID == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), credentialPersistenceTimeout)
	defer cancel()
	next, err := p.LoadCredentialForPrincipal(ctx, tenantID, principalID)
	if err != nil {
		log.Printf("admin credential reload failed: %v", err)
		return nil, errCredentialPersistence
	}
	if next == nil || next.TenantID != tenantID || next.PrincipalID != principalID {
		return nil, nil
	}
	s.installReloadedCredentialLocked(credentialEmailKey(next.Email), next)
	return next, nil
}

// List returns the non-secret summaries of every admin account in tenantID, sorted by email. Tenant-scoped:
// accounts of other tenants are never returned. Fail-closed — an empty tenantID returns no accounts.
func (s *localAdminCredentialStore) List(tenantID string) []adminAccountSummary {
	tenantID = strings.TrimSpace(tenantID)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []adminAccountSummary{}
	if tenantID == "" {
		return out
	}
	for _, c := range s.byEmail {
		if c.TenantID != tenantID {
			continue
		}
		out = append(out, adminAccountSummaryOf(c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

func (s *localAdminCredentialStore) listAccounts(ctx context.Context, tenantID string) ([]adminAccountSummary, error) {
	if shared, ok := s.persistence.(sharedAccountActivity); ok {
		return shared.listAccounts(ctx, tenantID)
	}
	return s.List(tenantID), nil
}

// organizationHasAdministrators answers whether an organization has anybody who can administer it. The second
// return says whether that could be established at all: an unanswerable question must not read as "nobody".
// Invited-but-not-activated counts: that person can sign in whenever they like, so the organization is not
// waiting on anyone.
//
// The accounts are counted from the same view the Administrators list is served from. Counting this process's
// cache read an invitation made on another control plane before a leadership change as "nobody", and "nobody"
// is what lets an operator without a delegation seat an administrator in the organization.
func organizationHasAdministrators(credentials *localAdminCredentialStore, adminAuth adminAuthRuntimeStore) func(context.Context, string) (bool, bool) {
	return func(ctx context.Context, tenantID string) (bool, bool) {
		tenantID = strings.TrimSpace(tenantID)
		if credentials != nil {
			accounts, err := credentials.listAccounts(ctx, tenantID)
			if err != nil {
				return false, false
			}
			if len(accounts) > 0 {
				return true, true
			}
		}
		stats, ok := adminAuth.(adminAuthStatsReader)
		if !ok {
			return false, credentials != nil
		}
		counts, err := stats.AdminAuthStats(ctx, tenantID)
		if err != nil {
			return false, false
		}
		return counts.Principals > 0, true
	}
}

// SetStatus changes an account's status (suspend/reactivate) within a tenant. Reactivating to active is only
// permitted for a fully-activated account (password set + TOTP enrolled) so a never-activated invite can never
// be flipped into a usable login. Tenant-scoped: another tenant's account returns errAdminAccountNotFound.
func (s *localAdminCredentialStore) SetStatus(tenantID, principalID, status string, now time.Time) (adminAccountSummary, error) {
	status = strings.TrimSpace(status)
	s.mu.Lock()
	defer s.mu.Unlock()
	found, err := s.findOrLoadByPrincipalLocked(tenantID, principalID)
	if err != nil {
		return adminAccountSummary{}, err
	}
	cred := cloneCredential(found)
	if cred == nil {
		return adminAccountSummary{}, errAdminAccountNotFound
	}
	if status == credentialStatusActive && (cred.PasswordHash == "" || !cred.TOTPEnrolled) {
		return adminAccountSummary{}, fmt.Errorf("account has not completed activation and cannot be set active")
	}
	cred.Status = status
	if status == credentialStatusSuspended {
		// A suspension is the authoritative login gate; clear any transient lockout counters.
		cred.FailedAttempts = 0
		cred.LockedUntil = time.Time{}
	}
	cred.UpdatedAt = now.UTC()
	if err := s.persistLocked(cred); err != nil {
		return adminAccountSummary{}, err
	}
	return adminAccountSummaryOf(cred), nil
}

// SetRoles replaces an account's roles within a tenant. Role-name validation and privilege-escalation guards
// live in the handler (which knows the RBAC catalog and the caller's roles). Tenant-scoped.
func (s *localAdminCredentialStore) SetRoles(tenantID, principalID string, roles []string, now time.Time) (adminAccountSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, err := s.findOrLoadByPrincipalLocked(tenantID, principalID)
	if err != nil {
		return adminAccountSummary{}, err
	}
	cred := cloneCredential(found)
	if cred == nil {
		return adminAccountSummary{}, errAdminAccountNotFound
	}
	cred.Roles = append([]string(nil), roles...)
	cred.UpdatedAt = now.UTC()
	if err := s.persistLocked(cred); err != nil {
		return adminAccountSummary{}, err
	}
	return adminAccountSummaryOf(cred), nil
}

// Delete removes an account within a tenant (in-memory and durably). Tenant-scoped: another tenant's account
// returns errAdminAccountNotFound and is never removed. Self-delete / last-admin guards live in the handler.
func (s *localAdminCredentialStore) Delete(tenantID, principalID string, now time.Time) (adminAccountSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cred, err := s.findOrLoadByPrincipalLocked(tenantID, principalID)
	if err != nil {
		return adminAccountSummary{}, err
	}
	if cred == nil {
		return adminAccountSummary{}, errAdminAccountNotFound
	}
	summary := adminAccountSummaryOf(cred)
	if err := s.deleteLocked(cred); err != nil {
		return adminAccountSummary{}, err
	}
	delete(s.byEmail, credentialEmailKey(cred.Email))
	s.publishAuthorityLocked()
	return summary, nil
}

// DeleteAllForTenant removes every account belonging to a tenant and returns the emails it removed, so the
// caller can record WHO was removed rather than only how many.
//
// ★ WHY THIS EXISTS (2026-08-15). Deleting an organization removed its registry row and left its
// administrators behind — and the ordinary per-account routes could not clean them up afterwards, because
// "cannot delete the last administrator able to manage admins in this tenant" is an invariant that outlived
// the tenant. Measured on the lab: after deleting tenant_delprobe2 its administrator still authenticated, and
// neither delete nor suspend would touch the account. An organization has to be able to take its accounts
// with it, or deleting one creates a credential nobody can reach.
//
// The last-admin guard is deliberately NOT consulted here. It exists to keep a tenant manageable; a tenant
// that is being deleted does not need to be manageable, and applying it would make the cascade stop on the
// last account — exactly the state this exists to prevent.
// EmailForPrincipal resolves an administrator id to their email ACROSS organizations.
//
// ★ DELIBERATELY UNSCOPED, AND ONLY FOR NAMING (2026-08-17). The principal who last moved an organization's
// standing delegation is often the OPERATOR — in another organization entirely — and that is exactly who the
// customer needs named on the screen that presents the control. Scoping this to the reading organization
// would answer "" for the one case it exists for, and the screen would print a raw id.
//
// It answers a NAME for an id the caller already holds; it does not let anyone enumerate accounts.
func (s *localAdminCredentialStore) EmailForPrincipal(principalID string) string {
	principalID = strings.TrimSpace(principalID)
	if s == nil || principalID == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.byEmail {
		if strings.EqualFold(strings.TrimSpace(c.PrincipalID), principalID) {
			return strings.TrimSpace(c.Email)
		}
	}
	return ""
}

func (s *localAdminCredentialStore) DeleteAllForTenant(tenantID string) ([]string, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A shared store is erased by organization in one statement. Walking this process's cache left every
	// account invited on another control plane before a leadership change in the database after the
	// organization was deleted. A failed deletion is reported to the caller, and the cache is left as the store
	// still holds it.
	if p, ok := s.persistence.(interface {
		DeleteTenantCredentials(context.Context, string) ([]string, error)
	}); ok {
		ctx, cancel := context.WithTimeout(context.Background(), credentialPersistenceTimeout)
		defer cancel()
		removed, err := p.DeleteTenantCredentials(ctx, tenantID)
		if err != nil {
			log.Printf("admin credential deletion for an organization failed: %v", err)
			return []string{}, errCredentialPersistence
		}
		gone := make(map[string]bool, len(removed))
		for _, email := range removed {
			gone[credentialEmailKey(email)] = true
		}
		for key, cred := range s.byEmail {
			if gone[key] || (cred != nil && strings.TrimSpace(cred.TenantID) == tenantID) {
				delete(s.byEmail, key)
				delete(s.pendingLoginRestriction, key)
			}
		}
		s.publishAuthorityLocked()
		removed = append([]string{}, removed...)
		sort.Strings(removed)
		return removed, nil
	}
	removed := []string{}
	var saveErr error
	for key, cred := range s.byEmail {
		if cred == nil || strings.TrimSpace(cred.TenantID) != tenantID {
			continue
		}
		if err := s.deleteLocked(cred); err != nil {
			saveErr = err
			break // Conflict refresh may have replaced byEmail; do not iterate stale candidates.
		}
		removed = append(removed, cred.Email)
		delete(s.byEmail, key)
		delete(s.pendingLoginRestriction, key)
		s.publishAuthorityLocked()
	}
	sort.Strings(removed)
	return removed, saveErr
}

// deleteLocked removes a credential durably before its caller publishes the deletion (caller holds s.mu).
func (s *localAdminCredentialStore) deleteLocked(cred *localAdminCredential) error {
	if s.persistence == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), credentialPersistenceTimeout)
	defer cancel()
	if err := s.persistence.Delete(ctx, cred.TenantID, cred.Email, cred.Revision); err != nil {
		log.Printf("admin credential deletion failed: %v", err)
		s.refreshConflictLocked(ctx, err)
		return errCredentialPersistence
	}
	return nil
}

// This immutable, non-secret index isolates request authentication from slow
// credential writes. Only successfully committed account changes are published.
type credentialAuthorityKey struct{ TenantID, PrincipalID string }
type credentialAuthorityRecord struct {
	Email  string
	Status string
	Roles  []string
}

func (s *localAdminCredentialStore) publishAuthorityLocked() {
	records := make(map[credentialAuthorityKey]credentialAuthorityRecord, len(s.byEmail))
	for _, c := range s.byEmail {
		if c == nil {
			continue
		}
		records[credentialAuthorityKey{c.TenantID, c.PrincipalID}] = credentialAuthorityRecord{Email: c.Email, Status: c.Status, Roles: slices.Clone(c.Roles)}
	}
	s.authority.Store(&records)
}

func (s *localAdminCredentialStore) authorityFor(tenant, principal string) (credentialAuthorityRecord, bool) {
	if s == nil {
		return credentialAuthorityRecord{}, false
	}
	tenant, principal = strings.TrimSpace(tenant), strings.TrimSpace(principal)
	if tenant == "" || principal == "" {
		return credentialAuthorityRecord{}, false
	}
	records := s.authority.Load()
	if records == nil {
		return credentialAuthorityRecord{}, false
	}
	record, ok := (*records)[credentialAuthorityKey{tenant, principal}]
	record.Roles = slices.Clone(record.Roles)
	return record, ok
}

// Shared authorization reads the current authority on every request. A local
// immutable index is valid only for the single-process file/in-memory backend.
func (s *localAdminCredentialStore) authorityForPrincipal(ctx context.Context, principal adminPrincipal) (credentialAuthorityRecord, bool, error) {
	if p, ok := s.persistence.(interface {
		LookupAuthority(context.Context, string, string, string) (credentialAuthorityRecord, bool, error)
	}); ok {
		email := principal.Email
		if email == "" {
			email = principal.Subject
		}
		return p.LookupAuthority(ctx, principal.TenantID, principal.ID, credentialEmailKey(email))
	}
	if record, ok := s.authorityFor(principal.TenantID, principal.ID); ok {
		return record, true, nil
	}
	// Older reinvites could leave principal and credential IDs different. The
	// persisted first-party principal supplies the email, never the HTTP caller.
	email := principal.Email
	if email == "" {
		email = principal.Subject
	}
	records := s.authority.Load()
	if records != nil && credentialEmailKey(email) != "" {
		for key, record := range *records {
			if key.TenantID == principal.TenantID && credentialEmailKey(record.Email) == credentialEmailKey(email) {
				record.Roles = slices.Clone(record.Roles)
				return record, true, nil
			}
		}
	}
	return credentialAuthorityRecord{}, false, nil
}

// Refresh a shared login record before validation, without retrying a mutation.
// Retain local failed-login/replay restrictions when an earlier save failed.
// A peer reset does not clear that uncertainty; a confirmed local save does.
func (s *localAdminCredentialStore) refreshLoginCredentialLocked(email string) error {
	p, ok := s.persistence.(interface {
		LoadCredential(context.Context, string) (*localAdminCredential, error)
	})
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), credentialPersistenceTimeout)
	defer cancel()
	next, err := p.LoadCredential(ctx, credentialEmailKey(email))
	if err != nil {
		return errCredentialPersistence
	}
	key := credentialEmailKey(email)
	if next == nil {
		delete(s.byEmail, key)
		delete(s.pendingLoginRestriction, key)
		s.publishAuthorityLocked()
		return nil
	}
	s.installReloadedCredentialLocked(key, next)
	return nil
}

// installReloadedCredentialLocked caches a row just read from the shared store under key. Local failed-login and
// replay restrictions whose save failed are kept for the same principal. Caller holds s.mu.
func (s *localAdminCredentialStore) installReloadedCredentialLocked(key string, next *localAdminCredential) {
	old := s.byEmail[key]
	if s.pendingLoginRestriction[key] && old != nil && old.PrincipalID == next.PrincipalID {
		if old.LockedUntil.After(next.LockedUntil) {
			next.LockedUntil = old.LockedUntil
		}
		if old.FailedAttempts > next.FailedAttempts {
			next.FailedAttempts = old.FailedAttempts
		}
		if old.TOTPSecret == next.TOTPSecret && old.LastTOTPCounter > next.LastTOTPCounter {
			next.LastTOTPCounter = old.LastTOTPCounter
		}
	}
	s.byEmail[key] = next
	s.publishAuthorityLocked()
}
