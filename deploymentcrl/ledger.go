package deploymentcrl

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/inspectioncrl"

	"github.com/lantern-networks/dsse-core/durablefile"
)

const (
	ledgerFile        = "deployment-crl-ledger.json"
	publicationMarker = ".deployment-crl-publishing"
)

// Issuer is kept only on the signing host. No serving process needs its Key.
type Issuer struct {
	Certificate *x509.Certificate
	Key         crypto.Signer
}

// Revocation is one certificate to revoke: the certificate itself (checked to be the issuer's), or — for a serial the
// issuing machine's record holds without the certificate — its Serial and PublicKeySHA256.
type Revocation struct {
	Issuer          *x509.Certificate
	Certificate     *x509.Certificate
	Serial          *big.Int
	PublicKeySHA256 string
	Reason          int
}

// identity is the serial and public key a revocation names.
func (r Revocation) identity() (serial, key string, err error) {
	if r.Issuer == nil || r.Reason < 0 || r.Reason > 10 || r.Reason == 7 || r.Reason == 8 {
		return "", "", fmt.Errorf("invalid certificate revocation request")
	}
	if r.Certificate != nil {
		if r.Certificate.SerialNumber == nil || r.Certificate.SerialNumber.Sign() <= 0 {
			return "", "", fmt.Errorf("invalid certificate revocation request")
		}
		if err := r.Certificate.CheckSignatureFrom(r.Issuer); err != nil {
			return "", "", fmt.Errorf("revocation certificate was not signed by the selected issuer: %w", err)
		}
		sum := sha256.Sum256(r.Certificate.RawSubjectPublicKeyInfo)
		return r.Certificate.SerialNumber.String(), hex.EncodeToString(sum[:]), nil
	}
	if r.Serial == nil || r.Serial.Sign() <= 0 || !isSHA256Hex(r.PublicKeySHA256) {
		return "", "", fmt.Errorf("invalid certificate revocation request")
	}
	return r.Serial.String(), r.PublicKeySHA256, nil
}

type revokedSerial struct {
	Serial string    `json:"serial"`
	At     time.Time `json:"at"`
	Reason int       `json:"reason"`
	// PublicKeySHA256 is the revoked certificate's public key (the SHA-256 of its SubjectPublicKeyInfo). A renewal
	// signs the same key under a new serial, so the serial alone would stop holding once the certificate was renewed
	// (0.5.0 candidate review): the renewal reads this and does not sign the key again. Absent from
	// revocations recorded before it; those are still matched by serial.
	PublicKeySHA256 string `json:"public_key_sha256,omitempty"`
}

type issuerLedger struct {
	Number      uint64          `json:"number"`
	Revocations []revokedSerial `json:"revocations,omitempty"`
}

// issuerRetired is what was revoked under an authority that signs no revocation list — the database's and the
// consensus store's: no client of theirs checks one, so revoking under them retires the key (it is not renewed or
// handed out again) and is recorded here, beside the lists' ledger, under the same lock.
type issuerRetired struct {
	Revocations []revokedSerial `json:"revocations"`
}

// ledgerVersion 2 adds Retired. A program that knows only version 1 refuses the ledger rather than rewrite it
// without what it does not know.
const ledgerVersion = 2

type ledger struct {
	Version        int                      `json:"version"`
	DeploymentRoot string                   `json:"deployment_root"`
	Issuers        map[string]issuerLedger  `json:"issuers"`
	Retired        map[string]issuerRetired `json:"retired,omitempty"`
}

// ErrLedgerMissing: the deployment's revocation ledger is not there. The ledger is made once, when the deployment
// is minted (InitializeLedger), and every revocation is kept in it.
//
// ★★★ A LEDGER THAT IS NOT THERE IS NOT ONE THAT REVOKED NOTHING (0.5.0 candidate, third review). Read as empty, a
// ledger lost from a running issuer — a machine restored from a backup that brought back the signing keys and the
// record of what was issued, but not the ledger — let the renewal sign a retired key again under a new serial that no
// list names, and let the next refresh of the lists write a ledger, and lists, without the revocations. Every reader
// refuses a missing ledger; only the mint makes one.
var ErrLedgerMissing = errors.New("the deployment's revocation ledger is missing: it is made when the deployment is " +
	"installed and holds every revocation — restore authority/deployment-crl-ledger.json from the backup the rest of " +
	"authority/ came from")

func readLedger(path, rootFingerprint string) (ledger, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ledger{}, fmt.Errorf("%w (%s)", ErrLedgerMissing, path)
	}
	if err != nil {
		return ledger{}, err
	}
	if len(b) == 0 || len(b) > 4<<20 {
		return ledger{}, fmt.Errorf("invalid deployment CRL ledger size")
	}
	var l ledger
	if err := json.Unmarshal(b, &l); err != nil {
		return ledger{}, err
	}
	if (l.Version != 1 && l.Version != ledgerVersion) || l.DeploymentRoot != rootFingerprint || l.Issuers == nil {
		return ledger{}, fmt.Errorf("deployment CRL ledger does not belong to this authority")
	}
	if l.Version == 1 && l.Retired != nil {
		return ledger{}, fmt.Errorf("invalid deployment CRL ledger")
	}
	validEntries := func(entries []revokedSerial) bool {
		seen := map[string]bool{}
		for _, entry := range entries {
			serial, ok := new(big.Int).SetString(entry.Serial, 10)
			if !ok || serial.Sign() <= 0 || entry.At.IsZero() || entry.Reason < 0 || entry.Reason > 10 || entry.Reason == 7 || entry.Reason == 8 || seen[entry.Serial] ||
				(entry.PublicKeySHA256 != "" && !isSHA256Hex(entry.PublicKeySHA256)) {
				return false
			}
			seen[entry.Serial] = true
		}
		return true
	}
	for id, state := range l.Issuers {
		if len(id) != 64 || state.Number == 0 {
			return ledger{}, fmt.Errorf("invalid issuer state in deployment CRL ledger")
		}
		if !validEntries(state.Revocations) {
			return ledger{}, fmt.Errorf("invalid revocation in deployment CRL ledger")
		}
	}
	for id, state := range l.Retired {
		if !isSHA256Hex(id) || len(state.Revocations) == 0 || !validEntries(state.Revocations) {
			return ledger{}, fmt.Errorf("invalid retirement in deployment CRL ledger")
		}
		if _, listed := l.Issuers[id]; listed {
			return ledger{}, fmt.Errorf("an authority with a revocation list has retirements in the deployment CRL ledger")
		}
	}
	if l.Retired == nil {
		l.Retired = map[string]issuerRetired{}
	}
	l.Version = ledgerVersion
	return l, nil
}

func validateIssuer(root *x509.Certificate, issuer Issuer) error {
	if root == nil || issuer.Certificate == nil || issuer.Key == nil || issuer.Certificate.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return fmt.Errorf("CRL signer must be an issuing CA with a private key")
	}
	if Fingerprint(root) != Fingerprint(issuer.Certificate) {
		if err := issuer.Certificate.CheckSignatureFrom(root); err != nil {
			return fmt.Errorf("issuer is not signed by this deployment root: %w", err)
		}
	}
	return nil
}

// InitializeLedger makes the deployment's empty revocation ledger, once, when the deployment is minted — whether or not
// it publishes revocation lists. A ledger already there is checked and left as it is.
func InitializeLedger(authorityDir string, root *x509.Certificate) error {
	if root == nil || strings.TrimSpace(authorityDir) == "" {
		return fmt.Errorf("deployment root and authority directory required")
	}
	if err := os.MkdirAll(authorityDir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(authorityDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("deployment CRL directory must be a real directory: %s", authorityDir)
	}
	lock, err := openLedgerLock(authorityDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockIssuerLedger(lock); err != nil {
		return err
	}
	defer unlockIssuerLedger(lock)
	statePath := filepath.Join(authorityDir, ledgerFile)
	if _, err := os.Lstat(statePath); err == nil {
		_, rerr := readLedger(statePath, Fingerprint(root))
		return rerr
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	encoded, err := json.MarshalIndent(ledger{Version: ledgerVersion, DeploymentRoot: Fingerprint(root),
		Issuers: map[string]issuerLedger{}, Retired: map[string]issuerRetired{}}, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(statePath, append(encoded, '\n'), 0o600)
}

// Refresh signs every deployment issuer's complete revocation set. The durable
// ledger is advanced before publication; an interrupted publication is exposed
// by Ready rather than silently claiming that an unpublished revocation took
// effect. A subsequent refresh always uses a greater CRL number.
func Refresh(authorityDir, publicDir string, root *x509.Certificate, issuers []Issuer, additions []Revocation, now time.Time) error {
	if root == nil || len(issuers) == 0 || authorityDir == "" || publicDir == "" {
		return fmt.Errorf("deployment root, issuer keys, and both directories required")
	}
	if err := os.MkdirAll(authorityDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(publicDir, 0o755); err != nil {
		return err
	}
	for _, path := range []string{authorityDir, publicDir} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("deployment CRL directory must be a real directory: %s", path)
		}
	}
	lock, err := openLedgerLock(authorityDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockIssuerLedger(lock); err != nil {
		return err
	}
	defer unlockIssuerLedger(lock)
	rootID := Fingerprint(root)
	statePath := filepath.Join(authorityDir, ledgerFile)
	state, err := readLedger(statePath, rootID)
	if err != nil {
		return err
	}
	byID := map[string]Issuer{}
	for _, spec := range issuers {
		if err := validateIssuer(root, spec); err != nil {
			return err
		}
		id := Fingerprint(spec.Certificate)
		if _, exists := byID[id]; exists {
			return fmt.Errorf("duplicate deployment CRL issuer")
		}
		byID[id] = spec
	}
	for _, added := range additions {
		serial, key, err := added.identity()
		if err != nil {
			return err
		}
		id := Fingerprint(added.Issuer)
		if _, ok := byID[id]; !ok {
			return fmt.Errorf("revocation issuer is not held by this deployment")
		}
		item := state.Issuers[id]
		for _, existing := range item.Revocations {
			if existing.Serial == serial {
				return fmt.Errorf("certificate already revoked")
			}
		}
		item.Revocations = append(item.Revocations, revokedSerial{Serial: serial, At: now.UTC().Truncate(time.Second),
			Reason: added.Reason, PublicKeySHA256: key})
		state.Issuers[id] = item
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	type publication struct {
		path string
		der  []byte
	}
	toPublish := make([]publication, 0, len(ids))
	for _, id := range ids {
		spec := byID[id]
		item := state.Issuers[id]
		if item.Number == ^uint64(0) {
			return fmt.Errorf("deployment CRL number exhausted")
		}
		item.Number++
		entries := make([]x509.RevocationListEntry, 0, len(item.Revocations))
		for _, revoked := range item.Revocations {
			serial, _ := new(big.Int).SetString(revoked.Serial, 10)
			entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: revoked.At, ReasonCode: revoked.Reason})
		}
		der, err := inspectioncrl.Sign(spec.Certificate, spec.Key, new(big.Int).SetUint64(item.Number), entries, now.UTC(), DefaultValidity)
		if err != nil {
			return err
		}
		path := filepath.Join(publicDir, id+".crl")
		old, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := inspectioncrl.AcceptUpdate(old, der, spec.Certificate, now.UTC()); err != nil {
			return fmt.Errorf("refuse deployment CRL rollback: %w", err)
		}
		state.Issuers[id] = item
		toPublish = append(toPublish, publication{path, der})
	}
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	// A keyless publisher must not serve a previously signed CRL while the
	// issuer ledger has advanced but publication has not completed. Leave this
	// marker behind on every interrupted update; the next successful refresh
	// can repair the publication and remove it.
	markerPath := filepath.Join(publicDir, publicationMarker)
	if err := atomicWrite(markerPath, []byte("updating\n"), 0o644); err != nil {
		return err
	}
	if err := atomicWrite(statePath, append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	for _, next := range toPublish {
		if err := atomicWrite(next.path, next.der, 0o644); err != nil {
			return err
		}
	}
	if err := os.Remove(markerPath); err != nil {
		return err
	}
	d, err := os.Open(publicDir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// atomicWrite writes path durably and, when this process runs as root, gives it the owner of its directory: the
// deployment's revocation services run as the account that owns the deployment directory, and a revocation run as
// root must not leave them a ledger or a list they cannot read or replace.
func atomicWrite(path string, contents []byte, mode os.FileMode) error {
	if err := durablefile.Write(path, contents, mode); err != nil {
		return err
	}
	return MatchOwnerToDirectory(path)
}

// openLedgerLock opens the ledger's lock file, owned like the authority directory.
func openLedgerLock(authorityDir string) (*os.File, error) {
	path := filepath.Join(authorityDir, ".deployment-crl.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := MatchOwnerToDirectory(path); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Ready is the issuer-side gate. A missing or lagging published CRL, including
// after a failed refresh, keeps service setup from claiming Online readiness.
func Ready(authorityDir, publicDir string, root *x509.Certificate, issuers []*x509.Certificate, now time.Time, minimumRemaining time.Duration) error {
	if root == nil || minimumRemaining < 0 {
		return fmt.Errorf("invalid deployment CRL readiness arguments")
	}
	if _, err := os.Lstat(filepath.Join(publicDir, publicationMarker)); err == nil {
		return fmt.Errorf("deployment CRL publication is incomplete")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := readLedger(filepath.Join(authorityDir, ledgerFile), Fingerprint(root))
	if err != nil {
		return err
	}
	if len(l.Issuers) == 0 {
		return fmt.Errorf("deployment CRLs have not been issued")
	}
	for _, issuer := range issuers {
		if issuer == nil {
			return fmt.Errorf("nil deployment issuer")
		}
		id := Fingerprint(issuer)
		expected, ok := l.Issuers[id]
		if !ok {
			return fmt.Errorf("deployment issuer has no CRL ledger")
		}
		der, err := os.ReadFile(filepath.Join(publicDir, id+".crl"))
		if err != nil {
			return err
		}
		actual, err := inspectioncrl.ParseAndValidate(der, issuer, now)
		if err != nil {
			return err
		}
		if !actual.NextUpdate.After(now.Add(minimumRemaining)) || actual.Number.Cmp(new(big.Int).SetUint64(expected.Number)) != 0 {
			return fmt.Errorf("published deployment CRL is stale or behind its ledger")
		}
		if len(actual.RevokedCertificateEntries) != len(expected.Revocations) {
			return fmt.Errorf("published deployment CRL omits revocations")
		}
		for _, entry := range expected.Revocations {
			found := false
			for _, got := range actual.RevokedCertificateEntries {
				if got.SerialNumber.String() == entry.Serial && got.RevocationTime.Equal(entry.At) && got.ReasonCode == entry.Reason {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("published deployment CRL omits a revocation")
			}
		}
	}
	return nil
}

// RevokedIdentities is what the deployment has revoked or retired, per issuer (by Fingerprint): the serials, and the
// public keys of the revocations that recorded one. The certificate renewal reads it under the issuance lock — read
// only, from the authority directory — so it never signs a revoked certificate's key again. A missing ledger is
// ErrLedgerMissing, and any other failure to read it is an error: what was revoked is not known.
func RevokedIdentities(authorityDir string, root *x509.Certificate) (serials, keys map[string]map[string]bool, err error) {
	if root == nil {
		return nil, nil, errors.New("the deployment root is required to read what it revoked")
	}
	state, err := readLedger(filepath.Join(authorityDir, ledgerFile), Fingerprint(root))
	if err != nil {
		return nil, nil, err
	}
	serials, keys = map[string]map[string]bool{}, map[string]map[string]bool{}
	add := func(issuer string, entries []revokedSerial) {
		if serials[issuer] == nil {
			serials[issuer], keys[issuer] = map[string]bool{}, map[string]bool{}
		}
		for _, r := range entries {
			serials[issuer][r.Serial] = true
			if r.PublicKeySHA256 != "" {
				keys[issuer][r.PublicKeySHA256] = true
			}
		}
	}
	for issuer, item := range state.Issuers {
		add(issuer, item.Revocations)
	}
	for issuer, item := range state.Retired {
		add(issuer, item.Revocations)
	}
	return serials, keys, nil
}

// Retire records revocations under authorities that sign no revocation list (issuers: the database's and the
// consensus store's authorities, which are not the deployment root's): the key is not renewed or handed out again.
// The clients of those authorities — PostgreSQL, Patroni, etcd — check no list, so a certificate already issued is
// accepted until it ends. Written under the ledger's lock, like Refresh; nothing is published.
func Retire(authorityDir string, root *x509.Certificate, issuers []*x509.Certificate, additions []Revocation, now time.Time) error {
	if root == nil || authorityDir == "" || len(additions) == 0 {
		return fmt.Errorf("deployment root, authority directory and revocations required")
	}
	info, err := os.Lstat(authorityDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("deployment CRL directory must be a real directory: %s", authorityDir)
	}
	lock, err := openLedgerLock(authorityDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockIssuerLedger(lock); err != nil {
		return err
	}
	defer unlockIssuerLedger(lock)
	statePath := filepath.Join(authorityDir, ledgerFile)
	state, err := readLedger(statePath, Fingerprint(root))
	if err != nil {
		return err
	}
	byID := map[string]*x509.Certificate{}
	for _, issuer := range issuers {
		if issuer == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("a retiring authority must be an issuing CA")
		}
		byID[Fingerprint(issuer)] = issuer
	}
	for _, added := range additions {
		serial, key, err := added.identity()
		if err != nil {
			return err
		}
		id := Fingerprint(added.Issuer)
		if _, ok := byID[id]; !ok {
			return fmt.Errorf("retirement issuer is not one of the deployment's authorities without a revocation list")
		}
		if _, listed := state.Issuers[id]; listed {
			return fmt.Errorf("an authority with a revocation list revokes there, not by retirement")
		}
		item := state.Retired[id]
		for _, existing := range item.Revocations {
			if existing.Serial == serial {
				return fmt.Errorf("certificate already retired")
			}
		}
		item.Revocations = append(item.Revocations, revokedSerial{Serial: serial, At: now.UTC().Truncate(time.Second),
			Reason: added.Reason, PublicKeySHA256: key})
		state.Retired[id] = item
	}
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(statePath, append(encoded, '\n'), 0o600)
}
