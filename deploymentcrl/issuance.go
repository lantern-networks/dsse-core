package deploymentcrl

// issuance.go — the issuing machine's record of the certificates it signed, and the one lock under which it signs and
// under which the deployment decides a revocation.
//
// ★★★ A CERTIFICATE AUTHORITY RECORDS WHAT IT ISSUES BEFORE IT LETS IT GO, REFUSES A KEY IT HAS REVOKED, AND REVOKES
// FROM ITS RECORD — UNDER ONE LOCK (0.5.0 candidate re-review). The deployment's renewal signs the same key again
// under a new serial. The renewal read the ledger once, at the start of its look; the revocation listed the key's
// certificates from the deployment's files before it took the ledger's lock. A renewal signed in between issued a
// serial the revocation never saw: valid, until it ended, for every client that checks serials, with the revocation
// reported done. Now:
//
//   - the renewal takes this lock, reads what the deployment revoked, records each serial it signs here — durably,
//     before the certificate is written anywhere or handed to the control plane — and hands in, all under the lock;
//   - the revocation takes the same lock, and revokes every still-valid serial this record and the deployment's
//     files hold for the key.
//
// The record lives in authority/issued/, the one place under authority/ the renewal service may write, beside the
// copies of what was issued for the other machines, with the lock both take.

import (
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
)

const (
	issuanceRecordFile = ".issued-serials.json"
	issuanceLockFile   = ".issuance.lock"
)

// IssuedSerial is one certificate the issuing machine signed or held: the issuing authority (its Fingerprint), the
// serial, the public key (the SHA-256 of its SubjectPublicKeyInfo) and when it ends.
type IssuedSerial struct {
	Issuer          string    `json:"issuer"`
	Serial          string    `json:"serial"`
	PublicKeySHA256 string    `json:"public_key_sha256"`
	NotAfter        time.Time `json:"not_after"`
}

// IssuedSerialOf describes cert, signed by issuer.
func IssuedSerialOf(issuer, cert *x509.Certificate) IssuedSerial {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return IssuedSerial{Issuer: Fingerprint(issuer), Serial: cert.SerialNumber.String(),
		PublicKeySHA256: hex.EncodeToString(sum[:]), NotAfter: cert.NotAfter.UTC()}
}

type issuanceRecord struct {
	Version        int            `json:"version"`
	DeploymentRoot string         `json:"deployment_root"`
	Serials        []IssuedSerial `json:"serials"`
}

// IssuanceLock is held while certificates are signed, recorded and handed in, and while a revocation is decided and
// written. Reading and writing the record take it as an argument: there is no way to do either without it.
type IssuanceLock struct {
	dir  string
	file *os.File
}

// Unlock releases the lock.
func (l *IssuanceLock) Unlock() {
	if l == nil || l.file == nil {
		return
	}
	unlockIssuerLedger(l.file)
	_ = l.file.Close()
	l.file = nil
}

// LockIssuance takes the issuing machine's lock in dir (authority/issued/), making dir if it is missing. When another
// holds the lock, waiting is called once and LockIssuance waits for it.
func LockIssuance(dir string, waiting func()) (*IssuanceLock, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("the issuance record's directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("the issuance record's directory must be a real directory: %s", dir)
	}
	path := filepath.Join(dir, issuanceLockFile)
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("the issuance lock must be a regular file: %s", path)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open the issuance lock %s: %w", path, err)
	}
	if err := MatchOwnerToDirectory(path); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("give the issuance lock the deployment directory's owner: %w", err)
	}
	got, err := tryLockIssuerLedger(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !got {
		if waiting != nil {
			waiting()
		}
		if err := lockIssuerLedger(f); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return &IssuanceLock{dir: dir, file: f}, nil
}

// ReadIssuance reads the record. No record yet is no serial recorded — the record begins with the first look of the
// renewal, and the revocation also reads the deployment's files for what was issued before it. Anything else that
// keeps the record from being read is an error: a record that cannot be read is not an empty one.
func ReadIssuance(l *IssuanceLock, root *x509.Certificate) ([]IssuedSerial, error) {
	if l == nil || l.file == nil {
		return nil, errors.New("the issuance record is read under its lock")
	}
	if root == nil {
		return nil, errors.New("the deployment root is required to read the issuance record")
	}
	path := filepath.Join(l.dir, issuanceRecordFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the issuance record %s: %w", path, err)
	}
	var rec issuanceRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("the issuance record %s is unreadable: %w", path, err)
	}
	if rec.Version != 1 {
		return nil, fmt.Errorf("the issuance record %s is of version %d, which this program does not know", path, rec.Version)
	}
	if rec.DeploymentRoot != Fingerprint(root) {
		return nil, fmt.Errorf("the issuance record %s belongs to another deployment", path)
	}
	seen := map[string]bool{}
	for _, s := range rec.Serials {
		if err := validIssuedSerial(s); err != nil {
			return nil, fmt.Errorf("the issuance record %s: %w", path, err)
		}
		if seen[s.Issuer+"/"+s.Serial] {
			return nil, fmt.Errorf("the issuance record %s holds serial %s twice", path, s.Serial)
		}
		seen[s.Issuer+"/"+s.Serial] = true
	}
	return rec.Serials, nil
}

// RecordIssuance adds serials to the record, durably, and drops those that ended before now — a certificate past its
// end needs no revocation.
func RecordIssuance(l *IssuanceLock, root *x509.Certificate, add []IssuedSerial, now time.Time) error {
	held, err := ReadIssuance(l, root)
	if err != nil {
		return err
	}
	byID := map[string]IssuedSerial{}
	for _, s := range held {
		byID[s.Issuer+"/"+s.Serial] = s
	}
	for _, s := range add {
		if err := validIssuedSerial(s); err != nil {
			return err
		}
		byID[s.Issuer+"/"+s.Serial] = s
	}
	out := make([]IssuedSerial, 0, len(byID))
	for _, s := range byID {
		if s.NotAfter.Before(now) {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Issuer != out[j].Issuer {
			return out[i].Issuer < out[j].Issuer
		}
		return out[i].Serial < out[j].Serial
	})
	encoded, err := json.MarshalIndent(issuanceRecord{Version: 1, DeploymentRoot: Fingerprint(root), Serials: out}, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(l.dir, issuanceRecordFile)
	if err := atomicWrite(path, append(encoded, '\n'), 0o600); err != nil { // owned like the directory, under root
		return fmt.Errorf("write the issuance record %s: %w", path, err)
	}
	return nil
}

func validIssuedSerial(s IssuedSerial) error {
	serial, ok := new(big.Int).SetString(s.Serial, 10)
	if !isSHA256Hex(s.Issuer) || !ok || serial.Sign() <= 0 || !isSHA256Hex(s.PublicKeySHA256) || s.NotAfter.IsZero() {
		return fmt.Errorf("an issued serial must name its issuer, serial, public key and end")
	}
	return nil
}

func isSHA256Hex(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}
