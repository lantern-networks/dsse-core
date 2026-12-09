package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
)

// tenant_interception_root_keys.go — the root keys of the interception authorities this deployment made.
//
// ★★ KEPT, AND KEPT APART (2026-12-06). An authority the deployment makes for an organization used to drop its
// root's key once the issuing CA was signed, so the issuing CA could not be signed again when its two years
// ended: the organization was given a whole new root, and every device had to be handed it. The key is kept now,
// and the control plane signs the next issuing CA under the same root (renewInterceptionIssuing).
//
// It is kept OUTSIDE the authority's row, on purpose. A control plane of an earlier release decodes that row into
// a structure that has no field for a root key and writes it back — on every piece of material it hands an Edge,
// and every time it refreshes a revocation list — so a key written into the row by a newer node would be dropped,
// silently, by an older one during the minutes a fleet is being upgraded one machine at a time. An earlier
// release does not know this store exists, so it neither reads nor writes it.
//
// What this protects is the same as the issuing key beside it in the authority store, and it is protected the
// same way (the database's access and the backup's key). What keeping it gives up: whoever can read this store can
// sign issuing CAs under the organization's root until the root is replaced. The authority's own notice says so.
const interceptionRootKeyStoreKey = "tenant_interception_root_keys"

type storedInterceptionRootKey struct {
	TenantID   string `json:"tenant_id"`
	RootSHA256 string `json:"root_sha256"`
	KeyPEM     string `json:"key_pem"`
	KeptAt     string `json:"kept_at"`
}

func interceptionRootKeyRowKey(row *storedInterceptionRootKey) string {
	tenant, fp := strings.TrimSpace(row.TenantID), strings.ToLower(strings.TrimSpace(row.RootSHA256))
	if tenant == "" || fp == "" {
		return ""
	}
	return tenant + "\x00" + fp
}

// interceptionRootSHA256 is the fingerprint a root key is filed under.
func interceptionRootSHA256(root *x509.Certificate) string {
	sum := sha256.Sum256(root.Raw)
	return hex.EncodeToString(sum[:])
}

// interceptionRootKeys reads the store on every question: it is asked when an authority is made, when one is
// switched, when an organization is erased, and by the leader's timer — never on a device's path.
type interceptionRootKeys struct {
	mu    sync.Mutex
	store blobstore.Persister
	now   func() time.Time
}

func newInterceptionRootKeys(store blobstore.Persister, now func() time.Time) *interceptionRootKeys {
	if store == nil {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &interceptionRootKeys{store: store, now: now}
}

func (k *interceptionRootKeys) readLocked() (map[string]*storedInterceptionRootKey, error) {
	rows, _, err := readAuthoritySnapshot(k.store.Load, interceptionRootKeyRowKey, nil)
	if err != nil {
		return nil, fmt.Errorf("read the kept interception root keys: %w", err)
	}
	return rows, nil
}

func (k *interceptionRootKeys) saveLocked(rows map[string]*storedInterceptionRootKey) error {
	list := make([]*storedInterceptionRootKey, 0, len(rows))
	for _, row := range rows {
		list = append(list, row)
	}
	sort.Slice(list, func(i, j int) bool { return interceptionRootKeyRowKey(list[i]) < interceptionRootKeyRowKey(list[j]) })
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := k.store.Save(raw); err != nil {
		return fmt.Errorf("keep the interception root keys: %w", err)
	}
	return nil
}

// Keep files the key of root for tenant. It refuses a key that does not belong to the root: a key kept under the
// wrong root would be found only two years later, when the next issuing CA could not be signed.
func (k *interceptionRootKeys) Keep(tenant, rootPEM, keyPEM string) error {
	if k == nil {
		return fmt.Errorf("this control plane has nowhere to keep an interception root key")
	}
	root, err := parseFirstCertificatePEM([]byte(rootPEM))
	if err != nil {
		return err
	}
	key, err := parseECKeyPEM([]byte(keyPEM))
	if err != nil {
		return fmt.Errorf("read the root key: %w", err)
	}
	if !key.PublicKey.Equal(root.PublicKey) {
		return fmt.Errorf("the key does not belong to the root")
	}
	row := &storedInterceptionRootKey{TenantID: strings.TrimSpace(tenant), RootSHA256: interceptionRootSHA256(root),
		KeyPEM: strings.TrimSpace(keyPEM) + "\n", KeptAt: k.now().UTC().Format(time.RFC3339)}
	if interceptionRootKeyRowKey(row) == "" {
		return fmt.Errorf("an organization must be named")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	rows, err := k.readLocked()
	if err != nil {
		return err
	}
	rows[interceptionRootKeyRowKey(row)] = row
	return k.saveLocked(rows)
}

// KeyFor answers the kept key of root for tenant, or false when this deployment holds none — a root it made before
// it kept keys, a root an organization brought, or one whose key was let go.
func (k *interceptionRootKeys) KeyFor(tenant string, root *x509.Certificate) (*ecdsa.PrivateKey, bool, error) {
	if k == nil || root == nil {
		return nil, false, nil
	}
	k.mu.Lock()
	rows, err := k.readLocked()
	k.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	row, ok := rows[strings.TrimSpace(tenant)+"\x00"+interceptionRootSHA256(root)]
	if !ok {
		return nil, false, nil
	}
	key, err := parseECKeyPEM([]byte(row.KeyPEM))
	if err != nil {
		return nil, false, fmt.Errorf("the kept key of %q's root cannot be read: %w", tenant, err)
	}
	if !key.PublicKey.Equal(root.PublicKey) {
		return nil, false, fmt.Errorf("the key kept for %q's root does not belong to it", tenant)
	}
	return key, true, nil
}

// LetGo removes the tenant's kept keys except those of the roots named in keep (fingerprints), and says how many
// it removed. An erased organization keeps none; a switched one keeps the key of the root it signs under now and
// of one it is moving to.
func (k *interceptionRootKeys) LetGo(tenant string, keep ...string) (int, error) {
	if k == nil {
		return 0, nil
	}
	tenant = strings.TrimSpace(tenant)
	kept := map[string]bool{}
	for _, fp := range keep {
		kept[strings.ToLower(strings.TrimSpace(fp))] = true
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	rows, err := k.readLocked()
	if err != nil {
		return 0, err
	}
	removed := 0
	for id, row := range rows {
		if strings.TrimSpace(row.TenantID) == tenant && !kept[strings.ToLower(strings.TrimSpace(row.RootSHA256))] {
			delete(rows, id)
			removed++
		}
	}
	if removed == 0 {
		return 0, nil
	}
	return removed, k.saveLocked(rows)
}

// Count is how many keys the tenant has kept (the organization's footprint counts it).
func (k *interceptionRootKeys) Count(tenant string) (int, error) {
	if k == nil {
		return 0, nil
	}
	k.mu.Lock()
	rows, err := k.readLocked()
	k.mu.Unlock()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, row := range rows {
		if strings.TrimSpace(row.TenantID) == strings.TrimSpace(tenant) {
			n++
		}
	}
	return n, nil
}

// interceptionRootKeyStoreValue is where the kept root keys live, given where the authorities live: in the same
// database, or beside the authorities' file. An import source names the AUTHORITIES' old file, which holds no key,
// so the key store starts empty in the database instead of importing it.
func interceptionRootKeyStoreValue(authorityStore string) string {
	v := strings.TrimSpace(authorityStore)
	switch {
	case v == "":
		return ""
	case storeBackend(v) == "postgres":
		return "postgres"
	default:
		return v + ".root-keys"
	}
}

// letGoOfRootKeysNotInUse lets go of the tenant's kept root keys other than those of the root it signs under and
// of one it is moving to. Said, not returned: the act it follows has already happened, and a key left behind is
// let go of by the next such act or by the organization's erasure.
func (a *tenantInterceptionAuthority) letGoOfRootKeysNotInUse(tenant string) {
	if a == nil || a.rootKeys == nil {
		return
	}
	row, ok := a.Row(tenant)
	keep := []string{}
	if ok {
		for _, text := range []string{row.RootPEM, incomingRootPEMOf(&row)} {
			if root, err := parseFirstCertificatePEM([]byte(text)); err == nil {
				keep = append(keep, interceptionRootSHA256(root))
			}
		}
	}
	if n, err := a.rootKeys.LetGo(tenant, keep...); err != nil {
		log.Printf("tenant_interception_authority root keys of %q not in use could not be let go of: %v", tenant, err)
	} else if n > 0 {
		log.Printf("tenant_interception_authority let go of %d root key(s) of %q that nothing signs under", n, tenant)
	}
}

func incomingRootPEMOf(row *storedTenantInterceptionIssuer) string {
	if row == nil || row.Incoming == nil {
		return ""
	}
	return row.Incoming.RootPEM
}
