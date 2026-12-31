package tenantca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

// An organization that brings its own PKI registers one of its CAs. The certificate of the CA above it, or below
// it, is public, and registering that one for a second organization made every device of the first belong to two
// organizations at once: its certificate then proved neither. A CA that stands directly above or below a CA another
// organization registered, or that carries the same key, is refused when it is registered, and a chain that names
// two organizations is told apart from one that names none.
func TestACABesideAnotherOrganizationsIsNotRegistered(t *testing.T) {
	now := time.Now()
	ca := func(cn string, serial int64, parent *x509.Certificate, parentKey, key *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	pemOf := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	rootKey, issuerKey, siblingKey := newKey(), newKey(), newKey()
	root := ca("customer root", 1, nil, nil, rootKey)
	issuer := ca("customer issuer", 2, root, rootKey, issuerKey)
	issuerAgain := ca("customer issuer", 3, root, rootKey, issuerKey) // the same key, issued a second time
	sibling := ca("another issuer of the same root", 4, root, rootKey, siblingKey)
	other := ca("an unrelated root", 5, nil, nil, newKey())

	for name, c := range map[string]struct{ held, offered *x509.Certificate }{
		"the CA above":           {issuer, root},
		"the CA below":           {root, issuer},
		"the same key, reissued": {issuer, issuerAgain},
	} {
		t.Run(name, func(t *testing.T) {
			reg := NewTenantCARegistry()
			if _, err := reg.Register("tenant-customer", pemOf(c.held)); err != nil {
				t.Fatal(err)
			}
			_, err := reg.Register("tenant-other", pemOf(c.offered))
			var related *CARelatedElsewhere
			if !errors.As(err, &related) {
				t.Fatalf("registered for a second organization: %v", err)
			}
			if related.Owner != "tenant-customer" {
				t.Fatalf("the refusal names %q as the organization that holds the related CA", related.Owner)
			}
			if got := reg.Registrations()["tenant-other"]; got != 0 {
				t.Fatalf("%d CA registered to the second organization after the refusal", got)
			}
			// Its own organization registers the rest of its own chain.
			if _, err := reg.Register("tenant-customer", pemOf(c.offered)); err != nil {
				t.Fatalf("the organization could not register its own related CA: %v", err)
			}
		})
	}
	t.Run("what is not beside it", func(t *testing.T) {
		reg := NewTenantCARegistry()
		if _, err := reg.Register("tenant-customer", pemOf(issuer)); err != nil {
			t.Fatal(err)
		}
		// Two organizations issued from one root that neither registered, and an unrelated CA.
		for _, c := range []*x509.Certificate{sibling, other} {
			if _, err := reg.Register("tenant-other", pemOf(c)); err != nil {
				t.Fatalf("%s refused: %v", c.Subject.CommonName, err)
			}
		}
	})

	// A registry stored before this rule may hold both. It still loads, and says what such a chain is.
	stored, err := json.Marshal(TenantCARegistryFile{Tenants: []TenantCAEntry{
		{TenantID: "tenant-customer", CAPEM: string(pemOf(issuer))}, {TenantID: "tenant-other", CAPEM: string(pemOf(root))}}})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := RegistryFromSnapshot(stored)
	if err != nil {
		t.Fatalf("a stored registry with both was not loaded: %v", err)
	}
	for _, c := range []struct {
		chain  []*x509.Certificate
		tenant string
		want   ChainOwnership
	}{
		{[]*x509.Certificate{issuer, root}, "", ChainOwnersDisagree},
		{[]*x509.Certificate{issuer}, "tenant-customer", ChainHasOneOwner},
		{[]*x509.Certificate{other}, "", ChainHasNoRegisteredCA},
	} {
		tenant, got := reg.OwnershipOfVerifiedChains([][]*x509.Certificate{c.chain})
		if got != c.want || tenant != c.tenant {
			t.Fatalf("a chain of %d CAs: owner %q, ownership %d; want %q, %d", len(c.chain), tenant, got, c.tenant, c.want)
		}
	}
	if tenant, ok := reg.TenantForVerifiedChains([][]*x509.Certificate{{issuer, root}}); ok {
		t.Fatalf("a chain two organizations claim resolved to %q", tenant)
	}
}
