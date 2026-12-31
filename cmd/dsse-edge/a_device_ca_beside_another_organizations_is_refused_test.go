package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/tenantca"
)

// An organization registered the CA that issues its devices' certificates. The certificate of the CA above it is
// public, and another organization's administrator could register that one as its own: every device of the first
// organization then presented a certificate two organizations claimed. The registration is refused on both ways of
// saving it, the refused CA is not left trusted by the node, and the other organization is not named to a caller
// who administers only its own. The organization that holds the issuing CA registers its own root.
func TestADeviceCABesideAnotherOrganizationsIsRefused(t *testing.T) {
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := func(cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	}
	rootTemplate := ca("Acme Root CA")
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, ca("Acme Device Issuing CA"), root, &issuerKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	asPEM := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}

	for _, shape := range []struct {
		name   string
		shared bool
	}{{name: "file", shared: false}, {name: "shared control plane", shared: true}} {
		t.Run(shape.name, func(t *testing.T) {
			handler, registry, trust, _ := tenantCARoutesForTest(t)
			if shape.shared {
				oldP, oldCP, oldTrust := tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs
				t.Cleanup(func() { tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = oldP, oldCP, oldTrust })
				tenantCARegistryShared, edgeIsControlPlane, deviceClientCAs = &transactionalCAFixture{}, true, nil
			}
			if res := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas",
				map[string]string{"tenant_id": "tenant_acme", "ca_pem": asPEM(issuerDER)}); res.Code != http.StatusCreated {
				t.Fatalf("register for its owner: HTTP %d %s", res.Code, res.Body)
			}

			customer := northwindCARequest(t, handler, http.MethodPost, "/admin/tenant-cas", map[string]string{"ca_pem": asPEM(rootDER)})
			if customer.Code != http.StatusConflict {
				t.Fatalf("the CA above another organization's was not refused: HTTP %d %s", customer.Code, customer.Body)
			}
			var answer map[string]any
			if err := json.Unmarshal(customer.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}
			if answer["code"] != tenantca.CACodeRelatedElsewhere {
				t.Fatalf("the refusal carries code %v, want %q: %s", answer["code"], tenantca.CACodeRelatedElsewhere, customer.Body)
			}
			if strings.Contains(customer.Body.String(), "tenant_acme") {
				t.Fatalf("a customer administrator was told which organization holds the related CA: %s", customer.Body)
			}
			if got := registry.Registrations()["tenant_northwind"]; got != 0 {
				t.Fatalf("%d CA is registered to the organization that was refused", got)
			}
			if !shape.shared {
				for _, anchor := range trust.Anchors() {
					if anchor.Equal(root) {
						t.Fatal("the refused CA was left in the node's device trust set")
					}
				}
			}

			operator := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas",
				map[string]string{"tenant_id": "tenant_northwind", "ca_pem": asPEM(rootDER)})
			if operator.Code != http.StatusConflict || !strings.Contains(operator.Body.String(), "tenant_acme") {
				t.Fatalf("an operator acting across organizations was not told the owner: HTTP %d %s", operator.Code, operator.Body)
			}

			if res := doTenantCARequest(t, handler, http.MethodPost, "/admin/tenant-cas",
				map[string]string{"tenant_id": "tenant_acme", "ca_pem": asPEM(rootDER)}); res.Code != http.StatusCreated {
				t.Fatalf("the organization could not register its own root: HTTP %d %s", res.Code, res.Body)
			}
		})
	}
}
