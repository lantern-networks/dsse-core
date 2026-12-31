package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/revocation"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// A customer with its own PKI registered its issuing CA, and a registry stored before registration refused it holds
// that CA's root for another organization. The customer's device certificate then chains to both, and proves
// neither. Such a certificate was taken for one that is no device's at all: the door skipped the block and the
// revocation it would have applied, and what the device sent was judged, inspected and recorded as this node's own
// organization's. It is refused at both doors and on a connection it already holds, and a certificate that no
// organization's CA stands behind is still the operator-issued kind the door leaves alone.
func TestACertificateTwoOrganizationsClaimIsRefused(t *testing.T) {
	now := time.Now()
	issue := func(cn string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
		if isCA {
			tmpl.IsCA, tmpl.KeyUsage, tmpl.BasicConstraintsValid = true, x509.KeyUsageCertSign, true
		} else {
			tmpl.KeyUsage, tmpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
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
		return c, key
	}
	pemOf := func(c *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	root, rootKey := issue("customer root", true, nil, nil)
	issuer, issuerKey := issue("customer issuer", true, root, rootKey)
	operatorCA, operatorKey := issue("operator management CA", true, nil, nil)
	stored, err := json.Marshal(tenantca.TenantCARegistryFile{Tenants: []tenantca.TenantCAEntry{
		{TenantID: "tenant-customer", CAPEM: pemOf(issuer)}, {TenantID: "tenant-other", CAPEM: pemOf(root)}}})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := tenantca.RegistryFromSnapshot(stored)
	if err != nil {
		t.Fatal(err)
	}
	state := func(cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, above ...*x509.Certificate) tls.ConnectionState {
		leaf, _ := issue(cn, false, ca, caKey)
		chain := append([]*x509.Certificate{leaf, ca}, above...)
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca}, chain}}
	}
	ledger := enrolledinventory.NewLedger()
	at := now.UTC().Format(time.RFC3339)
	for _, id := range []string{"blocked-pc", "working-pc"} {
		if _, err := ledger.Enroll(id, "tenant-customer", "", at); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := ledger.SetEnabled("blocked-pc", false, at); !ok {
		t.Fatal("the device was not blocked")
	}
	blocked := state("blocked-pc", issuer, issuerKey, root)
	working := state("working-pc", issuer, issuerKey, root)
	unknown := state("not-enrolled-here-yet", issuer, issuerKey, root)
	operator := state("edge-shipping-identity", operatorCA, operatorKey)

	oldDoor, oldRefused := agentDoorAdmission, agentIdentityRefused
	t.Cleanup(func() { agentDoorAdmission, agentIdentityRefused = oldDoor, oldRefused })
	setAgentDoorAdmission(reg, ledger, revocation.NewAdmissionRevocations())
	transport, err := buildSecureTransportTLSConfig(secureTransportConfig{ListenAddr: "127.0.0.1:0",
		LabAutoCert: true, LabMode: true, TenantCARegistry: reg, EnrolledLedger: ledger})
	if err != nil || transport.VerifyConnection == nil {
		t.Fatalf("the transport door has no check: %v", err)
	}
	for name, door := range map[string]func(tls.ConnectionState) error{"the agent door": agentDoorAdmission, "the transport door": transport.VerifyConnection} {
		for who, cs := range map[string]tls.ConnectionState{"a blocked device": blocked, "a device that is not blocked": working, "a device this node has not heard of": unknown} {
			if err := door(cs); err == nil {
				t.Errorf("%s admitted %s whose certificate two organizations claim", name, who)
			}
		}
		if err := door(operator); err != nil {
			t.Errorf("%s refused a certificate no organization's CA stands behind: %v", name, err)
		}
	}

	// On a connection it already holds, nothing of it is taken for this node's own organization.
	request := func(cs tls.ConnectionState) *http.Request {
		r := httptest.NewRequest(http.MethodConnect, "/steer-mux", nil)
		r.TLS = &cs
		return r
	}
	if tenant, ok := steerMuxFlowTenant(request(working), reg, ledger, "tenant-of-this-node", "working-pc"); ok || tenant != "" {
		t.Errorf("a flow of such a certificate was keyed to %q", tenant)
	}
	if tenant := steerDeviceTenant(request(working), serverConfig{TenantCARegistry: reg, EnrolledLedger: ledger}, "working-pc", "tenant-of-this-node"); tenant != "" {
		t.Errorf("such a certificate was handed the configuration of %q", tenant)
	}
	if tenant := deviceOwnerTenant(request(working), reg, ledger, "working-pc"); tenant != "" {
		t.Errorf("what such a certificate reported was kept for %q", tenant)
	}

	// The other answers stay what they were.
	onlyIssuer, err := tenantca.RegistryFromSnapshot(mustJSON(t, tenantca.TenantCARegistryFile{Tenants: []tenantca.TenantCAEntry{
		{TenantID: "tenant-customer", CAPEM: pemOf(issuer)}}}))
	if err != nil {
		t.Fatal(err)
	}
	if tenant, ok := steerMuxFlowTenant(request(working), onlyIssuer, ledger, "tenant-of-this-node", "working-pc"); !ok || tenant != "tenant-customer" {
		t.Errorf("a certificate one organization's CA stands behind: %q %v", tenant, ok)
	}
	// No organization's CA stands behind it: the organization the ledger enrolled the device into, and without that none.
	if tenant, ok := steerMuxFlowTenant(request(state("working-pc", operatorCA, operatorKey)), reg, ledger, "tenant-of-this-node", "working-pc"); !ok || tenant != "tenant-customer" {
		t.Errorf("a device the ledger knows, under a CA no organization registered: %q %v", tenant, ok)
	}
	if tenant, ok := steerMuxFlowTenant(request(operator), reg, ledger, "tenant-of-this-node", "edge-shipping-identity"); ok || tenant != "" {
		t.Errorf("a certificate nothing attributes was keyed to %q", tenant)
	}
	// A node that tells no organizations apart by certificate has one organization, its own.
	if tenant, ok := steerMuxFlowTenant(request(operator), nil, nil, "tenant-of-this-node", "edge-shipping-identity"); !ok || tenant != "tenant-of-this-node" {
		t.Errorf("a node with no registry: %q %v", tenant, ok)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
