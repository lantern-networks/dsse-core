package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"github.com/lantern-networks/dsse-core/inspectioncrl"
	"math/big"
	"strings"
	"time"
)

// tenant_interception_authority_mint.go — giving an organization an interception authority of its own when it
// does not bring one.
//
// ★★★ THERE WAS NO WAY TO DO THIS (2026-08-30, found while standing a deployment up from nothing and
// confirmed from both platforms).
//
// The control plane holds every organization's interception authority — that is what
// -tenant-interception-authority-store is, and its own flag help says "Empty = this node hands Edges no
// interception material". Edges take it from there, so every Edge in the deployment signs an organization's
// traffic under the same root and its devices can be told one fingerprint.
//
// But POST /admin/tenant-interception-authority only IMPORTS. It is written for a customer who HAS a PKI:
// they sign an issuing CA under their own root and hand over root, certificate and key. An organization
// without a CA team — which is the ordinary onboarding case, and every lab — had no route at all. The only
// thing in the product that MINTED an interception root was the per-Edge one, which is per-Edge by
// construction:
//
//	osaka-edge-a signs Sakura Foods under  0a8fc598…
//	osaka-edge-b signs Sakura Foods under  5fe19463…
//	the door's trust bundle announces      d5e54171…
//
// So an organization had as many roots as the region had Edge processes, and which one signed a device's
// traffic depended on which process the door picked. Every step answered 200.
//
// This mints the pair the import path already knows how to check, and then goes THROUGH that path: one set of
// checks, one store, one shape in the database. What is minted is deliberately the same shape a customer would
// be asked to send — a self-signed root, and an issuing CA beneath it with room for one more CA — so a
// deployment that starts here and later moves to the customer's own PKI changes nothing else.

const (
	// A root the organization's devices install. Long, because replacing it means touching every device.
	//
	// ★★ TEN YEARS, AND THE ROOT KEY IS KEPT (2026-12-06, decided on a lab day after an administrator was asked to
	// put a second root on every device of a deployment that had not changed). The root's key used to be dropped
	// once it had signed the issuing CA, so the issuing CA could not be signed again when its two years ended and
	// the whole authority — root included — was replaced, and every device was handed a new root. Now the key is
	// kept (tenant_interception_root_keys) and the control plane signs the next issuing CA under the same root a
	// year before the current one ends; devices hold one root for the root's whole life.
	tenantInterceptionRootValidity = 10 * 365 * 24 * time.Hour
	// The issuing CA under it. Shorter than the root and longer than the per-Edge tier minted beneath it, so
	// the middle tier is the one that rotates without devices noticing.
	tenantInterceptionIssuingValidity = 2 * 365 * 24 * time.Hour
	// tenantInterceptionIssuingRenewBefore is how long before an issuing CA ends the control plane signs the next
	// one under the same root. A year: a leader that cannot do it on the first try has eleven months of trying, and
	// of saying so, before the thirty days the notice of an ending authority speaks in.
	tenantInterceptionIssuingRenewBefore = 365 * 24 * time.Hour
)

// mintedInterceptionAuthority is what a deployment makes for an organization: the public root, the issuing CA and
// its key, the root's key (kept apart from the rest — see tenant_interception_root_keys.go), and, when the
// deployment publishes revocation lists, the root's list.
type mintedInterceptionAuthority struct {
	RootPEM       string
	IssuingPEM    string
	IssuingKeyPEM string
	RootKeyPEM    string
	RootCRL       []byte
}

// mintTenantInterceptionAuthority makes a root and an issuing CA for one organization.
//
// displayName is what an operator will read in a certificate on a device — "Sakura Foods Interception Root",
// not a tenant id. ★ Roots that cannot be told apart by name are a defect this deployment already reports on
// (interceptionRootsIndistinguishableByName), and a fleet of organizations whose roots all read "Lantern DSSE
// Interception Root" is exactly that. The tenant id goes in the subject too, because display names are not
// unique and the id is.
func mintTenantInterceptionAuthority(tenant, displayName string, now time.Time) (rootPEM, issuingPEM, issuingKeyPEM string, err error) {
	rootPEM, issuingPEM, issuingKeyPEM, _, err = mintTenantInterceptionAuthorityPublishingAt(tenant, displayName, now, nil)
	return
}

// mintTenantInterceptionAuthorityPublishingAt is the same, for a deployment that publishes revocation lists
// at crlOrigins: the issuing certificate names where its own status is published, and the root signs an empty
// list valid for as long as the issuing certificate. The root's key is not returned.
func mintTenantInterceptionAuthorityPublishingAt(tenant, displayName string, now time.Time, crlOrigins []string) (rootPEM, issuingPEM, issuingKeyPEM string, rootCRL []byte, err error) {
	minted, err := mintTenantInterceptionAuthorityKeepingRoot(tenant, displayName, now, crlOrigins)
	return minted.RootPEM, minted.IssuingPEM, minted.IssuingKeyPEM, minted.RootCRL, err
}

// mintTenantInterceptionAuthorityKeepingRoot makes the authority and hands back the root's key as well, for the
// caller to keep where the control plane can sign the next issuing CA with it.
func mintTenantInterceptionAuthorityKeepingRoot(tenant, displayName string, now time.Time, crlOrigins []string) (mintedInterceptionAuthority, error) {
	fail := func(e error) (mintedInterceptionAuthority, error) { return mintedInterceptionAuthority{}, e }
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return fail(fmt.Errorf("an organization must be named"))
	}
	name := strings.TrimSpace(displayName)
	if name == "" {
		name = tenant
	}
	createdAt := now.UTC()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fail(fmt.Errorf("generate the organization's root key: %w", err))
	}
	rootSerial, err := mintSerial()
	if err != nil {
		return fail(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: rootSerial,
		Subject: pkix.Name{
			CommonName:         name + " Interception Root",
			Organization:       []string{name},
			OrganizationalUnit: []string{tenant},
		},
		NotBefore:             createdAt.Add(-time.Minute),
		NotAfter:              createdAt.Add(tenantInterceptionRootValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		// ★ ROOM FOR TWO BELOW: the issuing CA this mints, and the short-lived per-Edge tier the control plane
		// mints under THAT. A root with less room produces a chain openssl calls "path length constraint
		// exceeded" and Chrome accepts — which is how one of these reached a device and was found by git
		// failing rather than by a browser.
		MaxPathLen: 2,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		return fail(fmt.Errorf("create the organization's root: %w", err))
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return fail(fmt.Errorf("parse the organization's root: %w", err))
	}
	issuingSubject := pkix.Name{
		CommonName:         name + " Interception Issuing CA",
		Organization:       []string{name},
		OrganizationalUnit: []string{tenant},
	}
	issued, err := signInterceptionIssuingUnder(root, rootKey, issuingSubject, tenant, createdAt, crlOrigins, nil)
	if err != nil {
		return fail(err)
	}
	rootKeyDER, err := x509.MarshalECPrivateKey(rootKey)
	if err != nil {
		return fail(fmt.Errorf("encode the root key: %w", err))
	}
	return mintedInterceptionAuthority{
		RootPEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})),
		IssuingPEM:    issued.CertPEM,
		IssuingKeyPEM: issued.KeyPEM,
		RootKeyPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: rootKeyDER})),
		RootCRL:       issued.RootCRL,
	}, nil
}

// issuedInterceptionIssuing is one issuing CA signed under a root, with the root's list that covers it.
type issuedInterceptionIssuing struct {
	CertPEM  string
	KeyPEM   string
	NotAfter time.Time
	RootCRL  []byte
}

// signInterceptionIssuingUnder signs an issuing CA under root for two years — never past the root's own end —
// and, when crlOrigins are given, names where its status is published and signs the root's empty list valid for
// as long as it. listNumber is the number that list is given (nil: 1, the first).
func signInterceptionIssuingUnder(root *x509.Certificate, rootKey *ecdsa.PrivateKey, subject pkix.Name, tenant string,
	now time.Time, crlOrigins []string, listNumber *big.Int) (issuedInterceptionIssuing, error) {
	fail := func(e error) (issuedInterceptionIssuing, error) { return issuedInterceptionIssuing{}, e }
	issuingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fail(fmt.Errorf("generate the issuing key: %w", err))
	}
	issuingSerial, err := mintSerial()
	if err != nil {
		return fail(err)
	}
	notAfter := now.Add(tenantInterceptionIssuingValidity)
	if notAfter.After(root.NotAfter) {
		notAfter = root.NotAfter
	}
	issuingTemplate := &x509.Certificate{
		SerialNumber:          issuingSerial,
		Subject:               subject,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		// ★★★ AT LEAST ONE, AND Import REFUSES ANYTHING LESS. The control plane mints a short-lived per-Edge
		// CA underneath this one so the long-lived key never reaches a node; pathLenConstraint:0 here would
		// make every chain that tier signs invalid. The import path says so in the customer's terms — this
		// mints material that passes its own check rather than a special case around it.
		MaxPathLen: 1,
	}
	if len(crlOrigins) > 0 {
		points, pointErr := inspectioncrl.URLs(crlOrigins, tenant, root)
		if pointErr != nil {
			return fail(fmt.Errorf("the deployment's revocation origins cannot name this organization's lists: %w", pointErr))
		}
		issuingTemplate.CRLDistributionPoints = points
	}
	issuingDER, err := x509.CreateCertificate(rand.Reader, issuingTemplate, root, &issuingKey.PublicKey, rootKey)
	if err != nil {
		return fail(fmt.Errorf("sign the issuing authority: %w", err))
	}
	issuing, err := x509.ParseCertificate(issuingDER)
	if err != nil {
		return fail(fmt.Errorf("parse the issuing authority: %w", err))
	}
	issuingKeyDER, err := x509.MarshalECPrivateKey(issuingKey)
	if err != nil {
		return fail(fmt.Errorf("encode the issuing key: %w", err))
	}
	out := issuedInterceptionIssuing{
		CertPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuingDER})),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: issuingKeyDER})),
		NotAfter: issuing.NotAfter,
	}
	if len(crlOrigins) > 0 {
		if listNumber == nil {
			listNumber = big.NewInt(1)
		}
		// Empty and as long as the issuing CA: the shape a node that knows nothing of kept root keys accepts
		// (inspectioncrl.ParseAndValidateSealed), so a fleet in the middle of an upgrade serves it too.
		out.RootCRL, err = inspectioncrl.SignEmptyUntil(root, rootKey, listNumber, now, issuing.NotAfter)
		if err != nil {
			return fail(fmt.Errorf("sign the root's revocation list: %w", err))
		}
	}
	return out, nil
}

func mintSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate a serial: %w", err)
	}
	return serial, nil
}
