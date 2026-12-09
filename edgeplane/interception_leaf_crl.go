package edgeplane

import (
	"crypto/x509"
	"fmt"
	"math/big"
	"time"

	"github.com/lantern-networks/dsse-core/inspectioncrl"
)

func interceptionIssuerCRLBases(issuer *InterceptionIssuer, tenant string) ([]string, error) {
	parent := issuer.trustAnchor
	// A delegated Edge issuer is signed by the tenant issuing CA, while a
	// legacy single intermediate is signed directly by the root. The CDP in
	// either certificate must name its immediate signer, not always the root.
	if len(issuer.chain) > 1 {
		var err error
		parent, err = x509.ParseCertificate(issuer.chain[1])
		if err != nil {
			return nil, err
		}
	}
	return inspectioncrl.BasesFromPoints(issuer.signingCert.CRLDistributionPoints, tenant, parent)
}

// SignTenantLeafCRL signs the short-lived status for the one per-Edge issuer
// currently loaded for tenant. DSSE does not offer individual inspection-leaf
// revocation: leaves expire with their short-lived Edge issuer. The empty
// entry set therefore represents that issuer's actual revocation ledger, not
// a replacement for upstream origin-certificate revocation checking.
func (interception *NetworkExtensionLabTLSInterception) SignTenantLeafCRL(tenant string, now time.Time) (string, []byte, bool, error) {
	if interception == nil {
		return "", nil, false, fmt.Errorf("interception is unavailable")
	}
	key := normalizeInterceptionTenantKey(tenant)
	interception.issuerMu.Lock()
	issuer := interception.offlineTenantIssuers[key]
	interception.issuerMu.Unlock()
	if issuer == nil || issuer.signingCert == nil || !issuer.requiresTenantLeafCRL {
		return "", nil, false, nil
	}
	return signLeafCRLOf(issuer, key, now)
}

// SignCandidateTenantLeafCRL signs the status of a per-Edge issuer that is NOT loaded yet, so it can be published
// before that issuer replaces the one signing now (see the material fetcher). It answers false when the issuer
// names no list, which needs none.
//
// ★★ PUBLISHED FIRST, THEN SWITCHED (2026-12-06, read from a lab day's 34.5 seconds). A loaded issuer signs no
// leaf until the control plane has acknowledged its list, and only the LEADING control plane can record one. A
// node that took new material while no control plane led — an upgrade restarting them — replaced an issuer that
// could still sign for minutes with one that could not sign at all, and every inspected destination of that
// organization closed after the ClientHello until a leader came back.
func (interception *NetworkExtensionLabTLSInterception) SignCandidateTenantLeafCRL(tenant string, rootCertPEM, interCertPEM, interKeyPEM []byte, now time.Time) (string, []byte, bool, error) {
	if interception == nil {
		return "", nil, false, fmt.Errorf("interception is unavailable")
	}
	issuer, _, err := loadOfflineInterceptionIssuer(rootCertPEM, interCertPEM, interKeyPEM, interception.now)
	if err != nil {
		return "", nil, false, err
	}
	if len(issuer.signingCert.CRLDistributionPoints) == 0 {
		return "", nil, false, nil
	}
	return signLeafCRLOf(issuer, normalizeInterceptionTenantKey(tenant), now)
}

func signLeafCRLOf(issuer *InterceptionIssuer, key string, now time.Time) (string, []byte, bool, error) {
	if _, err := interceptionIssuerCRLBases(issuer, key); err != nil {
		return "", nil, false, err
	}
	if issuer.signingCert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return "", nil, false, fmt.Errorf("delegated issuer cannot sign CRLs")
	}
	if err := issuer.usableAt(now); err != nil {
		return "", nil, false, err
	}
	// A time-derived number survives a process restart without persistent Edge
	// state. The CP still rejects rollback and same-number equivocation.
	number := big.NewInt(now.UTC().UnixNano())
	der, err := inspectioncrl.Sign(issuer.signingCert, issuer.signer, number, nil, now.UTC(), 5*time.Minute)
	if err != nil {
		return "", nil, false, err
	}
	return inspectioncrl.Fingerprint(issuer.signingCert), der, true, nil
}

// ConfirmTenantLeafCRL opens leaf issuance only after the CP has acknowledged
// a durable write. It never extends readiness beyond the signed nextUpdate.
func (interception *NetworkExtensionLabTLSInterception) ConfirmTenantLeafCRL(tenant, fingerprint string, der []byte, now time.Time) error {
	if interception == nil {
		return fmt.Errorf("interception is unavailable")
	}
	interception.issuerMu.Lock()
	defer interception.issuerMu.Unlock()
	issuer := interception.offlineTenantIssuers[normalizeInterceptionTenantKey(tenant)]
	if issuer == nil || issuer.signingCert == nil || !issuer.requiresTenantLeafCRL || fingerprint != inspectioncrl.Fingerprint(issuer.signingCert) {
		return fmt.Errorf("interception issuer changed before CRL publication")
	}
	list, err := inspectioncrl.ParseAndValidate(der, issuer.signingCert, now)
	if err != nil {
		return err
	}
	issuer.leafCRLReadyUntil.Store(list.NextUpdate.UnixNano())
	return nil
}
