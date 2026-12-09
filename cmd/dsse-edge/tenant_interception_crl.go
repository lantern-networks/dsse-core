package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/inspectioncrl"
)

type interceptionDelegation struct {
	EdgeID    string `json:"edge_id"`
	CertPEM   string `json:"cert_pem"`
	RevokedAt string `json:"revoked_at,omitempty"`
	LeafCRL   []byte `json:"leaf_crl,omitempty"`
}

// rootListSignedHere (the last argument) is true for an authority this deployment made: its root list is the
// empty one valid for as long as the issuing certificate. See inspectioncrl.ParseAndValidateSealed.
func authorityCRLBases(root, issuing *x509.Certificate, tenant string, der []byte, now time.Time, rootListSignedHere bool) ([]string, error) {
	if len(der) == 0 {
		if len(issuing.CRLDistributionPoints) > 0 {
			return nil, fmt.Errorf("CDP-bearing delegation requires signed root CRL")
		}
		return nil, nil
	}
	bases, err := inspectioncrl.BasesFromPoints(issuing.CRLDistributionPoints, tenant, root)
	if err != nil {
		return nil, err
	}
	list, err := validRootCRL(der, root, now, rootListSignedHere)
	if err != nil {
		return nil, err
	}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(issuing.SerialNumber) == 0 {
			return nil, fmt.Errorf("issuing authority is already revoked")
		}
	}
	return bases, nil
}

// validRootCRL validates a root's list on the terms that root was set up under.
func validRootCRL(der []byte, root *x509.Certificate, now time.Time, rootListSignedHere bool) (*x509.RevocationList, error) {
	if rootListSignedHere {
		return inspectioncrl.ParseAndValidateSealed(der, root, now)
	}
	return inspectioncrl.ParseAndValidate(der, root, now)
}

func authorityCRLBase(root, issuing *x509.Certificate, tenant string, der []byte, now time.Time, rootListSignedHere bool) (string, error) {
	bases, err := authorityCRLBases(root, issuing, tenant, der, now, rootListSignedHere)
	if err != nil || len(bases) == 0 {
		return "", err
	}
	return bases[0], nil
}

func (a *tenantInterceptionAuthority) saveCRLLocked(ctx context.Context, materialChanged bool) error {
	data := encodeAuthoritySnapshot(a.issuers)
	var err error
	if a.persistContext != nil {
		err = a.persistContext(ctx, data)
	} else if a.persist != nil {
		err = a.persist(data)
	}
	if err != nil {
		a.issuers = restoreAuthoritySnapshot(a.snapshot, interceptionAuthorityRowKey)
		return err
	}
	a.snapshot = data
	// Refreshing public status must not cause every Edge to re-mint its
	// 12-hour issuer. The material generation changes only for revocation
	// decisions that affect what an Edge may sign.
	if materialChanged {
		a.generation++
	}
	return nil
}

// signIssuingCRL prepares a signed snapshot before it is committed. Reads of a
// CDP never sign or write: a failing control plane can still serve a valid,
// already committed CRL until its signed nextUpdate.
func signIssuingCRL(row *storedTenantInterceptionIssuer, now time.Time, force bool) error {
	if row == nil || row.CRLBaseURL == "" {
		return nil
	}
	root, err := parseFirstCertificatePEM([]byte(row.RootPEM))
	if err != nil {
		return err
	}
	issuing, err := parseFirstCertificatePEM([]byte(row.IssuingCertPEM))
	if err != nil {
		return err
	}
	if _, err = authorityCRLBase(root, issuing, row.TenantID, row.RootCRL, now, row.RootListSignedHere); err != nil {
		return err
	}
	der, err := signIssuingList(issuing, row.IssuingKeyPEM, row.IssuingCRL, row.Delegations, now, force)
	if err != nil {
		return err
	}
	row.IssuingCRL = der
	return nil
}

// signIssuingList answers the issuing CA's list: the committed one while it has more than two minutes left and
// nothing forces a new one, otherwise a new one naming every delegation revoked under that CA. Shared by the issuing
// CA in force and the one it replaced, whose list is served until what was signed under it has ended.
func signIssuingList(issuing *x509.Certificate, keyPEM string, prior []byte, delegations map[string]interceptionDelegation,
	now time.Time, force bool) ([]byte, error) {
	var number = big.NewInt(1)
	if len(prior) != 0 {
		old, parseErr := x509.ParseRevocationList(prior)
		if parseErr != nil {
			return nil, parseErr
		}
		if err := old.CheckSignatureFrom(issuing); err != nil || old.Number == nil {
			return nil, fmt.Errorf("invalid committed issuing CRL")
		}
		if !force && old.NextUpdate.After(now.Add(2*time.Minute)) {
			return prior, nil
		}
		number = new(big.Int).Add(old.Number, big.NewInt(1))
	}
	key, err := parseECKeyPEM([]byte(keyPEM))
	if err != nil {
		return nil, err
	}
	var entries []x509.RevocationListEntry
	for _, d := range delegations {
		if d.RevokedAt == "" {
			continue
		}
		cert, parseErr := parseFirstCertificatePEM([]byte(d.CertPEM))
		if parseErr != nil {
			return nil, parseErr
		}
		if err = cert.CheckSignatureFrom(issuing); err != nil {
			return nil, err
		}
		at, parseErr := time.Parse(time.RFC3339, d.RevokedAt)
		if parseErr != nil {
			return nil, parseErr
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: cert.SerialNumber, RevocationTime: at})
	}
	der, err := inspectioncrl.Sign(issuing, key, number, entries, now, 5*time.Minute)
	if err != nil {
		return nil, err
	}
	if err = inspectioncrl.AcceptUpdate(prior, der, issuing, now); err != nil {
		return nil, err
	}
	return der, nil
}

// refreshIssuingCRLs is called by the active CP on a timer, not by a client
// fetching status. One committed snapshot serves every Edge after failover.
//
// ★★★ ONE ORGANIZATION'S FAILURE UNDID EVERY ORGANIZATION'S REFRESH (2026-12-07, review; reproduced with two
// organizations). An organization that brought its own root publishes that root's revocation list itself, and
// when that list expires this deployment refuses to sign under it — correctly, for that organization. The loop
// returned on the first such error and put EVERY row back to the committed snapshot, so the lists it had just
// signed for the organizations before it were thrown away and the ones after it were never signed. An issuing
// list lives five minutes: within five minutes of one customer letting a list lapse, no organization on the
// deployment could be issued interception material.
//
// Each organization is refreshed on its own. One that fails keeps exactly what was committed for it — nothing
// expired is accepted, and its own issuance stops when its list ends, as it must — and the rest are signed and
// saved together. The error names every organization that failed.
func (a *tenantInterceptionAuthority) refreshIssuingCRLs(ctx context.Context) error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.refreshLocked(); err != nil {
		return err
	}
	keys := make([]string, 0, len(a.issuers))
	for key := range a.issuers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var committed map[string]*storedTenantInterceptionIssuer
	var failed []error
	changed := false
	for _, key := range keys {
		row := a.issuers[key]
		if row == nil || row.CRLBaseURL == "" {
			continue
		}
		now := a.now().UTC()
		prior := append([]byte(nil), row.IssuingCRL...)
		err := signIssuingCRL(row, now, false)
		previousChanged := false
		if err == nil {
			previousChanged, err = refreshPreviousIssuingList(row, now)
		}
		if err != nil {
			// This organization's row goes back to what is committed; the others keep what was signed for them.
			if committed == nil {
				committed = restoreAuthoritySnapshot(a.snapshot, interceptionAuthorityRowKey)
			}
			if was, ok := committed[key]; ok {
				a.issuers[key] = was
			}
			failed = append(failed, fmt.Errorf("organization %q: %w", strings.TrimSpace(row.TenantID), err))
			continue
		}
		changed = changed || previousChanged || !bytes.Equal(prior, row.IssuingCRL)
	}
	if changed {
		if err := a.saveCRLLocked(ctx, false); err != nil {
			return errors.Join(append([]error{fmt.Errorf("the refreshed lists could not be saved: %w", err)}, failed...)...)
		}
	}
	return errors.Join(failed...)
}

func (a *tenantInterceptionAuthority) recordDelegation(ctx context.Context, tenant, edgeID, certPEM string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	row, ok, err := a.refreshedIssuerLocked(strings.TrimSpace(tenant))
	if err != nil {
		return err
	}
	if !ok || row.CRLBaseURL == "" {
		return fmt.Errorf("CRL-enabled authority required")
	}
	cert, err := parseFirstCertificatePEM([]byte(certPEM))
	if err != nil {
		return err
	}
	issuer, err := parseFirstCertificatePEM([]byte(row.IssuingCertPEM))
	if err != nil {
		return err
	}
	if err = cert.CheckSignatureFrom(issuer); err != nil {
		return err
	}
	root, err := parseFirstCertificatePEM([]byte(row.RootPEM))
	if err != nil {
		return err
	}
	if _, err = authorityCRLBase(root, issuer, row.TenantID, row.RootCRL, a.now(), row.RootListSignedHere); err != nil {
		return err
	}
	if !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero || cert.NotAfter.After(issuer.NotAfter) || cert.NotAfter.After(root.NotAfter) {
		return fmt.Errorf("invalid Edge delegation")
	}
	if strings.TrimSpace(edgeID) == "" {
		return fmt.Errorf("identified Edge required")
	}
	if row.Delegations == nil {
		row.Delegations = map[string]interceptionDelegation{}
	}
	fp := inspectioncrl.Fingerprint(cert)
	if old, exists := row.Delegations[fp]; exists {
		if old.EdgeID != edgeID || old.CertPEM != certPEM {
			return fmt.Errorf("delegation identity conflict")
		}
		return nil
	}
	row.Delegations[fp] = interceptionDelegation{EdgeID: edgeID, CertPEM: certPEM}
	return a.saveCRLLocked(ctx, false)
}

func (a *tenantInterceptionAuthority) publishLeafCRL(ctx context.Context, tenant, edgeID, fp string, der []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	row, ok, err := a.refreshedIssuerLocked(strings.TrimSpace(tenant))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("unknown authority")
	}
	// An Edge still signing under the issuing CA that was renewed publishes its list until its material ends.
	delegations := row.Delegations
	if _, current := delegations[fp]; !current && row.PreviousIssuing != nil {
		delegations = row.PreviousIssuing.Delegations
	}
	delegation, ok := delegations[fp]
	if !ok || delegation.EdgeID != edgeID {
		return fmt.Errorf("issuer does not belong to this Edge")
	}
	issuer, err := parseFirstCertificatePEM([]byte(delegation.CertPEM))
	if err != nil {
		return err
	}
	if err = inspectioncrl.AcceptUpdate(delegation.LeafCRL, der, issuer, a.now()); err != nil {
		return err
	}
	if list, _ := x509.ParseRevocationList(der); list.NextUpdate.Sub(list.ThisUpdate) > 5*time.Minute {
		return fmt.Errorf("leaf CRL validity exceeds five minutes")
	}
	delegation.LeafCRL = append([]byte(nil), der...)
	delegations[fp] = delegation
	return a.saveCRLLocked(ctx, false)
}

func (a *tenantInterceptionAuthority) updateRootCRL(ctx context.Context, tenant string, der []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	row, ok, err := a.refreshedIssuerLocked(strings.TrimSpace(tenant))
	if err != nil {
		return err
	}
	if !ok || row.CRLBaseURL == "" {
		return fmt.Errorf("CRL-enabled authority required")
	}
	if row.RootListSignedHere {
		return fmt.Errorf("this organization's root was made by the deployment, which signs its list itself " +
			"(each time it signs the next issuing authority) and takes none from outside. To withdraw its " +
			"issuing authority, replace the root")
	}
	root, err := parseFirstCertificatePEM([]byte(row.RootPEM))
	if err != nil {
		return err
	}
	if err = inspectioncrl.AcceptUpdate(row.RootCRL, der, root, a.now()); err != nil {
		return err
	}
	row.RootCRL = append([]byte(nil), der...)
	return a.saveCRLLocked(ctx, true)
}

func (a *tenantInterceptionAuthority) revokeDelegation(ctx context.Context, tenant, fp string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	row, ok, err := a.refreshedIssuerLocked(strings.TrimSpace(tenant))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("unknown authority")
	}
	d, ok := row.Delegations[fp]
	if !ok && row.PreviousIssuing != nil {
		// A delegation under the issuing CA that was renewed is revoked in that CA's list, which is served until
		// what was signed under it has ended.
		prev := row.PreviousIssuing
		d, ok = prev.Delegations[fp]
		if !ok {
			return fmt.Errorf("unknown issued delegation")
		}
		if d.RevokedAt != "" {
			return nil
		}
		old := d
		d.RevokedAt = a.now().UTC().Format(time.RFC3339)
		prev.Delegations[fp] = d
		issuing, err := parseFirstCertificatePEM([]byte(prev.IssuingCertPEM))
		if err == nil {
			prev.IssuingCRL, err = signIssuingList(issuing, prev.IssuingKeyPEM, prev.IssuingCRL, prev.Delegations, a.now().UTC(), true)
		}
		if err != nil {
			prev.Delegations[fp] = old
			return err
		}
		return a.saveCRLLocked(ctx, true)
	}
	if !ok {
		return fmt.Errorf("unknown issued delegation")
	}
	if d.RevokedAt != "" {
		return nil
	}
	old := d
	d.RevokedAt = a.now().UTC().Format(time.RFC3339)
	row.Delegations[fp] = d
	if err := signIssuingCRL(row, a.now().UTC(), true); err != nil {
		row.Delegations[fp] = old
		return err
	}
	return a.saveCRLLocked(ctx, true)
}

// Status is signed DER plus public issuer/chain bytes; never a private key.
type inspectionCRLStatus struct {
	Tenant    string   `json:"tenant"`
	IssuerPEM string   `json:"issuer_pem"`
	ChainPEM  string   `json:"chain_pem"`
	DER       []byte   `json:"der"`
	BaseURL   string   `json:"-"`
	BaseURLs  []string `json:"-"`
}

func (a *tenantInterceptionAuthority) crlStatus(ctx context.Context, tenant, fp string) (inspectionCRLStatus, error) {
	if a == nil {
		return inspectionCRLStatus{}, fmt.Errorf("CRL authority unavailable")
	}
	a.mu.Lock()
	row, ok, err := a.refreshedIssuerLocked(strings.TrimSpace(tenant))
	if err != nil {
		// Read-only status may use the last committed signed snapshot during
		// a store failover. ParseAndValidate below still enforces nextUpdate;
		// writes and issuance continue to require the shared store.
		row, ok = a.issuers[strings.TrimSpace(tenant)]
	}
	row = copyAuthority(row)
	a.mu.Unlock()
	if err != nil && !ok {
		return inspectionCRLStatus{}, err
	}
	if !ok || row.CRLBaseURL == "" {
		return inspectionCRLStatus{}, fmt.Errorf("unknown CRL authority")
	}
	root, err := parseFirstCertificatePEM([]byte(row.RootPEM))
	if err != nil {
		return inspectionCRLStatus{}, err
	}
	issuing, err := parseFirstCertificatePEM([]byte(row.IssuingCertPEM))
	if err != nil {
		return inspectionCRLStatus{}, err
	}
	// Revocation status must remain readable after the issuing authority is
	// revoked: these signed bytes are how clients learn that revocation. Keep
	// the origin, signature and freshness checks; issuance separately rejects
	// revoked authorities through authorityCRLBases.
	bases, err := inspectioncrl.BasesFromPoints(issuing.CRLDistributionPoints, row.TenantID, root)
	if err != nil || len(bases) == 0 || bases[0] != row.CRLBaseURL {
		return inspectionCRLStatus{}, fmt.Errorf("CRL distribution origins differ from the committed authority")
	}
	if _, err = validRootCRL(row.RootCRL, root, a.now(), row.RootListSignedHere); err != nil {
		return inspectionCRLStatus{}, err
	}
	rootList := false
	status := inspectionCRLStatus{Tenant: row.TenantID, BaseURL: row.CRLBaseURL, BaseURLs: bases}
	// ★ THE CERTIFICATES, WRITTEN OUT FROM THEMSELVES — NEVER THE STORED TEXT. This answer goes to every
	// operating Edge. An authority stored before imports refused anything but one certificate may hold its
	// private key in the same field, and the stored text handed on here would give each Edge the organization's
	// long-lived issuing key, which the per-Edge delegation exists to keep off them.
	rootPEM, issuingPEM := interceptionCertPEM(root), interceptionCertPEM(issuing)
	switch fp {
	case inspectioncrl.Fingerprint(root):
		status.IssuerPEM = rootPEM
		status.DER = row.RootCRL
		rootList = true
	case inspectioncrl.Fingerprint(issuing):
		status.IssuerPEM = issuingPEM
		status.ChainPEM = rootPEM
		status.DER = row.IssuingCRL
	default:
		// The issuing CA that was renewed, and the delegations under it, are served until what was signed under
		// them has ended: a device that met one of them at a handshake asks for its list.
		var previous *x509.Certificate
		if row.PreviousIssuing != nil {
			previous, _ = parseFirstCertificatePEM([]byte(row.PreviousIssuing.IssuingCertPEM))
		}
		if previous != nil && fp == inspectioncrl.Fingerprint(previous) {
			status.IssuerPEM = interceptionCertPEM(previous)
			status.ChainPEM = rootPEM
			status.DER = row.PreviousIssuing.IssuingCRL
			break
		}
		d, exists := row.Delegations[fp]
		chainAbove := issuingPEM
		if !exists && previous != nil {
			d, exists = row.PreviousIssuing.Delegations[fp]
			chainAbove = interceptionCertPEM(previous)
		}
		if !exists {
			return inspectionCRLStatus{}, fmt.Errorf("unknown issued delegation")
		}
		status.IssuerPEM = onlyTheCertificate(d.CertPEM)
		status.ChainPEM = chainAbove + rootPEM
		status.DER = d.LeafCRL
	}
	issuer, err := parseFirstCertificatePEM([]byte(status.IssuerPEM))
	if err != nil {
		return inspectionCRLStatus{}, err
	}
	if rootList {
		_, err = validRootCRL(status.DER, issuer, a.now(), row.RootListSignedHere)
	} else {
		_, err = inspectioncrl.ParseAndValidate(status.DER, issuer, a.now())
	}
	if err != nil {
		return inspectionCRLStatus{}, err
	}
	return status, nil
}

func interceptionCertPEM(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}
