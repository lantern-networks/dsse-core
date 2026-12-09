package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"sort"
	"time"

	"github.com/lantern-networks/dsse-core/inspectioncrl"
)

// tenant_interception_issuing_renewal.go — signing an organization's next issuing CA under the root it already has.
//
// ★★★ THE ROOT STAYS; ONLY THE ISSUING CA IS SIGNED AGAIN (2026-12-06, decided on a lab day). The authority a
// deployment made for an organization could not outlive its issuing CA: the root's key had been given up, so on
// the day the issuing CA's two years ended the whole authority had to be replaced — a new root, put on every
// device by the organization's administrator, for a deployment that had not changed. The root's key is kept now
// (tenant_interception_root_keys.go), and a year before the issuing CA ends the leader signs the next one under
// the same root. Devices trust the root, so nothing on a device changes; every Edge sees the authority's
// generation move and fetches material under the new issuing CA.
//
// The issuing CA it replaces stays in the row as PreviousIssuing until what was signed under it — the short-lived
// per-Edge tier, twelve hours at most — has ended, so a device that met it at a handshake can still read its list.

// interceptionPreviousIssuingServedAtLeast is how long the replaced CA's lists are served when nothing was signed
// under it that outlives this.
const interceptionPreviousIssuingServedAtLeast = 10 * time.Minute

type previousInterceptionIssuing struct {
	IssuingCertPEM string                            `json:"issuing_cert_pem"`
	IssuingKeyPEM  string                            `json:"issuing_key_pem"`
	IssuingCRL     []byte                            `json:"issuing_crl,omitempty"`
	Delegations    map[string]interceptionDelegation `json:"delegations,omitempty"`
	ServedUntil    string                            `json:"served_until"`
}

// refreshPreviousIssuingList keeps the replaced CA's list fresh until it is no longer served, then drops it. It
// answers whether the row changed.
func refreshPreviousIssuingList(row *storedTenantInterceptionIssuer, now time.Time) (bool, error) {
	prev := row.PreviousIssuing
	if prev == nil {
		return false, nil
	}
	until, err := time.Parse(time.RFC3339, prev.ServedUntil)
	if err != nil || !now.Before(until) {
		row.PreviousIssuing = nil
		return true, nil
	}
	if row.CRLBaseURL == "" {
		return false, nil
	}
	issuing, err := parseFirstCertificatePEM([]byte(prev.IssuingCertPEM))
	if err != nil {
		return false, err
	}
	der, err := signIssuingList(issuing, prev.IssuingKeyPEM, prev.IssuingCRL, prev.Delegations, now, false)
	if err != nil {
		return false, err
	}
	changed := string(der) != string(prev.IssuingCRL)
	prev.IssuingCRL = der
	return changed, nil
}

// renewInterceptionIssuing signs, for every authority whose issuing CA ends within a year and whose root's key this
// deployment holds, the next issuing CA under that root, and commits them together. It answers the organizations
// renewed; an error names the ones that could not be, and does not undo the ones that were.
func (a *tenantInterceptionAuthority) renewInterceptionIssuing(ctx context.Context) ([]string, error) {
	if a == nil || a.rootKeys == nil {
		return nil, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.refreshLocked(); err != nil {
		return nil, err
	}
	now := a.now().UTC()
	next := restoreAuthoritySnapshot(a.snapshot, interceptionAuthorityRowKey)
	tenants := make([]string, 0, len(next))
	for tenant := range next {
		tenants = append(tenants, tenant)
	}
	sort.Strings(tenants)
	var renewed []string
	var failed []error
	for _, tenant := range tenants {
		did, err := renewIssuingOf(next[tenant], a.rootKeys, now, a.issuingRenewBefore())
		if err != nil {
			failed = append(failed, fmt.Errorf("%q: %w", tenant, err))
			continue
		}
		if did {
			renewed = append(renewed, tenant)
		}
	}
	if len(renewed) == 0 {
		return nil, errors.Join(failed...)
	}
	a.issuers = next
	if err := a.saveLocked(); err != nil {
		return nil, fmt.Errorf("the renewed issuing authorities could not be saved, so none of them took effect: %w", err)
	}
	return renewed, errors.Join(failed...)
}

// renewIssuingOf renews row's issuing CA in place when it is due and the root's key is kept. It changes row only
// when it answers true.
func renewIssuingOf(row *storedTenantInterceptionIssuer, keys *interceptionRootKeys, now time.Time, renewBefore time.Duration) (bool, error) {
	if row == nil {
		return false, nil
	}
	issuing, err := parseFirstCertificatePEM([]byte(row.IssuingCertPEM))
	if err != nil {
		return false, err
	}
	if issuing.NotAfter.Sub(now) > renewBefore {
		return false, nil
	}
	root, err := parseFirstCertificatePEM([]byte(row.RootPEM))
	if err != nil {
		return false, err
	}
	// A root that ends before the next CA would add an hour is not renewed under: its end is said by the notice of an
	// ending authority, and the way on is the next root.
	until := now.Add(tenantInterceptionIssuingValidity)
	if until.After(root.NotAfter) {
		until = root.NotAfter
	}
	if !until.After(issuing.NotAfter.Add(time.Hour)) {
		return false, nil
	}
	rootKey, held, err := keys.KeyFor(row.TenantID, root)
	if err != nil || !held {
		return false, err
	}
	var origins []string
	var number *big.Int
	if row.CRLBaseURL != "" {
		origins, err = inspectioncrl.BasesFromPoints(issuing.CRLDistributionPoints, row.TenantID, root)
		if err != nil {
			return false, fmt.Errorf("the issuing CA's revocation origins cannot be read again: %w", err)
		}
		old, parseErr := x509.ParseRevocationList(row.RootCRL)
		if parseErr != nil || old.Number == nil {
			return false, fmt.Errorf("the root's committed list cannot be read: %v", parseErr)
		}
		number = new(big.Int).Add(old.Number, big.NewInt(1))
	}
	issued, err := signInterceptionIssuingUnder(root, rootKey, issuing.Subject, row.TenantID, now, origins, number)
	if err != nil {
		return false, err
	}
	served := now.Add(interceptionPreviousIssuingServedAtLeast)
	live := map[string]interceptionDelegation{}
	for fp, d := range row.Delegations {
		cert, parseErr := parseFirstCertificatePEM([]byte(d.CertPEM))
		if parseErr != nil || !cert.NotAfter.After(now) {
			continue
		}
		live[fp] = d
		if cert.NotAfter.After(served) {
			served = cert.NotAfter
		}
	}
	renewed := *row
	renewed.PreviousIssuing = &previousInterceptionIssuing{
		IssuingCertPEM: row.IssuingCertPEM, IssuingKeyPEM: row.IssuingKeyPEM, IssuingCRL: row.IssuingCRL,
		Delegations: live, ServedUntil: served.UTC().Format(time.RFC3339),
	}
	renewed.IssuingCertPEM, renewed.IssuingKeyPEM = issued.CertPEM, issued.KeyPEM
	renewed.IssuingCRL, renewed.Delegations = nil, nil
	if len(issued.RootCRL) > 0 {
		renewed.RootCRL = issued.RootCRL
	}
	if renewed.CRLBaseURL != "" {
		if err := signIssuingCRL(&renewed, now, true); err != nil {
			return false, fmt.Errorf("the new issuing CA's list could not be signed: %w", err)
		}
	}
	*row = renewed
	return true, nil
}

// renewalLookEvery is how often the leader looks. The year of margin makes minutes irrelevant; the look reads the
// kept keys only for authorities that are due.
const renewalLookEvery = 10 * time.Minute

// startInterceptionIssuingRenewal looks on a timer while this node may write (isLeader), and records each renewal
// with record and each failure in the log, every time it happens.
func startInterceptionIssuingRenewal(a *tenantInterceptionAuthority, isLeader func() bool,
	record func(tenant string)) {
	if a == nil || a.rootKeys == nil {
		return
	}
	look := func() {
		if isLeader != nil && !isLeader() {
			return
		}
		renewed, err := a.renewInterceptionIssuing(trustDistributionWriteContext(context.Background()))
		for _, tenant := range renewed {
			log.Printf("tenant_interception_authority RENEWED the issuing CA of %q under the same root — devices "+
				"keep the root they hold; every Edge takes material under the new issuing CA as it next fetches", tenant)
			if record != nil {
				record(tenant)
			}
		}
		if err != nil {
			log.Printf("tenant_interception_authority ★ RENEWAL FAILED: %v — the issuing CA ends on the date the "+
				"Certificates page shows; this is tried again in %s", err, renewalLookEvery)
		}
	}
	go func() {
		look()
		ticker := time.NewTicker(renewalLookEvery)
		defer ticker.Stop()
		for range ticker.C {
			look()
		}
	}()
}

// issuingRenewal answers whether the deployment renews row's issuing CA itself — it holds the root's key — and on
// which day it will (a year before the current one ends, or at once if that is past).
func (a *tenantInterceptionAuthority) issuingRenewal(tenant string, row storedTenantInterceptionIssuer) (bool, time.Time) {
	if a == nil || a.rootKeys == nil {
		return false, time.Time{}
	}
	root, err := parseFirstCertificatePEM([]byte(row.RootPEM))
	if err != nil {
		return false, time.Time{}
	}
	if _, held, err := a.rootKeys.KeyFor(tenant, root); err != nil || !held {
		return false, time.Time{}
	}
	issuing, err := parseFirstCertificatePEM([]byte(row.IssuingCertPEM))
	if err != nil {
		return false, time.Time{}
	}
	return true, issuing.NotAfter.Add(-a.issuingRenewBefore())
}

// setIssuingRenewBefore takes an administrator's -interception-issuing-renew-before. Bounded both ways: under an hour
// leaves no time to try again before the end, and at or past the issuing CA's own life every look would sign another.
func (a *tenantInterceptionAuthority) setIssuingRenewBefore(d time.Duration) error {
	if d < time.Hour || d >= tenantInterceptionIssuingValidity {
		return fmt.Errorf("%s is outside [1h, %s): it must leave time to try again and be shorter than the issuing CA's life",
			d, tenantInterceptionIssuingValidity)
	}
	a.renewBefore = d
	return nil
}

func (a *tenantInterceptionAuthority) issuingRenewBefore() time.Duration {
	if a == nil || a.renewBefore <= 0 {
		return tenantInterceptionIssuingRenewBefore
	}
	return a.renewBefore
}

// registerInterceptionIssuingRenewBeforeFlag defines -interception-issuing-renew-before (DSSE_INTERCEPTION_ISSUING_RENEW_BEFORE
// in a deployment's environment); setIssuingRenewBefore bounds it.
func registerInterceptionIssuingRenewBeforeFlag() *time.Duration {
	return flag.Duration("interception-issuing-renew-before", tenantInterceptionIssuingRenewBefore,
		"how long before an organization's issuing CA ends the leading control plane signs the next one under the same root, for the "+
			"authorities whose root key this deployment holds. At least an hour and less than the issuing CA's two years")
}
