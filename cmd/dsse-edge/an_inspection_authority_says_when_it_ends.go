package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/edgeplane"
)

// ★★★ AN ORGANIZATION'S INSPECTION AUTHORITY ENDS, AND NOTHING SAID SO (measured 2026-11-27 on a lab whose clocks
// were walked two years on).
//
// The authority a deployment makes for an organization issues for two years. The day it ended, the control plane
// stopped handing its material to the Edges — rightly: a certificate signed under an ended authority is one every
// device refuses — and every device of that organization was refused at the door, together. Twenty-five days
// before, no log and no screen had mentioned it; the remaining days were shown only to somebody who opened the
// certificates page. The watch that warns of an authority running out covers the authorities devices are enrolled
// under, not this one.
//
// So the end is said where an operator looks: in the organization's setup, which the organizations list and the
// organization's own page are drawn from, and in the control plane's log once a day from thirty days out.
const inspectionAuthorityEndingWindow = 30 * 24 * time.Hour

// inspectionAuthorityEnd is when an organization's inspection authority stops being usable: the earliest end in the
// chain it signs under.
type inspectionAuthorityEnd struct {
	EndsAt     time.Time
	DaysLeft   int
	Ended      bool
	EndingSoon bool
}

// inspectionAuthorityEndOf judges ends — the ends of the certificates in the chain — at now. It answers false when
// none of them is a time.
func inspectionAuthorityEndOf(now time.Time, ends ...time.Time) (inspectionAuthorityEnd, bool) {
	var first time.Time
	for _, end := range ends {
		if end.IsZero() {
			continue
		}
		if first.IsZero() || end.Before(first) {
			first = end
		}
	}
	if first.IsZero() {
		return inspectionAuthorityEnd{}, false
	}
	left := first.Sub(now)
	out := inspectionAuthorityEnd{EndsAt: first.UTC(), Ended: left <= 0}
	if !out.Ended {
		out.DaysLeft = int(left / (24 * time.Hour))
		out.EndingSoon = left <= inspectionAuthorityEndingWindow
	}
	return out, true
}

// certificateEndInPEM is the end of the first certificate in raw, or the zero time.
func certificateEndInPEM(raw string) time.Time {
	block, _ := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}
	}
	return cert.NotAfter
}

// inspectionAuthorityEndOnThisEdge is the end of the authority this Edge signs an organization's inspected traffic
// under: its issuing certificate's, or its root's if that comes first.
func inspectionAuthorityEndOnThisEdge(issuer edgeplane.OfflineTenantInterceptionIssuer, now time.Time) (inspectionAuthorityEnd, bool) {
	issuing, _ := time.Parse(time.RFC3339, issuer.IntermediateEnd)
	return inspectionAuthorityEndOf(now, issuing, certificateEndInPEM(issuer.RootPEM))
}

// inspectionAuthorityEndingDetail is the sentence the setup carries beside the authority's name.
func inspectionAuthorityEndingDetail(name string, end inspectionAuthorityEnd) string {
	return fmt.Sprintf("%s — ends %s, in %d day(s); when it does, every device of this organization is refused "+
		"at the door. Make or load the next authority before then", name, end.EndsAt.Format("2006-01-02"), end.DaysLeft)
}

// watchInspectionAuthoritiesEnding says, when started and then once for each day on the wall, which organizations'
// inspection authorities end within thirty days or have ended. It looks hourly, because a day on the wall is not a
// day this process has run: a clock that is set must not leave the warning unsaid.
func watchInspectionAuthoritiesEnding(authority *tenantInterceptionAuthority, now func() time.Time, logf func(string, ...any)) func() {
	if authority == nil {
		return func() {}
	}
	if now == nil {
		now = time.Now
	}
	if logf == nil {
		logf = log.Printf
	}
	var mu sync.Mutex
	said := ""
	look := func() {
		at := now()
		day := at.UTC().Format("2006-01-02")
		mu.Lock()
		if said == day {
			mu.Unlock()
			return
		}
		said = day
		mu.Unlock()
		reportInspectionAuthoritiesEnding(authority, at, logf)
	}
	look()
	ticker := time.NewTicker(time.Hour)
	stop := make(chan struct{})
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				look()
			case <-stop:
				return
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(stop) }) }
}

// reportInspectionAuthoritiesEnding says one line for each organization whose authority ends soon or has ended.
func reportInspectionAuthoritiesEnding(authority *tenantInterceptionAuthority, at time.Time, logf func(string, ...any)) {
	for _, tenant := range authority.Organizations() {
		row, ok := authority.Row(tenant)
		if !ok {
			continue
		}
		end, ok := inspectionAuthorityEndOf(at, certificateEndInPEM(row.IssuingCertPEM), certificateEndInPEM(row.RootPEM))
		switch {
		case !ok:
		case end.Ended:
			logf("tenant_inspection_authority ★ ENDED tenant=%q ended_at=%s — every device of this organization is "+
				"refused at the door: nothing can be signed under an authority that has ended. Make or load the next "+
				"authority for it (Console: Certificates).", tenant, end.EndsAt.Format(time.RFC3339))
		case end.EndingSoon && renewsItself(authority, tenant, row):
			// The deployment renews this one a year before it ends; thirty days out means it has not managed to.
			logf("tenant_inspection_authority ★ ENDING tenant=%q not_after=%s days_left=%d — this deployment renews "+
				"its issuing CA under the same root and has NOT managed to (see the RENEWAL FAILED lines of the "+
				"leading control plane). When it ends every device of this organization is refused at the door.",
				tenant, end.EndsAt.Format(time.RFC3339), end.DaysLeft)
		case end.EndingSoon:
			logf("tenant_inspection_authority ★ ENDING tenant=%q not_after=%s days_left=%d — when it ends every "+
				"device of this organization is refused at the door, together. Make or load the next authority before "+
				"then (Console: Certificates); devices are moved across while both are held.",
				tenant, end.EndsAt.Format(time.RFC3339), end.DaysLeft)
		}
	}
}

// renewsItself answers whether the deployment renews this authority's issuing CA itself, and that the root outlives
// the next one — so an ending it is about to reach is a renewal that has not happened, not a root to replace.
func renewsItself(authority *tenantInterceptionAuthority, tenant string, row storedTenantInterceptionIssuer) bool {
	renews, _ := authority.issuingRenewal(tenant, row)
	if !renews {
		return false
	}
	return certificateEndInPEM(row.RootPEM).After(certificateEndInPEM(row.IssuingCertPEM).Add(time.Hour))
}
