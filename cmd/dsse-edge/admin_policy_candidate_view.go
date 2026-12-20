package main

import (
	"context"
	"math"

	"github.com/lantern-networks/dsse-core/policycandidate"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// A derived projection, deliberately not a persisted candidate property. The
// Console registers this validated name at the CP, where Edge-local IDs may not exist.
type policyCandidateView struct {
	policycandidate.Candidate
	RegistrationHost string `json:"registration_host,omitempty"`
}

func policyCandidateForView(c policycandidate.Candidate) policyCandidateView {
	v := policyCandidateView{Candidate: c}
	if c.Source == policycandidate.SourceCertPinningDetection {
		if host, highRisk, err := policycandidate.CertPinBypassTarget(c); err == nil && !highRisk {
			v.RegistrationHost = host
		}
	}
	return v
}

// ★ A SITE IS REGISTERED WHILE ITS RULE EXISTS. Registering a site to bypass writes an Egress rule
// (certpin-rule-<candidate id>), and that rule is the bypass: nothing else stops the site from being decrypted,
// and startup does not recreate rules from candidate status. The candidate's stored "materialized" is the record
// that registration was asked for. Read as the site's state, it kept the site "Registered" on Sites to Bypass
// after the rule was gone: deleted in Internet Access without the candidate being updated, or never saved
// because the registration stopped after the candidate was. So the status is read against the rule each time
// the candidate is shown: a registration whose rule does not exist is reported as approved (accepted and not in
// effect), which the screen offers to register again. The stored history is not rewritten.
func certPinCandidateAsRead(c policycandidate.Candidate, rules *policyrule.Store) policycandidate.Candidate {
	if rules == nil || c.Source != policycandidate.SourceCertPinningDetection || c.Status != "materialized" {
		return c
	}
	if _, ok := rules.Get(c.TenantID, "certpin-rule-"+c.CandidateID); ok {
		return c
	}
	c.Status = "approved"
	return c
}

// listPolicyCandidatesAsRead lists the tenant's candidates with each status as read against the rules. Reading a
// registration against its rule moves it from materialized to approved, so a filter on either of those two is
// applied to the status as read rather than to the stored one.
func listPolicyCandidatesAsRead(ctx context.Context, store policycandidate.RuntimeStore, rules *policyrule.Store, tenantID string, options policycandidate.ListOptions) ([]policyCandidateView, int, int, error) {
	result, err := store.List(ctx, tenantID, options)
	if err != nil {
		return nil, 0, 0, err
	}
	candidates, count := result.Candidates, result.Count
	if rules != nil && (options.Status == "approved" || options.Status == "materialized") {
		all, err := store.List(ctx, tenantID, policycandidate.ListOptions{CandidateType: options.CandidateType, Limit: math.MaxInt})
		if err != nil {
			return nil, 0, 0, err
		}
		candidates = nil
		for _, c := range all.Candidates {
			if certPinCandidateAsRead(c, rules).Status == options.Status {
				candidates = append(candidates, c)
			}
		}
		count = len(candidates)
		if len(candidates) > result.Limit {
			candidates = candidates[:result.Limit]
		}
	}
	rows := make([]policyCandidateView, 0, len(candidates))
	for _, c := range candidates {
		rows = append(rows, policyCandidateForView(certPinCandidateAsRead(c, rules)))
	}
	return rows, count, result.Limit, nil
}
