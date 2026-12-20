package main

import (
	"context"
	"time"

	"github.com/lantern-networks/dsse-core/enrolltoken"
)

// issueEnrolmentToken issues one token. groupID is the id of the group named, recorded where the store can keep it
// (enrolltoken.GroupIssuer); a store that cannot names the group by name alone, as tokens were before.
func issueEnrolmentToken(ctx context.Context, tokens enrolltoken.Authority, policy enrolltoken.Policy, tenant, group, groupID, label, issuedBy, issuedByLabel string, expires, now time.Time) (enrolltoken.Token, string, error) {
	if group != "" && groupID != "" {
		if checked, ok := tokens.(interface {
			IssueForGroupContext(context.Context, enrolltoken.Policy, string, string, string, string, string, string, time.Time, time.Time) (enrolltoken.Token, string, error)
		}); ok {
			return checked.IssueForGroupContext(ctx, policy, tenant, group, groupID, label, issuedBy, issuedByLabel, expires, now)
		}
		if grouped, ok := tokens.(enrolltoken.GroupIssuer); ok {
			return grouped.IssueForGroup(policy, tenant, group, groupID, label, issuedBy, issuedByLabel, expires, now)
		}
	}
	if checked, ok := tokens.(interface {
		IssueContext(context.Context, enrolltoken.Policy, string, string, string, string, string, time.Time, time.Time) (enrolltoken.Token, string, error)
	}); ok {
		return checked.IssueContext(ctx, policy, tenant, group, label, issuedBy, issuedByLabel, expires, now)
	}
	return tokens.Issue(policy, tenant, group, label, issuedBy, issuedByLabel, expires, now)
}
func spendEnrolmentToken(ctx context.Context, tokens enrolltoken.Authority, id, tenant, device string, now time.Time) (enrolltoken.Token, error) {
	if checked, ok := tokens.(interface {
		SpendContext(context.Context, string, string, string, time.Time) (enrolltoken.Token, error)
	}); ok {
		return checked.SpendContext(ctx, id, tenant, device, now)
	}
	return tokens.Spend(id, tenant, device, now)
}

func verifyEnrolmentToken(ctx context.Context, tokens enrolltoken.Authority, secret, tenant string, now time.Time) (enrolltoken.Token, error) {
	if checked, ok := tokens.(interface {
		VerifyContext(context.Context, string, string, time.Time) (enrolltoken.Token, error)
	}); ok {
		return checked.VerifyContext(ctx, secret, tenant, now)
	}
	return tokens.Verify(secret, tenant, now)
}
