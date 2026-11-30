package main

import (
	"strings"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/policy"
)

// runtimeEvaluatorForTenant applies tenant-scoped Connector Access posture and
// rules for the identity proven on this flow. The base bundle names the node's
// tenant, which may differ from the mTLS device's tenant on a shared Edge.
func runtimeEvaluatorForTenant(base decision.Evaluator, store policy.RuntimeStore, tenantID string) decision.Evaluator {
	base.PolicyBundle.TenantID = strings.TrimSpace(tenantID)
	return runtimeEvaluatorForPolicyStore(base, store)
}

// evaluatorForTheOrganization is current when it was built for tenant, and otherwise the evaluator built for
// tenant: that organization's rules, posture and grants, not the ones of the organization this Edge was started
// for. An empty tenant leaves current as it is — a single-organization deployment names none.
func evaluatorForTheOrganization(base decision.Evaluator, store policy.RuntimeStore, current decision.Evaluator, tenant string) decision.Evaluator {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" || tenant == strings.TrimSpace(current.PolicyBundle.TenantID) {
		return current
	}
	return runtimeEvaluatorForTenant(base, store, tenant)
}
