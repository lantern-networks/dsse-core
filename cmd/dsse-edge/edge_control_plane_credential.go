package main

// edge_control_plane_credential.go — what an Edge needs from its control plane, and nothing more.
//
// ★ THE CONFIG-PULL IDENTITY WAS THE SHARED OWNER SECRET (the machine-credential separation). -steer-exclusion-source-token defaults to
// -admin-token, so the credential an Edge presents to its control plane on every poll was the same
// owner-level break-glass a human uses — which means a leaked pull credential is an owner of the deployment,
// and a compromised Edge can author policy for every organization rather than read its own configuration.
//
// The machine path's routes are listed here with the permission each one needs, so the token
// minted for it can be that and no more.
type edgeControlPlaneCall struct {
	Method string
	Path   string
	// Permission is the scope the route is gated on.
	Permission string
	// Why records what stops working without it, because a scope list with no reasons is one nobody can
	// safely shorten and everybody widens.
	Why string
}

// ★★ THE WHOLE LIST, AND IT IS WHAT THE FLEET'S CREDENTIAL IS ANSWERED ON (fifteenth review of 2026-11-20). The
// fleet's credential is a secret every Edge holds; answered on any route its permissions reached, it changed the
// operator's steering exclusions, issued signed device profiles and renewed connectors' credentials — acts of an
// administrator, not reports or reads of an Edge. The middleware answers it on these routes only
// (fleetMayCall), and fleetCredentialScopes is this list's permissions. A route an Edge comes to call is added here,
// with what stops working without it.
var edgeControlPlaneCalls = []edgeControlPlaneCall{
	{Method: "GET", Path: "/admin/config-bundle", Permission: "admin.policy.read",
		Why: "the versioned configuration this Edge enforces — policies, the tenant registry, tombstones, purge " +
			"orders and the operator delegations. Without it the Edge keeps serving whatever it last applied"},
	{Method: "GET", Path: "/admin/config-section-page", Permission: "admin.policy.read",
		Why: "a section of the configuration too large for one answer, in pages"},
	{Method: "GET", Path: "/admin/grant-bundle-page", Permission: "admin.policy.read",
		Why: "bounded, signed pages of the fleet grant evidence formerly embedded in the configuration bundle"},
	{Method: "GET", Path: "/admin/authentication-grants", Permission: "admin.policy.read",
		Why: "the authentication grants an Edge refreshes between bundles"},
	{Method: "POST", Path: "/admin/fleet/config-status", Permission: "admin.policy.read",
		Why: "which generation of the configuration this Edge applied — the fleet view and the erasure evidence"},
	{Method: "GET", Path: "/admin/steer-exclusions", Permission: "admin.steering.read",
		Why: "the admin-managed steering exclusions this Edge's devices are told about"},
	{Method: "GET", Path: "/admin/device-runtime", Permission: "admin.enrollment.read",
		Why: "the devices' runtime state this Edge starts from"},
	{Method: "GET", Path: "/admin/revocations", Permission: "admin.endpoints.read",
		Why: "what is revoked: without it a blocked device is refused nowhere"},
	{Method: "POST", Path: "/admin/revocations/report", Permission: "admin.endpoints.write",
		Why: "what this Edge observed, recorded for an administrator — never enforced from here"},
	{Method: "POST", Path: "/admin/fleet/enrolment-token/verify", Permission: "admin.enrollment.write",
		Why: "whether a one-time enrolment token may be used, decided once for the fleet"},
	{Method: "POST", Path: "/admin/fleet/enrolment-token/spend", Permission: "admin.enrollment.write",
		Why: "spending it, once for the fleet"},
	{Method: "POST", Path: "/admin/fleet/identity-claim/claim", Permission: "admin.enrollment.write",
		Why: "the one-time claim on a device's name before a certificate is issued for it"},
	{Method: "POST", Path: "/admin/fleet/identity-claim/release", Permission: "admin.enrollment.write",
		Why: "giving back a claim whose enrolment did not happen"},
	{Method: "POST", Path: "/admin/fleet/identity-claim/backfill", Permission: "admin.enrollment.write",
		Why: "the claims of the devices this Edge enrolled whose reports have not arrived, offered as it starts"},
	{Method: "GET", Path: "/admin/agent-rollouts", Permission: "admin.agents.read",
		Why: "the release rollouts this Edge offers devices"},
	{Method: "GET", Path: "/admin/agent-rollout", Permission: "admin.agents.read",
		Why: "one rollout"},
	{Method: "GET", Path: "/admin/agent-updates/distribution", Permission: "admin.agent_updates.distribution.read",
		Why: "every organization's published releases, for the Edge to offer the right one to each device"},
	{Method: "GET", Path: "/admin/agent-update-artifact", Permission: "admin.agents.read",
		Why: "a release's package"},
	{Method: "GET", Path: "/admin/agent-update-retries", Permission: "admin.agents.read",
		Why: "the administrators' requests that one device try a release again, put in that device's plan"},
	{Method: "GET", Path: "/admin/session", Permission: "admin.state.read",
		Why: "resolving the fleet's own credential when another node is asked with it (a node's own account " +
			"of itself, dsse-install -verify)"},
}

// fleetMayCall reports whether the fleet's credential is answered on method and path.
func fleetMayCall(method, path string) bool {
	for _, call := range edgeControlPlaneCalls {
		if call.Method == method && call.Path == path {
			return true
		}
	}
	return false
}

// edgeControlPlaneScopes is the scope set a machine credential for this path should carry.
//
// It is WRITE-narrow on purpose: the writes are the reports and the one-time decisions of the list above. Holding it
// cannot author policy, cannot touch PKI, cannot administer a device or a connector and cannot mint a token — which
// is the difference between a leaked Edge's credential and a leaked deployment.
func edgeControlPlaneScopes() []string {
	seen := map[string]bool{}
	scopes := []string{}
	for _, call := range edgeControlPlaneCalls {
		if seen[call.Permission] {
			continue
		}
		seen[call.Permission] = true
		scopes = append(scopes, call.Permission)
	}
	return scopes
}
