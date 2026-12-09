package main

import (
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/enrolltoken"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// A route called by a literal path, or by one formatted after its base ("%s/admin/...").
var edgeControlPlaneAdminPath = regexp.MustCompile(`(?:"|%s)(/admin/[a-z0-9\-/]+)(?:\?|")`)

// edgeControlPlaneCallsThroughAConfiguredURL are the routes an Edge calls at an address an operator gives whole, which
// no source names: the session an Edge asks the control plane to resolve (-admin-session-authority-url).
var edgeControlPlaneCallsThroughAConfiguredURL = map[string]string{
	"/admin/session": "-admin-session-authority-url names it whole (admin_session_authority.go)",
}

// The files that make up the Edge's machine path to its control plane. Named rather than discovered, because
// the point of the gate is to notice when another one appears.
// Since the fifteenth review of 2026-11-20 the list is also what the fleet's credential is answered on, so every
// file that calls the control plane with it is here.
var edgeControlPlaneSyncFiles = []string{
	"config_bundle_sync.go",
	"config_bundle_grant_pages.go",
	"a_large_section_is_fetched_in_pages.go",
	"auth_grant_refresh.go",
	"fleet_config_status.go",
	"steer_exclusion_sync.go",
	"device_runtime_hydrate.go",
	"revocation_sync.go",
	"enrolment_token_remote.go",
	"enrolled_identity_claim_remote.go",
	"agent_rollout_sync.go",
	"admin_agent_update_retry.go",
	"admin_agent_update_publish.go",
	"admin_session_authority.go",
}

// ★ THE SCOPE LIST HAS TO FOLLOW THE CALLS, OR IT IS A DOCUMENT (the machine-credential separation, 2026-08-16). The credential an Edge
// presents to its control plane was the shared owner secret, so nobody had ever had to know what the machine
// path actually needs. Once it is a narrow token, adding a fourth call without adding its scope produces a
// pull that fails at 3am — and the tempting fix, at 3am, is to widen the token back to owner.
//
// So this reads the sync sources for the control-plane routes they call and checks the list covers exactly
// those, in both directions: a call with no scope fails, and a scope with no call fails too.
func TestTheControlPlaneCredentialCoversExactlyTheCallsItMakes(t *testing.T) {
	wasCP := edgeIsControlPlane
	edgeIsControlPlane = true
	t.Cleanup(func() { edgeIsControlPlane = wasCP })
	// The server as it is served — not a mux it was once returned as, which made this skip on every build until
	// the sixteenth review of 2026-11-20 — asked with the fleet's credential: a route that does not exist is the
	// mux's own 404 or 405.
	// With the permissions the fleet's credential is given in production, not all of them (seventeenth review of
	// 2026-11-20): a route whose permission the list gets wrong is refused by the middleware, and that is a failure.
	ev := testEvaluator()
	useTheFleetCredentialForTest(t, "the-fleets-secret", ev.PolicyBundle.TenantID, fleetCredentialScopes...)
	ledger := enrolledinventory.NewLedger()
	handler := newServerWithConfig(serverConfig{Evaluator: ev, AdminAuth: newAdminAuthStore(),
		FleetConfigStatus: newFleetConfigStatusStore(time.Second), EnrolledLedger: ledger,
		EnrolmentTokens: enrolltoken.NewStore(), FleetIdentityClaimer: adminRBACMatrixClaims{}})

	called := map[string]bool{}
	for _, name := range edgeControlPlaneSyncFiles {
		raw, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatalf("read %s: %v — the machine path moved and this gate did not", name, err)
		}
		for _, match := range edgeControlPlaneAdminPath.FindAllStringSubmatch(string(raw), -1) {
			called[match[1]] = true
		}
	}
	if len(called) == 0 {
		t.Fatal("no control-plane route was found in the sync sources, so this gate is measuring nothing")
	}
	for path := range edgeControlPlaneCallsThroughAConfiguredURL {
		called[path] = true
	}

	listed := map[string]bool{}
	for _, call := range edgeControlPlaneCalls {
		listed[call.Path] = true
		if strings.TrimSpace(call.Why) == "" {
			t.Fatalf("%s is listed with no reason; a scope list nobody can argue with only grows", call.Path)
		}
		// The permission has to be the one the route is really gated on, or the token is minted for a route
		// that refuses it.
		req := httptest.NewRequest(call.Method, call.Path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer the-fleets-secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		body := rec.Body.String()
		if rec.Code == http.StatusMethodNotAllowed || rec.Code == http.StatusNotFound && body == "404 page not found\n" ||
			strings.Contains(body, "routes Edges call") {
			t.Fatalf("%s %s is in the credential list and no route serves it to the fleet: %d %s", call.Method, call.Path, rec.Code, body)
		}
		// Past authentication and authorization, whoever refuses: no route an Edge calls answers the fleet's credential
		// with 401 or 403 (eighteenth review of 2026-11-20 — a refusal was failed only when its words were the
		// middleware's, and the fleet's own judgement says it in other words).
		if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
			t.Fatalf("%s %s refuses the fleet's credential with its production permissions: %d %s", call.Method, call.Path, rec.Code, body)
		}
	}

	for path := range called {
		if !listed[path] {
			t.Fatalf("the machine path calls %s and the credential does not carry a scope for it — the pull "+
				"fails in production and the tempting fix is to widen the token back to owner", path)
		}
	}
	for path := range listed {
		if !called[path] {
			t.Fatalf("the credential carries a scope for %s and nothing calls it — a permission granted for a "+
				"reason that no longer exists", path)
		}
	}
}

// And the set stays narrow: reads, and the two writes of an Edge — what it observed, and the one-time decisions of
// enrolment. The property is what makes a leaked Edge's credential different from a leaked deployment, so it is
// asserted rather than left to review (fifteenth review of 2026-11-20: the fleet's credential once carried the
// steering, connector and profile writes of an administrator).
func TestTheControlPlaneCredentialCarriesOneWriteAndNoPlatformPowers(t *testing.T) {
	scopes := edgeControlPlaneScopes()
	sort.Strings(scopes)

	writes := 0
	for _, scope := range scopes {
		if strings.HasSuffix(scope, ".write") {
			writes++
		}
		for _, forbidden := range []string{"admin.platform.write", "admin.tenant.admin", "admin.quota.write", "admin.api_tokens.write", "admin.certs.write",
			"admin.steering.write", "admin.connectors.write", "admin.config.write", "admin.policy.write", "admin.agents.write"} {
			if scope == forbidden {
				t.Fatalf("the machine credential carries %s — a compromised Edge would own the deployment", scope)
			}
		}
	}
	if writes != 2 {
		t.Fatalf("the machine credential carries %d write scopes (%v); it reports what it observed, takes the "+
			"one-time decisions of enrolment and reads its own configuration, and every additional write is "+
			"something a compromised Edge can do", writes, scopes)
	}
}

func TestControlPlaneCredentialRouteDiscoveryIncludesQueryParameters(t *testing.T) {
	const source = `"/admin/config-bundle" + "/admin/steer-exclusions?expected_tenant_id=" + tenant + "/admin/new-route?cursor=next"`
	matches := edgeControlPlaneAdminPath.FindAllStringSubmatch(source, -1)
	want := []string{"/admin/config-bundle", "/admin/steer-exclusions", "/admin/new-route"}
	if len(matches) != len(want) {
		t.Fatalf("found %d routes, want %d", len(matches), len(want))
	}
	for i, path := range want {
		if matches[i][1] != path {
			t.Fatalf("route %d = %q, want %q", i, matches[i][1], path)
		}
	}
}
