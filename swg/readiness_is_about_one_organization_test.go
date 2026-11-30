package swg

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/model"
)

// The bundle an Edge was started with carries its own organization's inspection and trust profiles. On a shared
// Edge the status is asked about another organization too, and is also what decides whether a relayed request
// must wait for inspection. Another organization's profile is neither named in the answer nor a reason to wait.
func TestReadinessCountsOnlyTheProfilesOfTheOrganizationItIsAbout(t *testing.T) {
	const a, b = "tenant-a", "tenant-b"
	profiles := []model.InspectionProfile{
		{ID: "inspect-a", TenantID: a, Status: "active", TLSInterceptionEnabled: true, TrustProfileID: "trust-a", TenantRootCAID: "root-a"},
		// The same id in two organizations: the other's must not lend its trust profile or root.
		{ID: "inspect-shared-id", TenantID: a, Status: "active", TLSInterceptionEnabled: true, TrustProfileID: "trust-a2", TenantRootCAID: "root-a2"},
	}
	trust := []model.TrustProfile{
		{ID: "trust-a", TenantID: a, Status: "active", TenantRootCAID: "root-a-from-trust"},
		{ID: "trust-b", TenantID: a, Status: "active", TenantRootCAID: "root-a-under-b's-trust-id"},
	}
	statusFor := func(tenant string, extra ...model.InspectionProfile) EdgeSWGTLSReadinessStatus {
		return EdgeSWGTLSReadinessStatusFor(decision.Evaluator{PolicyBundle: model.PolicyBundle{TenantID: tenant,
			InspectionProfiles: append(append([]model.InspectionProfile{}, profiles...), extra...), TrustProfiles: trust}},
			RuntimeConfig{}, nil, "/swg/http-egress")
	}

	// Fixture guard: for its own organization the profiles count, so the test can tell the difference.
	own := statusFor(a)
	if !own.DefaultTLSDecryptionRequired || len(own.RequiredInspectionProfileIDs) != 2 || !own.MacCATrustRequired {
		t.Fatalf("fixture: organization A's own profiles are not counted: %+v", own.RequiredInspectionProfileIDs)
	}

	other := statusFor(b)
	if other.DefaultTLSDecryptionRequired || other.MacCATrustRequired {
		t.Fatal("organization B's traffic is made to wait on an inspection only organization A requires")
	}
	body, _ := json.Marshal(other)
	for _, leaked := range []string{"inspect-a", "inspect-shared-id", "trust-a", "root-a"} {
		if strings.Contains(string(body), leaked) {
			t.Fatalf("the status about organization B names organization A's %q: %s", leaked, body)
		}
	}

	// B's own profile with an id A also uses, pointing at a trust-profile id A also uses: only B's are read.
	mixed := statusFor(b, model.InspectionProfile{ID: "inspect-shared-id", TenantID: b, Status: "active",
		TLSInterceptionEnabled: true, TrustProfileID: "trust-b", TenantRootCAID: "root-b"})
	if !mixed.DefaultTLSDecryptionRequired || strings.Join(mixed.RequiredInspectionProfileIDs, ",") != "inspect-shared-id" {
		t.Fatalf("organization B's own profile is not counted: %v", mixed.RequiredInspectionProfileIDs)
	}
	if strings.Join(mixed.MacTrustProfileIDs, ",") != "trust-b" || strings.Join(mixed.TenantRootCAIDs, ",") != "root-b" {
		t.Fatalf("organization B's status carries another organization's trust profile or root: %v %v",
			mixed.MacTrustProfileIDs, mixed.TenantRootCAIDs)
	}
}
