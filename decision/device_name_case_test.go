package decision

import (
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/model"
)

// A rule is authored with the enrolled name (lower case); a device whose own name has capitals is that device.
// A deny written for it was not applied.
func TestARuleNamingADeviceAppliesWhateverTheCaseOfItsName(t *testing.T) {
	for _, condition := range []any{"pc-053-a", []any{"other", "pc-053-a"}, map[string]any{"op": "eq", "value": "pc-053-a"},
		map[string]any{"op": "in", "values": []any{"pc-053-a"}}} {
		for _, key := range []string{"device_id", "transport_device_identity"} {
			policy := model.Policy{ID: "p", Status: "active", Conditions: map[string]any{key: condition}, Action: model.PolicyAction{Decision: "deny"}}
			for name, want := range map[string]bool{"PC-053-A": true, "pc-053-a": true, "PC-053-B": false, "": false} {
				req := model.DecisionRequest{DeviceID: name, TransportDeviceIdentity: name}
				if got, _ := matchPolicy(policy, req, "human"); got != want {
					t.Errorf("%s %v against %q: %v", key, condition, name, got)
				}
			}
		}
	}
	// Other conditions stay exact.
	policy := model.Policy{ID: "p", Status: "active", Conditions: map[string]any{"user_id": "kim"}}
	if got, _ := matchPolicy(policy, model.DecisionRequest{UserID: "KIM"}, "human"); got {
		t.Error("a person's id was compared without case")
	}
}

func TestAConnectorRuleAndGrantNameADeviceWhateverItsCase(t *testing.T) {
	rules := []EastWestRule{{ID: "r", SourceDevices: []string{"pc-053-a"}, Destinations: []string{"db.internal"}, Mode: "deny"}}
	now := time.Now()
	grant := EastWestGrant{DeviceID: "pc-053-a", Destination: "db.internal", ExpiresAt: now.Add(time.Hour)}
	for name, want := range map[string]bool{"PC-053-A": true, "PC-053-B": false, "": false} {
		req := model.DecisionRequest{TransportDeviceIdentity: name, Destination: "db.internal"}
		if _, got := MatchedEastWestRule(rules, req); got != want {
			t.Errorf("rule against %q: %v", name, got)
		}
		if got := grant.matches(req, now); got != want {
			t.Errorf("grant against %q: %v", name, got)
		}
	}
}
