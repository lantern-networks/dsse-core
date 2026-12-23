package main

import (
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/policy"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/model"
)

func grantFor(device, dest, proto string, exp time.Time) decision.EastWestGrant {
	return decision.EastWestGrant{DeviceID: device, Destination: dest, Protocol: proto, ExpiresAt: exp}
}

func TestRevokeEastWestGrantsByDeviceScope(t *testing.T) {
	store := policy.NewStore(nil)
	exp := time.Now().Add(time.Hour)
	store.IssueEastWestGrant("t1", grantFor("dev1", "dc-01", "rdp", exp))
	store.IssueEastWestGrant("t1", grantFor("dev2", "dc-01", "rdp", exp))

	if n := store.RevokeEastWestGrants("t1", "device", "dev1"); n != 1 {
		t.Fatalf("expected 1 grant revoked for dev1; got %d", n)
	}
	got := store.EastWestGrantsFor("t1", time.Now())
	if len(got) != 1 || got[0].DeviceID != "dev2" {
		t.Fatalf("only dev2 grant should survive; got %+v", got)
	}
}

// An administrator names the device as enrolled; the grant may carry the name in its certificate.
func TestRevokingADevicesEastWestGrantsIgnoresTheCaseOfItsName(t *testing.T) {
	store := policy.NewStore(nil)
	store.IssueEastWestGrant("t1", decision.EastWestGrant{DeviceID: "PC-1", ExpiresAt: time.Now().Add(time.Hour)})
	store.IssueEastWestGrant("t1", decision.EastWestGrant{DeviceID: "PC-2", ExpiresAt: time.Now().Add(time.Hour)})
	if n := store.RevokeEastWestGrants("t1", "device", "pc-1"); n != 1 {
		t.Fatalf("revoked %d, want 1", n)
	}
}

func TestADelegatedGrantLimitedToADeviceIgnoresTheCaseOfItsName(t *testing.T) {
	device := "pc-1"
	grant := model.DelegatedAccessGrant{ID: "g", ActorNHIID: "a", DeviceID: &device}
	for name, admitted := range map[string]bool{"PC-1": true, "PC-2": false, "": false} {
		err := validateDelegatedGrantContext(grant, model.DecisionRequest{ActorNHIID: "a", DeviceID: name})
		if (err == nil) != admitted {
			t.Errorf("%q: %v", name, err)
		}
	}
}
