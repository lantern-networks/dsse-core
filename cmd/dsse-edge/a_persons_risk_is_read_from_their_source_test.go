package main

import (
	"context"
	"fmt"
	"testing"

	"github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/revocation"
)

// Two sources of one organization each list a person with the subject "kim". They are two people: a High mark on
// the partner's kim must not restrict the corporate kim, on a steered flow or a signed-in one (parked item A6).

const riskSourceTenant = "tenant_risk_by_source"

func twoKims(t *testing.T) (humanidentity.HumanIdentityDirectoryRuntimeStore, *revocation.HighRiskOverlay) {
	t.Helper()
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: riskSourceTenant, ID: "kim-corp", Source: "corp", Subject: "kim", Status: "active"},
		model.HumanIdentity{TenantID: riskSourceTenant, ID: "kim-partner", Source: "partner", Subject: "kim", Status: "active"},
	)
	overlay := revocation.NewHighRiskOverlay()
	if _, err := overlay.SetUserRisk(revocation.UserRisk{ID: "kim-partner", TenantID: riskSourceTenant, Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	return directory, overlay
}

func TestAPersonsRiskIsReadOnlyFromTheirSource(t *testing.T) {
	directory, overlay := twoKims(t)
	for name, c := range map[string]struct {
		req  model.DecisionRequest
		want string
	}{
		"the steered corporate kim":                        {model.DecisionRequest{SteeredPersonSubject: "kim", SteeredPersonSource: "corp"}, ""},
		"the steered corporate kim, OS account named kim":  {model.DecisionRequest{UserID: "kim", SteeredPersonSubject: "kim", SteeredPersonSource: "corp"}, ""},
		"the steered partner kim":                          {model.DecisionRequest{SteeredPersonSubject: "kim", SteeredPersonSource: "partner"}, "high"},
		"the signed-in corporate kim":                      {model.DecisionRequest{UserID: "kim", SubjectUserID: "kim", SignedInPersonSubject: "kim", SignedInPersonSource: "corp"}, ""},
		"the signed-in partner kim":                        {model.DecisionRequest{UserID: "kim", SignedInPersonSubject: "kim", SignedInPersonSource: "partner"}, "high"},
		"a signed-in kim whose source is not known":        {model.DecisionRequest{UserID: "kim"}, "high"},
		"a steered flow whose person is unknown, OS kim":   {model.DecisionRequest{UserID: "kim", SteeredPersonUnknown: true}, "high"},
		"a steered person recorded without their source":   {model.DecisionRequest{SteeredPersonSubject: "kim"}, "high"},
		"a steered person not in the directory under corp": {model.DecisionRequest{SteeredPersonSubject: "lee", SteeredPersonSource: "corp"}, ""},
	} {
		c.req.TenantID = riskSourceTenant
		got, err := enrichDecisionRequestWithDirectoryRisk(context.Background(), c.req, directory, overlay)
		if err != nil || got.RiskStateSeverity != c.want || got.AdminHighRisk != (c.want == "high") {
			t.Fatalf("%s: severity=%q high=%t err=%v, want %q", name, got.RiskStateSeverity, got.AdminHighRisk, err, c.want)
		}
	}
}

type unlistableRiskDirectory struct {
	humanidentity.HumanIdentityDirectoryRuntimeStore
}

func (unlistableRiskDirectory) List(context.Context, string, ...humanidentity.HumanIdentityDirectoryListOptions) ([]model.HumanIdentity, error) {
	return nil, fmt.Errorf("private backend detail")
}

// A directory that cannot be read does not answer that the person carries no risk.
func TestAPersonsRiskFromTheirSourceFailsClosedOnAnUnreadableDirectory(t *testing.T) {
	directory, overlay := twoKims(t)
	_, err := enrichDecisionRequestWithDirectoryRisk(context.Background(), model.DecisionRequest{TenantID: riskSourceTenant, SteeredPersonSubject: "kim", SteeredPersonSource: "partner"}, unlistableRiskDirectory{directory}, overlay)
	if err == nil {
		t.Fatal("an unreadable directory answered that the person carries no risk")
	}
}
