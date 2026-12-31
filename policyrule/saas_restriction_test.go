package policyrule

import (
	"slices"
	"testing"

	"github.com/lantern-networks/dsse-core/model"
)

// A rule restricts accounts only where it can: on traffic it lets through and inspects, to services that can be told.
func TestARuleRestrictsAccountsOnlyWhereItCan(t *testing.T) {
	base := func() Rule {
		return Rule{ID: "r", TenantID: "t", Plane: PlaneEgress, Source: []string{SubjectAny}, Destination: []string{"bi-grp-anthropic", "bi-grp-microsoft_365"},
			Action: Action{Access: AccessAllow, SaaSTenantRestriction: true, DLP: &model.DLPSpec{PolicyID: "p", CompanyAccountRecordOnly: true}}}
	}
	for name, tc := range map[string]struct {
		change func(*Rule)
		ok     bool
	}{
		"all restrictable":            {func(*Rule) {}, true},
		"with sign-in":                {func(r *Rule) { r.Action.Access = AccessAuthenticate }, true},
		"record only, not restricted": {func(r *Rule) { r.Action.SaaSTenantRestriction = false }, true},
		"record only, not restricted, another destination as well": {func(r *Rule) {
			r.Action.SaaSTenantRestriction, r.Destination = false, append(r.Destination, "bi-grp-slack")
		}, false},
		"record only, not restricted, denied": {func(r *Rule) { r.Action.SaaSTenantRestriction, r.Action.Access = false, AccessDeny }, false},
		"another destination as well":         {func(r *Rule) { r.Destination = append(r.Destination, "bi-grp-slack") }, false},
		"any destination":                     {func(r *Rule) { r.Destination = []string{SubjectAny} }, false},
		"denied":                              {func(r *Rule) { r.Action.Access = AccessDeny }, false},
		"not inspected":                       {func(r *Rule) { r.Action.Inspection = InspectionBypass }, false},
		"between devices":                     {func(r *Rule) { r.Plane = PlaneEastWest }, false},
		"neither, any destination":            {func(r *Rule) { r.Action.SaaSTenantRestriction, r.Action.DLP, r.Destination = false, nil, []string{"x"} }, true},
	} {
		r := base()
		tc.change(&r)
		if err := r.normalizeAndValidate(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := base().SaaSRestrictionProviders(); !slices.Equal(got, []string{"anthropic_claude", "microsoft_365"}) {
		t.Fatalf("providers %v", got)
	}
	r := base()
	r.Destination = append(r.Destination, "bi-grp-google_workspace")
	if got := r.CompanyAccountProviders(); len(got) != 3 {
		t.Errorf("a restriction needs %v", got)
	}
	r.Action.SaaSTenantRestriction = false
	if got := r.CompanyAccountProviders(); !slices.Equal(got, []string{"anthropic_claude", "microsoft_365"}) || r.SaaSRestrictionProviders() != nil {
		t.Errorf("recording alone needs %v", got)
	}
	r.Action.DLP = nil
	if got := r.CompanyAccountProviders(); got != nil {
		t.Errorf("neither needs %v", got)
	}
}
