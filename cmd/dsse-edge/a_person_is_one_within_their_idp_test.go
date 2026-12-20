package main

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/idpregistry"
	"github.com/lantern-networks/dsse-core/model"
)

// Review R1-4 (2026-12-14). Two IdPs of one organization may each issue the same subject to different people. The
// person at a device is the one its assigning IdP names: the rows another IdP of the organization imported are not
// theirs. A person added by hand, whom the People help assigns by typing their subject, still is.
//
// Review R3-2 (2026-12-18). A rule now names a person with their source, so the two kims are told apart: each is
// their own provider's person, with that provider as their source (R2-3 had made both unknown). Rows of two
// sources are never merged into one person.
func TestAPersonIsOneWithinTheIdPThatAssignedThem(t *testing.T) {
	sales, hr := "Sales", "HR"
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "corp-kim", Source: "corp", Subject: "kim", Department: &sales, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "partner-kim", Source: "partner", Subject: "kim", Department: &hr, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "manual-lee", Source: "manual", Subject: "lee", Department: &hr, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "partner-ann", Source: "partner", Subject: "ann", Department: &hr, Status: "active"},
	)
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-sales", "kim", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-both", "kim", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-both", "kim", "partner")
	authTestAssign(t, reg, personTestTenant, "dev-lee", "lee", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-hr", "kim", "partner")
	authTestAssign(t, reg, personTestTenant, "dev-ann", "ann", "corp")
	p := newSteeredPersonResolver(reg, directory)
	now := time.Now()
	ask := func(device string) model.DecisionRequest {
		return p.enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant}, personTestTenant, device, testAuthPrincipal, now)
	}

	// A person added by hand is the person their assignment names, from the source that lists them.
	if got := ask("dev-lee"); got.SteeredPersonUnknown || got.SteeredPersonSubject != "lee" || got.SteeredPersonSource != "manual" || !slices.Equal(got.UserGroups, []string{"HR"}) {
		t.Fatalf("a person added by hand = %q from %q unknown=%t groups=%v, want lee from manual in HR", got.SteeredPersonSubject, got.SteeredPersonSource, got.SteeredPersonUnknown, got.UserGroups)
	}
	// Each provider's kim is their own provider's person.
	for device, want := range map[string]struct{ source, group string }{"dev-sales": {"corp", "Sales"}, "dev-hr": {"partner", "HR"}} {
		if got := ask(device); got.SteeredPersonUnknown || got.SteeredPersonSubject != "kim" || got.SteeredPersonSource != want.source || !slices.Equal(got.UserGroups, []string{want.group}) {
			t.Fatalf("%s: %q from %q unknown=%t groups=%v", device, got.SteeredPersonSubject, got.SteeredPersonSource, got.SteeredPersonUnknown, got.UserGroups)
		}
	}
	for name, device := range map[string]string{
		"two IdPs assigning the account, even the same subject": "dev-both",
		"a subject only another IdP's rows hold":                "dev-ann",
	} {
		if got := ask(device); !got.SteeredPersonUnknown || got.SteeredPersonSubject != "" || got.SteeredPersonSource != "" || len(got.UserGroups) != 0 {
			t.Fatalf("%s: person = %q unknown=%t groups=%v, want unknown", name, got.SteeredPersonSubject, got.SteeredPersonUnknown, got.UserGroups)
		}
	}
}

// Review R3-2 (2026-12-18). Eng imported by the assigning IdP and Ops from a file, for the same subject: the device
// took both departments and an allow for Ops admitted it. Nothing ties two sources' rows to one person.
func TestTwoSourcesRowsAreNotMergedIntoOnePerson(t *testing.T) {
	eng, ops, sales := "Eng", "Ops", "Sales"
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "a-tanaka", Source: "idp-a", Subject: "tanaka", Department: &eng, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "file-tanaka", Source: "hr-file", Subject: "tanaka", Department: &ops, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "manual-sato", Source: "manual", Subject: "sato", Department: &sales, Status: "active"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "file-sato", Source: "hr-file", Subject: "sato", Department: &ops, Status: "active"},
	)
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-tanaka", "tanaka", "idp-a")
	authTestAssign(t, reg, personTestTenant, "dev-sato", "sato", "idp-a")
	p := newSteeredPersonResolver(reg, directory)
	ask := func(device string) model.DecisionRequest {
		return p.enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant}, personTestTenant, device, testAuthPrincipal, time.Now())
	}
	if got := ask("dev-tanaka"); got.SteeredPersonSource != "idp-a" || !slices.Equal(got.UserGroups, []string{"Eng"}) {
		t.Fatalf("the assigning IdP's tanaka: from %q groups %v, want idp-a and Eng only", got.SteeredPersonSource, got.UserGroups)
	}
	// Two sources, neither the assigning IdP: which is the person is not known.
	if got := ask("dev-sato"); !got.SteeredPersonUnknown || len(got.UserGroups) != 0 {
		t.Fatalf("sato listed by two other sources: %q from %q groups %v, want unknown", got.SteeredPersonSubject, got.SteeredPersonSource, got.UserGroups)
	}
}

// Review R1-5 (2026-12-14). A person's department is reused for 30 seconds, and no longer than the person is active:
// read 5 s before the expiry, it is gone 1 s after it.
func TestAPersonsGroupsAreNotReusedPastTheirExpiry(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	expiry := start.Add(5 * time.Second)
	later := start.Add(time.Hour).Format(time.RFC3339)
	at := expiry.Format(time.RFC3339)
	finance := "Finance"
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "temp", Source: "corp", Subject: "temp-subject", Department: &finance, Status: "active", ExpiresAt: &at},
		model.HumanIdentity{TenantID: personTestTenant, ID: "staff", Source: "corp", Subject: "staff-subject", Department: &finance, Status: "active", ExpiresAt: &later},
	)
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-temp", "temp-subject", "corp")
	authTestAssign(t, reg, personTestTenant, "dev-staff", "staff-subject", "corp")
	p := newSteeredPersonResolver(reg, directory)
	ask := func(device string, when time.Time) model.DecisionRequest {
		return p.enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant}, personTestTenant, device, testAuthPrincipal, when)
	}
	if got := ask("dev-temp", start); got.SteeredPersonUnknown || !slices.Equal(got.UserGroups, []string{"Finance"}) {
		t.Fatalf("before the expiry: %q unknown=%t groups=%v", got.SteeredPersonSubject, got.SteeredPersonUnknown, got.UserGroups)
	}
	for _, when := range []time.Time{expiry, expiry.Add(time.Second)} {
		if got := ask("dev-temp", when); !got.SteeredPersonUnknown || len(got.UserGroups) != 0 {
			t.Fatalf("at %s, %s after the read: person %q groups=%v, want unknown", when.Format(time.RFC3339), when.Sub(start), got.SteeredPersonSubject, got.UserGroups)
		}
	}
	// A person whose expiry is far off is still reused for the full 30 seconds.
	if got := ask("dev-staff", start); got.SteeredPersonUnknown {
		t.Fatal("staff unknown")
	}
	if got := ask("dev-staff", start.Add(steeredPersonGroupsTTL-time.Second)); got.SteeredPersonUnknown || !slices.Equal(got.UserGroups, []string{"Finance"}) {
		t.Fatalf("staff within the reuse time: %+v", got.UserGroups)
	}
}

// The R3-2 reader (2026-12-18): a person the assigning IdP suspended stays suspended, even with an active row added
// by hand for the same subject.
func TestAPersonTheAssigningIdPSuspendedIsNotAnotherSourcesPerson(t *testing.T) {
	eng, ops := "Eng", "Ops"
	directory := humanidentity.NewHumanIdentityDirectoryStore(
		model.HumanIdentity{TenantID: personTestTenant, ID: "a-kim", Source: "idp-a", Subject: "kim", Department: &eng, Status: "suspended"},
		model.HumanIdentity{TenantID: personTestTenant, ID: "manual-kim", Source: "manual", Subject: "kim", Department: &ops, Status: "active"},
	)
	reg := idpregistry.NewStore()
	authTestAssign(t, reg, personTestTenant, "dev-kim", "kim", "idp-a")
	got := newSteeredPersonResolver(reg, directory).enrich(context.Background(), model.DecisionRequest{TenantID: personTestTenant}, personTestTenant, "dev-kim", testAuthPrincipal, time.Now())
	if !got.SteeredPersonUnknown || got.SteeredPersonSource != "" || len(got.UserGroups) != 0 {
		t.Fatalf("the suspended person became %q from %q in %v", got.SteeredPersonSubject, got.SteeredPersonSource, got.UserGroups)
	}
}
