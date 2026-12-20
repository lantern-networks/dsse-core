package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/revocation"
)

func directoryRiskMark(person model.HumanIdentity) revocation.UserRisk {
	subjects := []string{person.ID, person.Subject}
	if person.Email != nil {
		subjects = append(subjects, *person.Email)
	}
	return revocation.UserRisk{TenantID: person.TenantID, ID: person.ID, Subjects: subjects}
}

// Resolve within the selected tenant even for an operator. An unscoped user ID
// cannot identify which organization should receive a risk mark.
func resolveRiskPerson(ctx context.Context, store humanidentity.HumanIdentityDirectoryRuntimeStore, tenant, id string) (model.HumanIdentity, int, error) {
	if store == nil {
		return model.HumanIdentity{}, 503, fmt.Errorf("human identity directory is unavailable")
	}
	people, err := store.List(ctx, tenant)
	if err != nil {
		return model.HumanIdentity{}, 503, fmt.Errorf("human identity directory is unavailable")
	}
	// A canonical ID wins over another person's alias. IDs and authenticated subjects
	// are opaque and case-sensitive; case-folded authorization may name another user.
	for _, person := range people {
		if person.TenantID == tenant && person.ID == id {
			return person, 0, nil
		}
	}
	var matches []model.HumanIdentity
	for _, person := range people {
		if person.TenantID == tenant && (person.Subject == id || (person.Email != nil && *person.Email == id)) {
			matches = append(matches, person)
		}
	}
	if len(matches) != 1 {
		return model.HumanIdentity{}, 404, fmt.Errorf("no uniquely identified person in this organization")
	}
	return matches[0], 0, nil
}

// prepareUserRiskState runs before serving. Unknown or ambiguous v1 IDs remain
// raw-ID risk marks, so an upgrade does not stop the CP/Edge or weaken the mark.
func prepareUserRiskState(ctx context.Context, overlay *revocation.HighRiskOverlay, ledger *enrolledinventory.Ledger, directory humanidentity.HumanIdentityDirectoryRuntimeStore) error {
	if overlay == nil {
		return nil
	}
	if !overlay.NeedsMigration() {
		return overlay.Health()
	}
	all, ok := directory.(interface {
		RiskIdentitySnapshot(context.Context) ([]model.HumanIdentity, error)
	})
	var people []model.HumanIdentity
	if ok && ledger != nil {
		var err error
		people, err = all.RiskIdentitySnapshot(ctx)
		if err != nil {
			people = nil // retain all v1 marks as raw IDs until attribution is available
		}
	}
	return overlay.MigrateLegacy(func(id string) (*revocation.UserRisk, error) {
		if people == nil || ledger == nil {
			return nil, revocation.ErrLegacyUnattributed
		}
		var matches []model.HumanIdentity
		for _, person := range people {
			if person.ID == id || person.Subject == id || (person.Email != nil && *person.Email == id) {
				matches = append(matches, person)
			}
		}
		device := false
		if ledger != nil {
			_, device = ledger.EntryFor(id)
		}
		if device && len(matches) == 0 {
			return nil, nil
		}
		if !device && len(matches) == 1 {
			mark := directoryRiskMark(matches[0])
			return &mark, nil
		}
		return nil, revocation.ErrLegacyUnattributed
	})
}

func writeUserRisk(w http.ResponseWriter, r *http.Request, config serverConfig, sig model.RiskSignal) (adminRiskSignalResponse, string, bool) {
	if config.HighRiskOverlay == nil {
		writeError(w, http.StatusServiceUnavailable, fmt.Errorf("user risk state is unavailable"))
		return adminRiskSignalResponse{}, "", false
	}
	tenant := adminTenantIDFromRequest(r)
	id := strings.TrimSpace(sig.EntityID)
	person, status, err := resolveRiskPerson(r.Context(), config.HumanIdentities, tenant, id)
	if err != nil {
		writeError(w, status, err)
		return adminRiskSignalResponse{}, "", false
	}
	sig.EntityID = person.ID
	sig.EntityType = "user"
	resp, err := applyAdminRiskSignal(nil, tenant, sig, time.Now())
	if err != nil {
		writeError(w, 400, err)
		return resp, "", false
	}
	resp.TenantID = person.TenantID
	mark := directoryRiskMark(person)
	mark.Severity = resp.Severity
	warning, err := config.HighRiskOverlay.SetUserRiskContext(r.Context(), mark)
	if err != nil {
		writeError(w, 503, fmt.Errorf("user risk save was not confirmed; the live risk state was not changed"))
		return resp, "", false
	}
	if warning {
		resp.NotStoredDurably = "The user risk is applied, but durable saving is not confirmed. Reapply after the storage is healthy."
	}
	return resp, person.TenantID, true
}

// Follow the current directory's aliases by canonical ID. Saved aliases remain in
// the overlay for sessions issued before a rename; this read does not clear them
// or introduce a second durable write into directory synchronization.
//
// ★ THE PERSON AT A STEERED DEVICE IS ASKED FOR TOO. A flow from a managed device names its person only as
// the IdP subject an administrator assigned to the device's OS account (SteeredPersonSubject); its UserID is
// empty on the steer-mux OPEN and is the bare OS account name inside a decrypted flow, and neither is a
// directory entry. Asking only for UserID meant a person marked High on People & Service Accounts still
// reached everything from their own laptop: every rule gated on risk stayed asleep for exactly the traffic it
// was written for. Both names are asked and the stronger answer is kept, so risk can only add restriction.
func enrichDecisionRequestWithDirectoryRisk(ctx context.Context, req model.DecisionRequest, directory humanidentity.HumanIdentityDirectoryRuntimeStore, overlay *revocation.HighRiskOverlay) (model.DecisionRequest, error) {
	names := directoryRiskNames(req)
	if overlay == nil || len(names) == 0 || req.TenantID == "" {
		return req, nil
	}
	apply := func(severity string) {
		req.RiskStateSeverity = maxRiskSeverity(req.RiskStateSeverity, severity)
		if severity == "high" || severity == "critical" {
			req.AdminHighRisk = true
		}
	}
	for _, name := range names {
		if legacy := overlay.LegacySeverity(name); legacy != "" {
			apply(legacy)
		}
	}
	marks := overlay.UserSeverities(req.TenantID)
	if len(marks) == 0 {
		return req, nil
	}
	if directory == nil {
		return req, fmt.Errorf("user risk directory is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// ★ A SUBJECT IS ONE PERSON ONLY WITHIN ITS SOURCE (0.5.2, parked item A6). The names were looked up in the
	// whole directory, so a High mark on another IdP's person who shares the subject restricted this one. When the
	// request knows its person's source (the steered person, or the signed-in person), only that source's rows are
	// that person.
	if subject, source := directoryRiskPersonWithSource(req); source != "" {
		ids, err := directoryRiskIdentityIDsFromSource(ctx, directory, req.TenantID, source, subject)
		if err != nil {
			return req, fmt.Errorf("user risk directory could not be read")
		}
		for _, id := range ids {
			apply(marks[id])
		}
		return req, nil
	}
	for _, name := range names {
		ids, err := directoryRiskIdentityIDs(ctx, directory, req.TenantID, name)
		if err != nil {
			return req, fmt.Errorf("user risk directory could not be read")
		}
		for _, id := range ids {
			apply(marks[id])
		}
	}
	return req, nil
}

// directoryRiskPersonWithSource is the request's person and the people-directory source that lists them, when the
// request knows both: the person assigned at the steered device, or else the signed-in person. On a steered flow
// whose person is known, the OS account the flow also carries is not a directory entry (flowPersonIDs in the
// decision package says the same), so it is not asked about.
func directoryRiskPersonWithSource(req model.DecisionRequest) (subject, source string) {
	if subject, source = strings.TrimSpace(req.SteeredPersonSubject), strings.TrimSpace(req.SteeredPersonSource); subject != "" {
		if source == "" {
			return "", ""
		}
		return subject, source
	}
	if req.SteeredPersonUnknown {
		return "", ""
	}
	if subject, source = strings.TrimSpace(req.SignedInPersonSubject), strings.TrimSpace(req.SignedInPersonSource); subject == "" || source == "" {
		return "", ""
	}
	return subject, source
}

// directoryRiskIdentityIDsFromSource is the directory ids of the rows of one source that list the subject.
func directoryRiskIdentityIDsFromSource(ctx context.Context, directory humanidentity.HumanIdentityDirectoryRuntimeStore, tenant, source, subject string) ([]string, error) {
	people, err := directory.List(ctx, tenant, humanidentity.HumanIdentityDirectoryListOptions{Source: source, Subject: subject})
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, person := range people {
		if person.TenantID == tenant && person.Subject == subject && strings.TrimSpace(person.Source) == source {
			ids = append(ids, person.ID)
		}
	}
	return ids, nil
}

// directoryRiskNames is every name a request gives its person by: the user it carries, and the person
// assigned at the steered device it came from.
func directoryRiskNames(req model.DecisionRequest) []string {
	var names []string
	for _, name := range []string{req.UserID, req.SteeredPersonSubject} {
		name = strings.TrimSpace(name)
		if name != "" && (len(names) == 0 || names[0] != name) {
			names = append(names, name)
		}
	}
	return names
}

func directoryRiskIdentityIDs(ctx context.Context, directory humanidentity.HumanIdentityDirectoryRuntimeStore, tenant, name string) ([]string, error) {
	if resolver, ok := directory.(interface {
		RiskIdentityIDs(context.Context, string, string) ([]string, error)
	}); ok {
		return resolver.RiskIdentityIDs(ctx, tenant, name)
	}
	people, err := directory.List(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, person := range people {
		if person.TenantID == tenant && (person.ID == name || person.Subject == name || (person.Email != nil && *person.Email == name)) {
			ids = append(ids, person.ID)
		}
	}
	return ids, nil
}
