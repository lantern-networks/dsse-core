package main

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/humanidentity"
	"github.com/lantern-networks/dsse-core/idpregistry"
	"github.com/lantern-networks/dsse-core/model"
)

// the_person_at_a_steered_device.go — who a rule naming people sees on a flow from a steered device.
//
// ★★★ A RULE WRITTEN FOR PEOPLE MATCHED NO DEVICE (2026-12-10, found on the feature walk). The rule editor
// offers people and IdP groups as a source on both planes. A steered flow carries the device (its verified
// certificate) and the OS account that opened it — never an IdP person — and nothing turned one into the
// other. Connector Access handed the person to the device resolver, which found no device, and Internet
// Access compared it with a session the steered flow does not have. So "deny Contractors to the database"
// and "require sign-in for Finance" applied to nobody on a managed device: a broader allow decided instead.
//
// The person is the one an administrator assigned to the device's OS account on the IdP screen
// (device_user_bindings: device + OS account → IdP subject). That assignment already decides whose sign-in
// can release a held flow; here it also decides whom a rule naming people sees. The person's groups are what
// the people directory lists for them (the same directory the rule editor offers groups from).
//
// A flow whose person cannot be determined — no assignment, two assignments that disagree, or a person the
// directory does not list as active — is marked unknown. Deny and sign-in rules naming people apply to it;
// allow rules naming people do not. An unknown person is never admitted by a rule written for someone else,
// and never steps around a restriction written for people.

// steeredPersonGroupsTTL bounds how long a person's directory groups are reused, and steeredPersonAssignmentsTTL
// how long a tenant's assignments are. A change reaches decisions within that time. Every steered flow asks, and
// a registry shared between Edges is read from its store on every List: without the reuse, each flow (and each
// request inside a decrypted one) would wait on the shared store.
const (
	steeredPersonGroupsTTL      = 30 * time.Second
	steeredPersonAssignmentsTTL = 10 * time.Second
)

// restart-durability: ephemeral — a read-through copy of the IdP registry's assignments (10 s) and the people
// directory's departments (30 s); both owners persist their own data, and a restart costs one fresh read each.
// populated-by: side_effect — filled on the steered paths' decisions (steer-mux OPEN and the decrypt-all request),
// on first use per tenant and person; a flow that takes neither path never needs it.
type steeredPersonResolver struct {
	idps        *idpregistry.Store
	directory   humanidentity.HumanIdentityDirectoryRuntimeStore
	mu          sync.Mutex
	groups      map[string]steeredPersonGroups
	assignments map[string]steeredPersonAssignments
}

type steeredPersonAssignments struct {
	conns []idpregistry.Connection
	at    time.Time
}

type steeredPersonGroups struct {
	groups []string
	source string // the directory source the person was read from (personGroups)
	at     time.Time
	// until is when the earliest expiry among the directory rows the groups came from passes (zero: none expires).
	until time.Time
}

func newSteeredPersonResolver(idps *idpregistry.Store, directory humanidentity.HumanIdentityDirectoryRuntimeStore) *steeredPersonResolver {
	return &steeredPersonResolver{idps: idps, directory: directory, groups: map[string]steeredPersonGroups{}, assignments: map[string]steeredPersonAssignments{}}
}

// enrich sets the flow's person on a request from a steered device. The tenant is the one the device's
// certificate proves; device is the verified transport identity; principal is the OS account the agent
// reported for this flow. Every steered flow leaves here either with a person or marked unknown.
func (p *steeredPersonResolver) enrich(ctx context.Context, req model.DecisionRequest, tenant, device, principal string, now time.Time) model.DecisionRequest {
	req.SteeredPersonSubject = ""
	req.SteeredPersonSource = ""
	req.SteeredPersonUnknown = true
	if p == nil {
		return req
	}
	conns := p.tenantConnections(tenant, now)
	subject, idp, ok := assignedPersonAtDevice(conns, tenant, device, principal)
	if !ok {
		return req
	}
	groups, source, ok := p.personGroups(ctx, tenant, idp, otherIdPs(conns, tenant, idp), subject, now)
	if !ok {
		return req
	}
	req.SteeredPersonSubject = subject
	req.SteeredPersonSource = source
	req.SteeredPersonUnknown = false
	req.UserGroups = unionStrings(req.UserGroups, groups)
	return req
}

// riskDirectory is the people directory this resolver reads: the same one a person's risk is looked up in,
// so a flow's person and that person's risk are answered by one source.
func (p *steeredPersonResolver) riskDirectory() humanidentity.HumanIdentityDirectoryRuntimeStore {
	if p == nil {
		return nil
	}
	return p.directory
}

// tenantConnections is the tenant's IdP connections, reused for steeredPersonAssignmentsTTL.
func (p *steeredPersonResolver) tenantConnections(tenant string, now time.Time) []idpregistry.Connection {
	tenant = strings.TrimSpace(tenant)
	if p.idps == nil || tenant == "" {
		return nil
	}
	p.mu.Lock()
	if c, ok := p.assignments[tenant]; ok && now.Sub(c.at) >= 0 && now.Sub(c.at) < steeredPersonAssignmentsTTL {
		p.mu.Unlock()
		return c.conns
	}
	p.mu.Unlock()
	conns := p.idps.List(tenant)
	p.mu.Lock()
	if len(p.assignments) > 10000 {
		p.assignments = map[string]steeredPersonAssignments{}
	}
	p.assignments[tenant] = steeredPersonAssignments{conns: conns, at: now}
	p.mu.Unlock()
	return conns
}

// assignedPersonAtDevice returns the IdP subject assigned to (device, OS account) across the tenant's IdP
// connections, with the connection that assigned it. Two connections assigning the account is not an answer.
//
// ★ A SUBJECT IS ONE PERSON ONLY WITHIN ITS IdP (2026-12-14, review R1-4). Two IdPs of one organization may each
// issue the same subject to different people; the assignment screen keeps them apart by offering only the people
// imported from the IdP being assigned. The subject alone was looked up in the whole directory, so a device
// assigned to Sales's person in one IdP took on the HR department of another IdP's person with the same subject.
// The person is now (IdP, subject): the directory rows another IdP of the organization imported are not theirs.
// Rows no IdP imported (added by hand, or from a file) still are — the People help assigns a person added by hand
// by typing their subject. Two connections assigning the account, even the same subject, is not one person.
func assignedPersonAtDevice(conns []idpregistry.Connection, tenant, device, principal string) (subject, idp string, ok bool) {
	tenant, device, principal = strings.TrimSpace(tenant), strings.TrimSpace(device), strings.TrimSpace(principal)
	if tenant == "" || device == "" || principal == "" {
		return "", "", false
	}
	for _, conn := range conns {
		if strings.TrimSpace(conn.TenantID) != tenant {
			continue
		}
		b, assigned := conn.AssignedBinding(device, principal)
		if !assigned {
			continue
		}
		s, id := strings.TrimSpace(b.Subject), strings.TrimSpace(conn.IdPID)
		if s == "" || id == "" || subject != "" {
			return "", "", false
		}
		subject, idp = s, id
	}
	return subject, idp, subject != ""
}

// otherIdPs is the id of every IdP connection of the tenant except the assigning one.
func otherIdPs(conns []idpregistry.Connection, tenant, idp string) map[string]bool {
	out := map[string]bool{}
	for _, conn := range conns {
		if id := strings.TrimSpace(conn.IdPID); strings.TrimSpace(conn.TenantID) == tenant && id != "" && id != idp {
			out[id] = true
		}
	}
	return out
}

// personGroups reads the person from the people directory: the rows for that subject that are theirs, the source
// those rows come from, and their departments. A person the directory does not list as active, or a directory that
// cannot be read, is no answer: the caller leaves the person unknown.
//
// ★ ONE SOURCE IS ONE PERSON (2026-12-18, review R3-2; replaces the R2-3 rule that a subject two providers listed
// was nobody). The rows the assigning IdP imported are the person's. Without them, the rows of the one other source
// that lists the subject (people added by hand, a file) are; rows another IdP of the organization imported never
// are. Rows of different sources were merged before: with Eng imported by the assigning IdP and Ops from a file
// for the same subject, the device took both departments and an allow for Ops admitted it. Nothing ties two
// sources' rows to one person, so they are not merged, and two sources other than the assigning IdP leave the
// person unknown. The source travels with the person so a rule naming a person with their source matches only
// that source's person.
func (p *steeredPersonResolver) personGroups(ctx context.Context, tenant, idp string, others map[string]bool, subject string, now time.Time) ([]string, string, bool) {
	key := tenant + "\x00" + idp + "\x00" + subject
	p.mu.Lock()
	// ★ REUSED UNTIL THE PERSON EXPIRES, NOT PAST IT (2026-12-14, review R1-5). The 30 seconds were checked alone,
	// so a person read 5 s before their expiry kept their department for 25 s after it, and allows naming them or
	// it still let their device through.
	if c, ok := p.groups[key]; ok && now.Sub(c.at) >= 0 && now.Sub(c.at) < steeredPersonGroupsTTL && (c.until.IsZero() || now.Before(c.until)) {
		p.mu.Unlock()
		return c.groups, c.source, true
	}
	p.mu.Unlock()
	if p.directory == nil {
		return nil, "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// Every row of the subject, whatever its status: which source the person is decided by who lists them, and
	// only then whether that source holds them as active.
	//
	// ★ A SUSPENSION AT THE IdP MUST HOLD (2026-12-18, the R3-2 reader). Choosing among active rows only, a person
	// the assigning IdP had suspended became the person of a row added by hand for the same subject, and an allow
	// naming that row admitted the device: the suspension did not reach it.
	people, err := p.directory.List(ctx, tenant, humanidentity.HumanIdentityDirectoryListOptions{Subject: subject})
	if err != nil {
		return nil, "", false
	}
	bySource := map[string][]model.HumanIdentity{}
	for _, person := range people {
		if person.TenantID != tenant || person.Subject != subject {
			continue
		}
		source := strings.TrimSpace(person.Source)
		if source == "" || others[source] {
			continue // another provider's person of the same subject is someone else
		}
		if _, gone := person.Metadata["deactivated_by_idp_connection_delete"]; gone && source != idp {
			continue // a deleted provider's person, taken off the list with it, is no one's now
		}
		bySource[source] = append(bySource[source], person)
	}
	source := ""
	if _, ok := bySource[idp]; ok {
		source = idp
	} else if len(bySource) == 1 {
		for s := range bySource {
			source = s
		}
	}
	if source == "" {
		return nil, "", false // listed nowhere, or by two sources neither of which is the assigning IdP
	}
	var active []model.HumanIdentity
	for _, person := range bySource[source] {
		// ★ ACTIVE MEANS ACTIVE NOW (2026-12-11, found writing the People help). Status alone said "active" for a
		// person whose account had passed its expiry, so an allow rule naming them, or their department, kept
		// letting their device through after the directory itself counted them as no longer active.
		if humanidentity.HumanIdentityIsActive(person, now) {
			active = append(active, person)
		}
	}
	if len(active) == 0 {
		return nil, "", false // the source that holds the person does not hold them as active
	}
	var groups []string
	var until time.Time
	for _, person := range active {
		if person.ExpiresAt != nil {
			if at, err := time.Parse(time.RFC3339, strings.TrimSpace(*person.ExpiresAt)); err == nil && (until.IsZero() || at.Before(until)) {
				until = at
			}
		}
		if person.Department != nil {
			if g := strings.TrimSpace(*person.Department); g != "" {
				groups = append(groups, g)
			}
		}
	}
	groups = unionStrings(nil, groups)
	p.mu.Lock()
	if len(p.groups) > 10000 {
		p.groups = map[string]steeredPersonGroups{}
	}
	p.groups[key] = steeredPersonGroups{groups: groups, source: source, at: now, until: until}
	p.mu.Unlock()
	return groups, source, true
}

func unionStrings(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string(nil), a...), b...) {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// enrichFromContext is the decrypt-all egress path's form: the in-process forward of a steered
// flow puts the device, its tenant and the OS account on the context. A request without a transport device
// did not come from a steered device and is left as it is.
func (p *steeredPersonResolver) enrichFromContext(ctx context.Context, req model.DecisionRequest, now time.Time) model.DecisionRequest {
	device := edgeplane.TransportDeviceFromContext(ctx)
	if device == "" {
		return req
	}
	tenant := edgeplane.FlowTenantFromContext(ctx)
	if tenant == "" || tenant != strings.TrimSpace(req.TenantID) {
		// The person is looked up under the organization the device's certificate proves. Without that, the
		// flow is still a steered flow whose person is unknown.
		req.SteeredPersonSubject = ""
		req.SteeredPersonSource = ""
		req.SteeredPersonUnknown = true
		return req
	}
	// The account the steer-mux OPEN cleared for this lookup (PersonPrincipal), not the raw owner: the OPEN
	// withholds it when the flow's organization was not proven, and both paths must then agree it is unknown.
	return p.enrich(ctx, req, tenant, device, edgeplane.PersonPrincipalFromContext(ctx), now)
}

// enrichSignedIn sets the person of a flow that is not steered from its signed-in session (SignedInPersonSubject
// and SignedInPersonSource). Call it after the session (and, on a path that may be steered, the steered person)
// is on the request; a steered flow is left to its assigned person.
//
// ★ THE SIGN-IN ID IS NOT THE PEOPLE LIST'S ID (2026-12-19, review R4-2). The deployment's browser sign-in is
// configured on the Edge (-oidc-issuer, -oidc-idp-id) and the people list's sources are the organization's IdP
// connections; nothing says the two name the same provider. The session's issuer is what the Edge verified, so the
// person's source is decided through the one IdP connection of the organization with that issuer, exactly as a
// steered flow's is through the connection that assigned it. No such connection, or two that the session's IdP id
// cannot tell apart, and the person has no source: a rule naming a person with their source admits no one.
func (p *steeredPersonResolver) enrichSignedIn(ctx context.Context, req model.DecisionRequest, now time.Time) model.DecisionRequest {
	req.SignedInPersonSubject = ""
	req.SignedInPersonSource = ""
	if p == nil || req.SteeredPersonSubject != "" || req.SteeredPersonUnknown || strings.TrimSpace(req.SessionID) == "" {
		return req
	}
	tenant, issuer := strings.TrimSpace(req.TenantID), strings.TrimSpace(req.Issuer)
	subject := strings.TrimSpace(req.SubjectUserID)
	if subject == "" {
		subject = strings.TrimSpace(req.UserID)
	}
	if tenant == "" || issuer == "" || subject == "" {
		return req
	}
	conns := p.tenantConnections(tenant, now)
	idp := signedInIdPConnection(conns, tenant, issuer, req.IDPID)
	if idp == "" {
		return req
	}
	_, source, ok := p.personGroups(ctx, tenant, idp, otherIdPs(conns, tenant, idp), subject, now)
	if !ok {
		return req
	}
	req.SignedInPersonSubject = subject
	req.SignedInPersonSource = source
	return req
}

// signedInIdPConnection is the id of the organization's one IdP connection whose issuer is the session's. When two
// have it, the session's IdP id decides only if it is one of them; otherwise there is no answer.
func signedInIdPConnection(conns []idpregistry.Connection, tenant, issuer, sessionIdP string) string {
	var ids []string
	for _, conn := range conns {
		id := strings.TrimSpace(conn.IdPID)
		if strings.TrimSpace(conn.TenantID) != tenant || id == "" || strings.TrimSpace(conn.Issuer) != issuer {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 1 {
		return ids[0]
	}
	sessionIdP = strings.TrimSpace(sessionIdP)
	for _, id := range ids {
		if sessionIdP != "" && id == sessionIdP {
			return id
		}
	}
	return ""
}
