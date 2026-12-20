package main

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/lantern-networks/dsse-core/assetcatalog"
	"github.com/lantern-networks/dsse-core/policyrule"
)

// ★ WHAT A DENY NAMES IS NOT TAKEN FROM UNDER IT (2026-12-11, found writing the Groups & Services and Applications
// help). A rule names servers, groups and published applications by ID, and a rule whose source or destination no
// longer exists matches nothing: deleting a server, deleting a group, or unpublishing an application turned every
// deny and sign-in rule that named it into a rule that applied to nobody, while the dialogs said only "Deletes X"
// or even "users will no longer be able to reach this app". An allow naming a missing thing matching nothing is
// the safe direction; a restriction quietly lifted is not. So the act is refused while a restriction names it,
// with the rules' names, and the administrator changes those rules first, where they can see what changes.

// errRestrictionInUse is the reason a refused delete is recorded under.
var errRestrictionInUse = fmt.Errorf("deny or sign-in rules name it")

// rulesThatRestrict names the deny and sign-in rules, on either plane, whose source or destination is id.
func rulesThatRestrict(rules *policyrule.Store, tenant, id string) []string {
	id = strings.TrimSpace(id)
	if rules == nil || id == "" {
		return nil
	}
	var names []string
	for _, plane := range []string{policyrule.PlaneEgress, policyrule.PlaneEastWest} {
		for _, r := range rules.List(tenant, plane) {
			if r.Action.Access != policyrule.AccessDeny && r.Action.Access != policyrule.AccessAuthenticate {
				continue
			}
			if slices.Contains(r.Source, id) || slices.Contains(r.Destination, id) {
				names = append(names, valueOrDefault(strings.TrimSpace(r.Name), r.ID))
			}
		}
	}
	return names
}

// ★ A DENY THAT NAMES A SERVER'S GROUP NAMES THE SERVER TOO (2026-12-14, review R1-3). A rule naming a group
// reaches the servers that are its members when the rule is compiled, and a deleted server is no longer a member:
// deleting the only server of a denied group turned the deny into one matching nothing, and deleting one of several
// lifted the deny from that server's address. So deleting a server is refused while a deny or sign-in rule names it
// directly or names a group whose current members (static, or matched by the group's dynamic rule) include it.

// restrictionsOnServer names the deny and sign-in rules that name the server id or a group it is a member of, read
// through restrictions (rulesThatRestrict over the deployment's rule store).
func restrictionsOnServer(catalog *assetcatalog.Store, restrictions func(tenant, id string) []string, tenant, id string) []string {
	id = strings.TrimSpace(id)
	if restrictions == nil || id == "" {
		return nil
	}
	names := restrictions(tenant, id)
	if catalog != nil {
		for _, g := range catalog.ListGroups(tenant) {
			if slices.Contains(catalog.ResolveGroupMembers(tenant, g.ID), id) {
				names = append(names, restrictions(tenant, g.ID)...)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// refuseRestrictionInUse answers 409 restriction_in_use with the rules' names, and says whether it did.
func refuseRestrictionInUse(w http.ResponseWriter, what string, names []string) bool {
	if len(names) == 0 {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error": fmt.Sprintf("%d deny or sign-in rule(s) name this %s, and would stop applying to anything; change them first", len(names), what),
		"code":  "restriction_in_use", "rules": names})
	return true
}
