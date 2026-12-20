package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/agentrollout"
	"github.com/lantern-networks/dsse-core/configversion"
	"github.com/lantern-networks/dsse-core/decision"
	enrolledinventory "github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/enrolltoken"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	steerexclusion "github.com/lantern-networks/dsse-core/steerexclusion"
)

// ★ WHAT NAMES A DEVICE GROUP MOVES WITH IT, AND KEEPS IT (2026-12-12, found fixing the Console's group screens).
// Besides the devices assigned to it, two things name a device group by its NAME: steering exclusions scoped to
// the group, and the agent release rollout order (its waves). Renaming the group moved the devices to the new name
// and left both on the old one, so they silently stopped applying to the group they were written for. Deleting the
// group left them waiting for a group of that name, and a group given the name later took them over — for an
// exclusion, an app's traffic leaving inspection on machines nobody chose.
//
// So a rename carries them to the new name, within the group's organization, and a delete is refused while
// anything names the group, with what names it, so the administrator changes those first where they can see what
// changes. The stores share no transaction: the references move first, the registry is renamed after, and a
// registry that refuses or fails has them moved back. A failure that leaves them apart is reported as one.
//
// ★ A THIRD NAMER: INCOMING EXCEPTIONS (2026-12-14, review R1-1). Since the Windows agent applies incoming
// exceptions, an exception scoped to a device group is a firewall rule on that group's devices, matched by name
// (the export's device_group against the ledger's device_groups). A rename left a deny on the old name, so the
// group's devices dropped it at the next sync, and a group given the old name later took over its allows and
// denies. Incoming exceptions now move with the group and hold off its delete like the other two.

//
// ★ A FOURTH NAMER: UNUSED ENROLMENT TOKENS (2026-12-18, review R2-5). A token records the group its device will
// join by name, and the device joins that name when the token is spent. A group renamed after the token was issued
// left the token on the old name: the device enrolled into a group nobody had any more, outside the rules written
// for the group it was meant for (a deny of incoming connections, among them), and a group given the old name later
// took it in. A token cannot be moved like the others (it is a credential already handed out), so a rename or a
// delete is refused while an unused, unexpired, unrevoked token names the group; the administrator revokes those
// tokens and issues new ones for the group's new name.
//
// ★ A TOKEN NOW NAMES ITS GROUP BY ID (0.5.2). A token issued for a group records the group's id, which a rename
// does not change, and the device joins the group that has that id, under the name it has when the token is spent
// (enroll_endpoint.go). Such a token no longer holds a rename back. A token issued before ids were recorded names
// the group by name alone and still does, and a delete is still refused while any unused token names the group,
// by its id or by its name: the device it would enrol is refused once the group is gone.

// groupInUseCode is the code a delete refused because something still names the group answers with.
const groupInUseCode = "group_in_use"

// groupHasEnrolmentTokensCode is the code a rename refused because unused enrolment tokens name the group answers
// with.
const groupHasEnrolmentTokensCode = "group_has_enrolment_tokens"

var errGroupNamersUnreadable = errors.New("what names this device group could not be read on this server, so the group was not changed; retry after storage is available")

// groupNamers is what names one device group, besides the devices assigned to it.
type groupNamers struct {
	exclusions []steerexclusion.Policy
	waves      []string
	incoming   []model.LegacyException
	tokens     []string // unused enrolment tokens, by id
}

func (n groupNamers) empty() bool {
	return len(n.exclusions) == 0 && len(n.waves) == 0 && len(n.incoming) == 0 && len(n.tokens) == 0
}

// unusedTokensNamingGroup lists, by token id, the enrolment tokens of the group's organization that could still be
// spent and name the group: byName are the tokens that name it by its name alone (issued before tokens recorded a
// group's id), byID those that carry its id. A token that carries the id of another group is that group's, whatever
// name it recorded. A store that cannot be read is an error, never "none".
func unusedTokensNamingGroup(ctx context.Context, tokens enrolltoken.Authority, tenantID, groupID, name string, now time.Time) (byName, byID []string, err error) {
	if tokens == nil {
		return nil, nil, nil
	}
	var list []enrolltoken.Token
	if checked, ok := tokens.(interface {
		ListContext(context.Context, string) ([]enrolltoken.Token, error)
	}); ok {
		if list, err = checked.ListContext(ctx, tenantID); err != nil {
			return nil, nil, err
		}
	} else {
		if health, ok := tokens.(interface{ Health() error }); ok {
			if err := health.Health(); err != nil {
				return nil, nil, err
			}
		}
		list = tokens.List(tenantID)
	}
	key := enrolledinventory.NormalizeGroupName(name)
	groupID = strings.TrimSpace(groupID)
	for _, t := range list {
		if strings.TrimSpace(t.TenantID) != strings.TrimSpace(tenantID) || !t.Outstanding(now) {
			continue
		}
		if held := strings.TrimSpace(t.GroupID); held != "" {
			if groupID != "" && held == groupID {
				byID = append(byID, t.ID)
			}
			continue
		}
		if key != "" && enrolledinventory.NormalizeGroupName(t.Group) == key {
			byName = append(byName, t.ID)
		}
	}
	return byName, byID, nil
}

// refuseGroupHasEnrolmentTokens answers 409 group_has_enrolment_tokens when unused enrolment tokens name the group by
// its name alone, naming them by id, and says whether it did.
func refuseGroupHasEnrolmentTokens(w http.ResponseWriter, ids []string) bool {
	if len(ids) == 0 {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error": fmt.Sprintf("%d unused enrolment token(s) would put their device in this group by its current name; "+
			"revoke them, change the group, then issue new tokens for it", len(ids)),
		"code":             groupHasEnrolmentTokensCode,
		"enrolment_tokens": ids,
	})
	return true
}

// incomingGroupNamer is the policy store's view of the incoming exceptions that name a device group.
type incomingGroupNamer interface {
	LegacyExceptionsNamingDeviceGroupChecked(tenant, group string) ([]model.LegacyException, error)
	RenameLegacyExceptionDeviceGroupContext(ctx context.Context, tenant, from, to string) (before, after []model.LegacyException, err error)
	MutateLegacyExceptionContext(ctx context.Context, tenant, id string, edit func(model.LegacyException) (model.LegacyException, error)) (model.LegacyException, error)
}

// incomingNamerOf is the store's incoming exceptions, or nil when this server keeps none.
func incomingNamerOf(store policy.RuntimeStore) incomingGroupNamer {
	if n, ok := store.(incomingGroupNamer); ok && n != nil {
		return n
	}
	return nil
}

// namersOfGroup reads what names the group in its organization. A store that cannot be read is an error, never
// "nothing names it": a delete answered from that would leave the references behind.
func namersOfGroup(config serverConfig, rollout *agentrollout.AgentRolloutStore, incoming incomingGroupNamer, tenantID, groupID, name string) (groupNamers, error) {
	var n groupNamers
	tenantID = strings.TrimSpace(tenantID)
	if config.SteerExclusions != nil {
		policies, err := config.SteerExclusions.NamingDeviceGroupChecked(tenantID, name)
		if err != nil {
			return groupNamers{}, err
		}
		n.exclusions = policies
	}
	if rollout != nil {
		waves, err := rollout.WavesNamingGroupChecked(tenantID, name)
		if err != nil {
			return groupNamers{}, err
		}
		n.waves = waves
	}
	if incoming != nil {
		exs, err := incoming.LegacyExceptionsNamingDeviceGroupChecked(tenantID, name)
		if err != nil {
			return groupNamers{}, err
		}
		n.incoming = exs
	}
	byName, byID, err := unusedTokensNamingGroup(context.Background(), config.EnrolmentTokens, tenantID, groupID, name, time.Now().UTC())
	if err != nil {
		return groupNamers{}, err
	}
	n.tokens = append(byName, byID...)
	return n, nil
}

// refuseGroupInUse answers 409 group_in_use, naming each steering exclusion by its description (its id when it has
// none), each rollout wave by the group as the schedule writes it and each incoming exception by its id, and says
// whether it did.
func refuseGroupInUse(w http.ResponseWriter, n groupNamers) bool {
	if n.empty() {
		return false
	}
	exclusions := make([]string, 0, len(n.exclusions))
	for _, p := range n.exclusions {
		exclusions = append(exclusions, valueOrDefault(strings.TrimSpace(p.Note), p.ID))
	}
	waves := append(make([]string, 0, len(n.waves)), n.waves...)
	incoming := make([]string, 0, len(n.incoming))
	for _, ex := range n.incoming {
		incoming = append(incoming, ex.ID)
	}
	tokens := append(make([]string, 0, len(n.tokens)), n.tokens...)
	writeJSON(w, http.StatusConflict, map[string]any{
		"error": fmt.Sprintf("%d steering exclusion(s), %d rollout wave(s), %d incoming exception(s) and %d unused "+
			"enrolment token(s) name this device group, and would wait for the next group given its name; change "+
			"them first", len(exclusions), len(waves), len(incoming), len(tokens)),
		"code":                groupInUseCode,
		"steer_exclusions":    exclusions,
		"rollout_waves":       waves,
		"incoming_exceptions": incoming,
		"enrolment_tokens":    tokens,
	})
	return true
}

// groupRename carries what names a group from its old name to its new one, and back again when the registry does
// not take the new name.
type groupRename struct {
	config   serverConfig
	rollout  *agentrollout.AgentRolloutStore
	incoming incomingGroupNamer
	tenantID string
	from, to string

	exclusionsBefore, exclusionsAfter []steerexclusion.Policy
	wavesBefore, wavesAfter           agentrollout.AgentRolloutPlan
	wavesMoved                        int
	incomingBefore, incomingAfter     []model.LegacyException
}

// groupRenameMovesReferences reports whether a PATCH renames the group in the sense that moves its devices: the
// registry moves device assignments only when the name changes under its own relation (NormalizeGroupName), and
// the references move with exactly those devices. A new name the registry will refuse (empty, or another group's
// name in the same organization) moves nothing; the registry's refusal is the answer.
func groupRenameMovesReferences(ledger *enrolledinventory.Ledger, group enrolledinventory.Group, name *string) (string, bool) {
	if name == nil {
		return "", false
	}
	to := strings.TrimSpace(*name)
	if to == "" || enrolledinventory.NormalizeGroupName(to) == enrolledinventory.NormalizeGroupName(group.Name) {
		return "", false
	}
	for _, other := range ledger.ListGroups() {
		if other.ID != group.ID && strings.TrimSpace(other.TenantID) == strings.TrimSpace(group.TenantID) &&
			enrolledinventory.NormalizeGroupName(other.Name) == enrolledinventory.NormalizeGroupName(to) {
			return "", false
		}
	}
	return to, true
}

// move puts every reference on the new name. On error nothing has moved, unless the error says otherwise.
func (g *groupRename) move(ctx context.Context, now time.Time) error {
	// Exclusions this node RECEIVES from a control plane are authored there, against that control plane's
	// registry; a local write would be replaced at the next pull. Only a node that authors them moves them.
	if g.config.SteerExclusions != nil && steerExclusionAuthority(g.config) == "" {
		before, after, err := g.config.SteerExclusions.RenameDeviceGroup(g.tenantID, g.from, g.to, now)
		if err != nil {
			return err
		}
		g.exclusionsBefore, g.exclusionsAfter = before, after
	}
	if g.rollout != nil {
		before, after, moved, err := g.rollout.RenameWaveGroupContext(ctx, g.tenantID, g.from, g.to, now)
		if err != nil {
			if perr := g.putBackExclusions(now); perr != nil {
				return fmt.Errorf("%w; and the steering exclusions already moved to %q could not all be put back, so "+
					"until they name %q again they apply to no device of this group: %w", err, g.to, g.from, perr)
			}
			return err
		}
		g.wavesBefore, g.wavesAfter, g.wavesMoved = before, after, moved
	}
	if g.incoming != nil {
		before, after, err := g.incoming.RenameLegacyExceptionDeviceGroupContext(ctx, g.tenantID, g.from, g.to)
		if err != nil {
			if perr := g.putBack(ctx, now); perr != nil {
				return fmt.Errorf("%w; and the steering exclusions and rollout waves already moved to %q could not all "+
					"be put back, so until they name %q again they apply to no device of this group: %w", err, g.to, g.from, perr)
			}
			return err
		}
		g.incomingBefore, g.incomingAfter = before, after
	}
	return nil
}

// putBack returns every moved reference to the old name.
func (g *groupRename) putBack(ctx context.Context, now time.Time) error {
	var failed []error
	if g.wavesMoved > 0 {
		if _, _, _, err := g.rollout.RenameWaveGroupContext(ctx, g.tenantID, g.to, g.from, now); err != nil {
			failed = append(failed, fmt.Errorf("rollout waves: %w", err))
		}
	}
	if err := g.putBackExclusions(now); err != nil {
		failed = append(failed, err)
	}
	// By id, as the exclusions: an exception that already named the new name is not one this rename moved.
	for _, ex := range g.incomingBefore {
		was := ex
		if _, err := g.incoming.MutateLegacyExceptionContext(ctx, g.tenantID, was.ID, func(model.LegacyException) (model.LegacyException, error) {
			return was, nil
		}); err != nil {
			failed = append(failed, fmt.Errorf("incoming exception %s: %w", was.ID, err))
		}
	}
	return errors.Join(failed...)
}

// putBackExclusions writes each moved exclusion as it was. By id, not by renaming back: an exclusion that already
// named the new name before the rename is not one this rename moved.
func (g *groupRename) putBackExclusions(now time.Time) error {
	var failed []error
	for _, p := range g.exclusionsBefore {
		if _, err := g.config.SteerExclusions.Upsert(p, now); err != nil {
			failed = append(failed, fmt.Errorf("steering exclusion %s: %w", p.ID, err))
		}
	}
	return errors.Join(failed...)
}

// recordMoved writes, for each reference the rename moved, the audit record and the version it would have had had
// an administrator moved it by hand: a steering exclusion's save and history entry, and the rollout schedule's
// before and after.
func (g *groupRename) recordMoved(r *http.Request, evaluator decision.Evaluator, writer *logs.Writer, outbox adminAuditOutboxDeadReader) {
	note := fmt.Sprintf("device group %q renamed to %q", g.from, g.to)
	for _, p := range g.exclusionsAfter {
		appendSteerExclusionMutationAudit(r, g.config, evaluator, writer, "upsert", p.ID, g.tenantID, nil)
		recordConfigVersionForTenant(r, g.config.ConfigVersions, g.tenantID, configversion.ResourceSteerExclusion, p.ID,
			configversion.ActionUpsert, note, p)
	}
	// The record an administrator's save of the exception writes (admin_incoming_changed, upsert_exception), with
	// the rename that moved it.
	for _, ex := range g.incomingAfter {
		at := time.Now().UTC()
		result := "success"
		row := model.AuditLog{ID: randomEdgeID("audit_incoming_", at), TenantID: g.tenantID, ActorUserID: auditActorPrincipal(r),
			EventType: "admin_incoming_changed", TargetType: stringPtr("incoming_policy"), TargetID: stringPtr(ex.ID),
			Action: stringPtr("upsert_exception"), Result: &result, Timestamp: at.Format(time.RFC3339),
			EdgeRegionID: &evaluator.EdgeRegionID, EdgeClusterID: &evaluator.EdgeClusterID}
		row.Metadata = map[string]any{"target_tenant_id": g.tenantID, "device_group_renamed_from": g.from, "device_group_renamed_to": g.to}
		if identity, ok := adminIdentityFromRequest(r); ok && strings.TrimSpace(identity.TenantID) != "" && identity.TenantID != g.tenantID {
			stampOperatorActor(row.Metadata, identity)
		}
		_ = appendAdminAudit(r.Context(), writer, outbox, row, at)
	}
	if g.wavesMoved > 0 {
		rec := agentRolloutScheduleAuditLog(g.tenantID, g.wavesBefore, g.wavesAfter, evaluator, sourceIPFromRequest(r))
		rec.ActorUserID = auditActorPrincipal(r)
		rec.Metadata["device_group_renamed_from"], rec.Metadata["device_group_renamed_to"] = g.from, g.to
		_ = appendAdminAudit(r.Context(), writer, outbox, rec, time.Now())
	}
}

// movedIncomingIDs is the id of every incoming exception the rename moved.
func (g *groupRename) movedIncomingIDs() []string {
	out := make([]string, 0, len(g.incomingAfter))
	for _, ex := range g.incomingAfter {
		out = append(out, ex.ID)
	}
	return out
}

// movedExclusionIDs is the id of every steering exclusion the rename moved.
func (g *groupRename) movedExclusionIDs() []string {
	out := make([]string, 0, len(g.exclusionsAfter))
	for _, p := range g.exclusionsAfter {
		out = append(out, p.ID)
	}
	return out
}

// ★ ONE AT A TIME (2026-12-18, review R2-4). A delete reads what names the group and then removes it; an incoming
// exception save reads the registry and then stores the exception; a rename moves what names the group and then
// renames it. Interleaved, an exception could be saved for a group a delete had just found unnamed, and wait for
// the next group given that name. On this server they take turns.
var deviceGroupNamesMu sync.Mutex

// deviceGroupNamesLock is how the handlers take deviceGroupNamesMu. It is a variable only so a test can see a
// handler arrive at the lock (it wraps the same mutex); nothing else ever changes it.
var deviceGroupNamesLock sync.Locker = &deviceGroupNamesMu

// errIncomingDeviceGroupStale and errIncomingDeviceGroupUnknown refuse an incoming exception whose device group is
// not the group the administrator chose.
//
// ★ A SCREEN OPENED BEFORE A RENAME SAVED THE OLD NAME (2026-12-18, review R2-4). The rename carried the exception
// to the group's new name; an editor opened before it still offered the old one, and saving put the exception back
// on a name no group had. A group created later with that name received the allow written for the first group.
// The Console now says which group it chose by the group's id, which a rename does not change; a save whose id no
// longer carries that name is refused and the editor is reloaded. A save without an id (the API) must name a group
// the organization has, unless it keeps the name the exception already had.
var (
	errIncomingDeviceGroupStale   = errors.New("the device group changed after this editor was opened; reload and choose the group again")
	errIncomingDeviceGroupUnknown = errors.New("no device group of this organization has that name; choose an existing group")
)

const incomingDeviceGroupStaleCode = "device_group_changed"

// incomingExceptionGroupKey is the device group an exception names, compared as the registry compares names. An
// empty group and "*" are both every device of the organization.
func incomingExceptionGroupKey(group string) string {
	if g := strings.TrimSpace(group); g != "" && g != "*" {
		return enrolledinventory.NormalizeGroupName(g)
	}
	return ""
}

// ★ AN EDITOR OPENED FROM AN OLD LIST TOOK THE OLD NAME'S NEW OWNER (2026-12-18, review R3-3). The list was read
// before Finance was renamed Accounting and a new Finance created; the editor opened from that list looked the old
// row's name up in the fresh registry and sent the NEW Finance's id. Name and id agreed, so the save moved the
// allow from the renamed group's devices to the new group's. The Console now also sends the group the exception
// had when it was listed; a save from a list the exception has since left is refused and the list is reloaded.
func incomingExceptionStillListed(current model.LegacyException, listed string) bool {
	return incomingExceptionGroupKey(current.DeviceGroup) == incomingExceptionGroupKey(listed)
}

// incomingExceptionGroupIsChosen checks the device group an incoming exception is being saved with. An empty group
// or "*" is every device of the organization and names no group.
//
// ★ A GROUP CALLED "*" FROM BEFORE 0.5.2 IS NOT EVERY DEVICE (2026-12-18, review R3-3). Earlier versions let a
// group take the name "*". Chosen by its id, it was saved as "*", which Windows reads as every device of the
// organization: the allow reached devices in no such group. A save that names a group by id must name a real
// group, so "*" with an id is refused; every device is chosen without one.
func incomingExceptionGroupIsChosen(ledger *enrolledinventory.Ledger, tenant string, current, next model.LegacyException, chosenID string) error {
	to := strings.TrimSpace(next.DeviceGroup)
	if to == "" || to == "*" {
		if strings.TrimSpace(chosenID) != "" {
			return errIncomingDeviceGroupStale
		}
		return nil
	}
	key := enrolledinventory.NormalizeGroupName(to)
	chosenID = strings.TrimSpace(chosenID)
	if chosenID == "" && key == enrolledinventory.NormalizeGroupName(current.DeviceGroup) {
		return nil // kept as it was: a save that changes something else does not move the exception
	}
	if ledger == nil {
		return errIncomingDeviceGroupUnknown
	}
	if chosenID != "" {
		g, ok := ledger.GroupByID(chosenID)
		if !ok || strings.TrimSpace(g.TenantID) != strings.TrimSpace(tenant) || enrolledinventory.NormalizeGroupName(g.Name) != key {
			return errIncomingDeviceGroupStale
		}
		return nil
	}
	for _, g := range ledger.ListGroups() {
		if strings.TrimSpace(g.TenantID) == strings.TrimSpace(tenant) && enrolledinventory.NormalizeGroupName(g.Name) == key {
			return nil
		}
	}
	return errIncomingDeviceGroupUnknown
}

// enrolmentTokenGroupCheck answers the device group an enrolment token may name: the registry's own spelling of the
// group and its id, or why the name or id given is not a group of the organization now.
type enrolmentTokenGroupCheck func(tenant, name, id string) (string, string, error)

// enrolmentTokenGroups is the device-group registry as the enrolment-token routes read it: the group a new token may
// name, and the name a group has now, by its id (nil when only the first is known).
type enrolmentTokenGroups struct {
	check  enrolmentTokenGroupCheck
	nameOf func(tenant, id string) (string, bool)
}

// enrolmentTokenGroupsFromRegistry reads both from the registry as it is at the moment of asking.
func enrolmentTokenGroupsFromRegistry(ledger func() *enrolledinventory.Ledger) enrolmentTokenGroups {
	return enrolmentTokenGroups{
		check: func(tenant, name, id string) (string, string, error) {
			return enrolmentTokenGroupFromRegistry(ledger())(tenant, name, id)
		},
		nameOf: func(tenant, id string) (string, bool) {
			name, err := enrolmentTokenGroupNow(ledger(), enrolltoken.Token{TenantID: tenant, GroupID: id})
			return name, err == nil && name != ""
		},
	}
}

// ★ A FORM OPENED BEFORE A RENAME ISSUED A TOKEN FOR THE OLD NAME (2026-12-18, review R3-4). Refusing the rename
// while unused tokens name the group covered the tokens issued before it, not the form: opened before Finance was
// renamed Accounting and submitted after, it issued a token for Finance, which no group had. The device it enrolled
// joined Finance, and the block written for the renamed group's devices did not reach it. The token is now checked
// against the registry under the same lock a rename takes, by the group's id when the Console sends it, so a name
// that has passed to a newer group is told apart too.
var (
	errEnrolmentTokenGroupStale   = errors.New("the device group changed after this form was opened; open it again and choose the group")
	errEnrolmentTokenGroupUnknown = errors.New("no device group of this organization has that name; choose an existing group")
)

func enrolmentTokenGroupFromRegistry(ledger *enrolledinventory.Ledger) enrolmentTokenGroupCheck {
	return func(tenant, name, id string) (string, string, error) {
		key := enrolledinventory.NormalizeGroupName(name)
		if key == "*" {
			return "", "", enrolledinventory.ErrReservedGroupName
		}
		if ledger == nil {
			return "", "", errEnrolmentTokenGroupUnknown
		}
		tenant, id = strings.TrimSpace(tenant), strings.TrimSpace(id)
		if id != "" {
			g, ok := ledger.GroupByID(id)
			if !ok || strings.TrimSpace(g.TenantID) != tenant || enrolledinventory.NormalizeGroupName(g.Name) != key {
				return "", "", errEnrolmentTokenGroupStale
			}
			return strings.TrimSpace(g.Name), g.ID, nil
		}
		for _, g := range ledger.ListGroups() {
			if strings.TrimSpace(g.TenantID) == tenant && enrolledinventory.NormalizeGroupName(g.Name) == key {
				return strings.TrimSpace(g.Name), g.ID, nil
			}
		}
		return "", "", errEnrolmentTokenGroupUnknown
	}
}

// deviceGroupIDByName is the id of the organization's group of that name in this server's registry, or "".
func deviceGroupIDByName(ledger *enrolledinventory.Ledger, tenant, name string) string {
	key := enrolledinventory.NormalizeGroupName(name)
	if ledger == nil || key == "" {
		return ""
	}
	for _, g := range ledger.ListGroups() {
		if strings.TrimSpace(g.TenantID) == strings.TrimSpace(tenant) && enrolledinventory.NormalizeGroupName(g.Name) == key {
			return g.ID
		}
	}
	return ""
}

// errEnrolmentTokenGroupGone is why a token that names its group by id enrols nothing once no group of its
// organization has that id.
var errEnrolmentTokenGroupGone = errors.New("the device group this enrolment token names no longer exists")

// enrolmentTokenGroupNow is the device group a token puts its device in, under the name the group has now. A token
// that carries a group id names the group with that id in the token's organization, and none when no such group is
// left (errEnrolmentTokenGroupGone): the device is refused rather than put in a group by a name nobody has. A token
// issued before ids were recorded names its group by the name it recorded. A server that keeps no registry has no
// name to give but the recorded one.
func enrolmentTokenGroupNow(ledger *enrolledinventory.Ledger, tok enrolltoken.Token) (string, error) {
	id := strings.TrimSpace(tok.GroupID)
	if id == "" || ledger == nil {
		return strings.TrimSpace(tok.Group), nil
	}
	g, ok := ledger.GroupByID(id)
	if !ok || strings.TrimSpace(g.TenantID) != strings.TrimSpace(tok.TenantID) {
		return "", errEnrolmentTokenGroupGone
	}
	return strings.TrimSpace(g.Name), nil
}

// enrolmentTokenGroupRefusalCode is the code the Console reads a refused group by.
func enrolmentTokenGroupRefusalCode(err error) string {
	switch {
	case errors.Is(err, errEnrolmentTokenGroupStale):
		return "device_group_changed"
	case errors.Is(err, enrolledinventory.ErrReservedGroupName):
		return "device_group_reserved"
	default:
		return "device_group_unknown"
	}
}
