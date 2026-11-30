package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	delegatedgrant "github.com/lantern-networks/dsse-core/delegatedgrant"

	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/model"
)

type adminDelegatedAccessGrantListOptions struct {
	Status        string
	ActorNHIID    string
	SubjectUserID string
	Limit         int
}

type adminDelegatedAccessGrantListResponse struct {
	Grants []adminDelegatedAccessGrant `json:"grants"`
	Count  int                         `json:"count"`
	Limit  int                         `json:"limit"`
}

type adminDelegatedAccessGrant struct {
	ID                   string   `json:"id"`
	TenantID             string   `json:"tenant_id"`
	SubjectUserID        string   `json:"subject_user_id"`
	ActorNHIID           string   `json:"actor_nhi_id"`
	DeviceID             *string  `json:"device_id"`
	ApplicationID        *string  `json:"application_id"`
	Audience             *string  `json:"audience"`
	Resource             *string  `json:"resource"`
	Scopes               []string `json:"scopes"`
	Purpose              *string  `json:"purpose"`
	TaskID               *string  `json:"task_id"`
	RunID                *string  `json:"run_id"`
	ToolIDs              []string `json:"tool_ids"`
	ApprovalEventID      *string  `json:"approval_event_id"`
	TokenBindingRequired bool     `json:"token_binding_required"`
	MaxSessionDuration   *int     `json:"max_session_duration"`
	ExpiresAt            string   `json:"expires_at"`
	CreatedAt            *string  `json:"created_at"`
	RevokedAt            *string  `json:"revoked_at"`
	RevocationReasonCode *string  `json:"revocation_reason_code"`
	Status               string   `json:"status"`
}

type adminDelegatedAccessGrantRevokeRequest struct {
	RevocationReasonCode string `json:"revocation_reason_code"`
}

func adminListDelegatedAccessGrant(s *delegatedgrant.Store, ctx context.Context, tenantID string, options adminDelegatedAccessGrantListOptions) (adminDelegatedAccessGrantListResponse, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return adminDelegatedAccessGrantListResponse{}, fmt.Errorf("tenant_id is required")
	}
	status := strings.TrimSpace(options.Status)
	if status != "" && !validDelegatedGrantStatus(status) {
		return adminDelegatedAccessGrantListResponse{}, fmt.Errorf("delegated access grant status %s is invalid", status)
	}
	actorNHIID := strings.TrimSpace(options.ActorNHIID)
	if actorNHIID != "" && !safeAdminDelegatedGrantRef(actorNHIID) {
		return adminDelegatedAccessGrantListResponse{}, fmt.Errorf("actor_nhi_id is invalid")
	}
	subjectUserID := strings.TrimSpace(options.SubjectUserID)
	if subjectUserID != "" && !safeAdminDelegatedGrantRef(subjectUserID) {
		return adminDelegatedAccessGrantListResponse{}, fmt.Errorf("subject_user_id is invalid")
	}
	limit := options.Limit
	if limit <= 0 {
		limit = 100
	}

	if err := s.RefreshShared(); err != nil {
		return adminDelegatedAccessGrantListResponse{}, err
	}
	rows := []adminDelegatedAccessGrant{}
	for _, grant := range s.Snapshot() {
		if grant.TenantID != tenantID {
			continue
		}
		if status != "" && grant.Status != status {
			continue
		}
		if actorNHIID != "" && grant.ActorNHIID != actorNHIID {
			continue
		}
		if subjectUserID != "" && grant.SubjectUserID != subjectUserID {
			continue
		}
		rows = append(rows, adminDelegatedAccessGrantFromModel(grant))
	}
	sortAdminDelegatedAccessGrants(rows)
	count := len(rows)
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return adminDelegatedAccessGrantListResponse{
		Grants: rows,
		Count:  count,
		Limit:  limit,
	}, nil
}

func adminGetDelegatedAccessGrant(s *delegatedgrant.Store, ctx context.Context, tenantID, grantID string) (adminDelegatedAccessGrant, bool, error) {
	tenantID = strings.TrimSpace(tenantID)
	grantID = strings.TrimSpace(grantID)
	if tenantID == "" {
		return adminDelegatedAccessGrant{}, false, fmt.Errorf("tenant_id is required")
	}
	if grantID == "" {
		return adminDelegatedAccessGrant{}, false, fmt.Errorf("grant_id is required")
	}
	if strings.Contains(grantID, "/") {
		return adminDelegatedAccessGrant{}, false, fmt.Errorf("grant_id cannot contain slash")
	}

	grant, ok, err := s.GetForTenantContext(ctx, tenantID, grantID)
	if err != nil {
		return adminDelegatedAccessGrant{}, false, err
	}
	if !ok || grant.TenantID != tenantID {
		return adminDelegatedAccessGrant{}, false, nil
	}
	return adminDelegatedAccessGrantFromModel(grant), true, nil
}

func adminUpsertDelegatedAccessGrant(s *delegatedgrant.Store, ctx context.Context, grant adminDelegatedAccessGrant, tenantID string, now time.Time) (adminDelegatedAccessGrant, error) {
	modelGrant, err := normalizeAdminDelegatedAccessGrant(grant, tenantID, now)
	if err != nil {
		return adminDelegatedAccessGrant{}, err
	}
	stored, err := s.UpsertContext(ctx, modelGrant)
	if err != nil {
		return adminDelegatedAccessGrant{}, err
	}
	return adminDelegatedAccessGrantFromModel(stored), nil
}

func adminRevokeDelegatedAccessGrant(s *delegatedgrant.Store, ctx context.Context, tenantID, grantID string, request adminDelegatedAccessGrantRevokeRequest, now time.Time) (adminDelegatedAccessGrant, bool, error) {
	tenantID = strings.TrimSpace(tenantID)
	grantID = strings.TrimSpace(grantID)
	if tenantID == "" {
		return adminDelegatedAccessGrant{}, false, fmt.Errorf("tenant_id is required")
	}
	if grantID == "" {
		return adminDelegatedAccessGrant{}, false, fmt.Errorf("grant_id is required")
	}
	if strings.Contains(grantID, "/") {
		return adminDelegatedAccessGrant{}, false, fmt.Errorf("grant_id cannot contain slash")
	}
	reasonCode := strings.TrimSpace(request.RevocationReasonCode)
	if reasonCode != "" && !safeAdminDelegatedGrantRef(reasonCode) {
		return adminDelegatedAccessGrant{}, false, fmt.Errorf("revocation_reason_code is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	grant, err := s.RevokeForTenantContext(ctx, tenantID, grantID, reasonCode, now)
	if errors.Is(err, delegatedgrant.ErrAbsent) {
		return adminDelegatedAccessGrant{}, false, nil
	}
	if err != nil {
		if errors.Is(err, delegatedgrant.ErrPersistence) && grant.TenantID == tenantID && grant.ID == grantID && grant.Status == "revoked" {
			return adminDelegatedAccessGrantFromModel(grant), true, err
		}
		return adminDelegatedAccessGrant{}, false, err
	}

	return adminDelegatedAccessGrantFromModel(grant), true, nil
}

func normalizeAdminDelegatedAccessGrant(grant adminDelegatedAccessGrant, tenantID string, now time.Time) (model.DelegatedAccessGrant, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return model.DelegatedAccessGrant{}, fmt.Errorf("tenant_id is required")
	}
	grant.ID = strings.TrimSpace(grant.ID)
	if grant.ID == "" {
		return model.DelegatedAccessGrant{}, fmt.Errorf("id is required")
	}
	if strings.Contains(grant.ID, "/") {
		return model.DelegatedAccessGrant{}, fmt.Errorf("id cannot contain slash")
	}
	grant.TenantID = strings.TrimSpace(grant.TenantID)
	if grant.TenantID == "" {
		grant.TenantID = tenantID
	}
	if grant.TenantID != tenantID {
		return model.DelegatedAccessGrant{}, fmt.Errorf("delegated access grant tenant_id %s does not match authenticated tenant_id %s", grant.TenantID, tenantID)
	}
	grant.SubjectUserID = strings.TrimSpace(grant.SubjectUserID)
	if grant.SubjectUserID == "" {
		return model.DelegatedAccessGrant{}, fmt.Errorf("subject_user_id is required")
	}
	if !safeAdminDelegatedGrantRef(grant.SubjectUserID) {
		return model.DelegatedAccessGrant{}, fmt.Errorf("subject_user_id is invalid")
	}
	grant.ActorNHIID = strings.TrimSpace(grant.ActorNHIID)
	if grant.ActorNHIID == "" {
		return model.DelegatedAccessGrant{}, fmt.Errorf("actor_nhi_id is required")
	}
	if !safeAdminDelegatedGrantRef(grant.ActorNHIID) {
		return model.DelegatedAccessGrant{}, fmt.Errorf("actor_nhi_id is invalid")
	}
	if err := normalizeAdminDelegatedGrantStringPtr(&grant.DeviceID, "device_id"); err != nil {
		return model.DelegatedAccessGrant{}, err
	}
	if err := normalizeAdminDelegatedGrantStringPtr(&grant.ApplicationID, "application_id"); err != nil {
		return model.DelegatedAccessGrant{}, err
	}
	if err := normalizeAdminTargetPtr(&grant.Audience, "audience"); err != nil {
		return model.DelegatedAccessGrant{}, err
	}
	if err := normalizeAdminTargetPtr(&grant.Resource, "resource"); err != nil {
		return model.DelegatedAccessGrant{}, err
	}
	if err := normalizeAdminDelegatedGrantStringPtr(&grant.Purpose, "purpose"); err != nil {
		return model.DelegatedAccessGrant{}, err
	}
	if err := normalizeAdminDelegatedGrantStringPtr(&grant.TaskID, "task_id"); err != nil {
		return model.DelegatedAccessGrant{}, err
	}
	if err := normalizeAdminDelegatedGrantStringPtr(&grant.RunID, "run_id"); err != nil {
		return model.DelegatedAccessGrant{}, err
	}
	if err := normalizeAdminDelegatedGrantStringPtr(&grant.ApprovalEventID, "approval_event_id"); err != nil {
		return model.DelegatedAccessGrant{}, err
	}
	grant.Scopes = normalizedStringList(grant.Scopes)
	for _, scope := range grant.Scopes {
		if !safeAdminDelegatedGrantRef(scope) {
			return model.DelegatedAccessGrant{}, fmt.Errorf("scopes contains invalid identifier")
		}
	}
	grant.ToolIDs = normalizedStringList(grant.ToolIDs)
	for _, toolID := range grant.ToolIDs {
		if !safeAdminDelegatedGrantRef(toolID) {
			return model.DelegatedAccessGrant{}, fmt.Errorf("tool_ids contains invalid identifier")
		}
	}
	if grant.MaxSessionDuration != nil && *grant.MaxSessionDuration <= 0 {
		return model.DelegatedAccessGrant{}, fmt.Errorf("max_session_duration must be positive")
	}
	grant.ExpiresAt = strings.TrimSpace(grant.ExpiresAt)
	if grant.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339, grant.ExpiresAt); err != nil {
			return model.DelegatedAccessGrant{}, fmt.Errorf("expires_at must be RFC3339")
		}
	}
	if grant.CreatedAt != nil {
		createdAt := strings.TrimSpace(*grant.CreatedAt)
		if createdAt == "" {
			grant.CreatedAt = nil
		} else {
			if _, err := time.Parse(time.RFC3339, createdAt); err != nil {
				return model.DelegatedAccessGrant{}, fmt.Errorf("created_at must be RFC3339")
			}
			grant.CreatedAt = &createdAt
		}
	}
	grant.Status = strings.TrimSpace(grant.Status)
	if grant.Status == "" {
		grant.Status = "active"
	}
	if !validDelegatedGrantStatus(grant.Status) {
		return model.DelegatedAccessGrant{}, fmt.Errorf("delegated access grant status %s is invalid", grant.Status)
	}

	modelGrant := model.DelegatedAccessGrant{
		ID:                   grant.ID,
		TenantID:             grant.TenantID,
		SubjectUserID:        grant.SubjectUserID,
		ActorNHIID:           grant.ActorNHIID,
		DeviceID:             grant.DeviceID,
		ApplicationID:        grant.ApplicationID,
		Audience:             grant.Audience,
		Resource:             grant.Resource,
		Scopes:               grant.Scopes,
		Purpose:              grant.Purpose,
		TaskID:               grant.TaskID,
		RunID:                grant.RunID,
		ToolIDs:              grant.ToolIDs,
		ApprovalEventID:      grant.ApprovalEventID,
		TokenBindingRequired: grant.TokenBindingRequired,
		MaxSessionDuration:   grant.MaxSessionDuration,
		ExpiresAt:            grant.ExpiresAt,
		CreatedAt:            grant.CreatedAt,
		Status:               grant.Status,
		Metadata:             map[string]any{},
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := normalizeDelegatedAccessGrant(&modelGrant, tenantID, now); err != nil {
		return model.DelegatedAccessGrant{}, err
	}
	return modelGrant, nil
}

func adminDelegatedAccessGrantFromModel(grant model.DelegatedAccessGrant) adminDelegatedAccessGrant {
	return adminDelegatedAccessGrant{
		ID:                   grant.ID,
		TenantID:             grant.TenantID,
		SubjectUserID:        grant.SubjectUserID,
		ActorNHIID:           grant.ActorNHIID,
		DeviceID:             copyStringPtr(grant.DeviceID),
		ApplicationID:        copyStringPtr(grant.ApplicationID),
		Audience:             adminTargetForReading(grant.Audience),
		Resource:             adminTargetForReading(grant.Resource),
		Scopes:               append([]string(nil), grant.Scopes...),
		Purpose:              copyStringPtr(grant.Purpose),
		TaskID:               copyStringPtr(grant.TaskID),
		RunID:                copyStringPtr(grant.RunID),
		ToolIDs:              append([]string(nil), grant.ToolIDs...),
		ApprovalEventID:      copyStringPtr(grant.ApprovalEventID),
		TokenBindingRequired: grant.TokenBindingRequired,
		MaxSessionDuration:   copyIntPtr(grant.MaxSessionDuration),
		ExpiresAt:            grant.ExpiresAt,
		CreatedAt:            copyStringPtr(grant.CreatedAt),
		RevokedAt:            copyStringPtr(grant.RevokedAt),
		RevocationReasonCode: copyStringPtr(grant.RevocationReason),
		Status:               grant.Status,
	}
}

func normalizeAdminDelegatedGrantStringPtr(value **string, field string) error {
	if value == nil || *value == nil {
		return nil
	}
	trimmed := strings.TrimSpace(**value)
	if trimmed == "" {
		*value = nil
		return nil
	}
	if !safeAdminDelegatedGrantRef(trimmed) {
		return fmt.Errorf("%s is invalid", field)
	}
	*value = &trimmed
	return nil
}

// normalizeAdminTargetPtr accepts what an approval or a delegation is FOR: the audience and the resource. They
// are named the way the thing is — "https://mcp.example/soc", "incident/inc_001" — and the check for ids
// refused both, so the only records that could be stored were ones that did not say what they covered.
//
// ★ A TARGET NAMES A THING; IT DOES NOT CARRY THE MEANS OF REACHING IT. These records are returned whole to
// everyone who may read approvals or delegations, and a URL can be a credential: user information before the
// host, or a query — which is where a signed URL keeps its signature. So a value with either, or with a
// fragment, is refused rather than stored, and rather than trimmed: cutting a query off silently would record a
// different target from the one that was approved. The refusal does not repeat the value.
//
// What is accepted: an absolute URL of scheme, host and path, or a path or name — in the characters a URI path
// may contain, without blanks or control characters, bounded in length.
func normalizeAdminTargetPtr(value **string, field string) error {
	if *value == nil {
		return nil
	}
	trimmed := strings.TrimSpace(**value)
	if trimmed == "" {
		*value = nil
		return nil
	}
	if len(trimmed) > maxAdminTargetLength {
		return fmt.Errorf("%s is too long", field)
	}
	for _, ch := range trimmed {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			strings.ContainsRune("-._~:/?#[]@!$&'()*+,;=%", ch) {
			continue
		}
		return fmt.Errorf("%s is invalid", field)
	}
	carriesCredentials := fmt.Errorf("%s must name the target without credentials: no user information, query or fragment — use a stable identifier of the target", field)
	if strings.ContainsAny(trimmed, "?#") {
		return carriesCredentials
	}
	// User information sits between the "//" that opens an authority and the first "/" after it. Anything
	// with an authority is looked at, whatever its scheme, and a value that opens with "//" too.
	if at := strings.Index(trimmed, "//"); at >= 0 {
		authority := trimmed[at+2:]
		if slash := strings.Index(authority, "/"); slash >= 0 {
			authority = authority[:slash]
		}
		if strings.Contains(authority, "@") {
			return carriesCredentials
		}
		if parsed, err := url.Parse(trimmed); err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return carriesCredentials
		}
	}
	// ★ AND THIS PRODUCT'S OWN LINKS THAT ARE CREDENTIALS. Some of this product's routes carry, in the PATH, a
	// value that is itself a way in — no user information, no query — so nothing above sees it, and stored here
	// it would be handed to every reader of the record. See pathsOfThisProductThatCarryACredential.
	if what, found := adminTargetCarriesAPathCredential(trimmed); found {
		return fmt.Errorf("%s must not be %s, which carries a credential: name the target by an identifier that is not one", field, what)
	}
	*value = &trimmed
	return nil
}

// adminExportDownloadPath is where an export is downloaded; what follows it in a path is the one-time token.
const adminExportDownloadPath = "/admin/export-downloads/"

// pathsOfThisProductThatCarryACredential are the routes of this product in which what follows the prefix is a
// bearer value — presenting it is enough:
//
//   - an export's download link: its one-time token;
//   - an access grant's revocation link: the grant id is also the value of the cookie a clientless sign-in
//     sets (accessGrantAuditPath takes it out of audit records for the same reason), on a node and through
//     the control-plane prefix;
//   - a session's own route: the session id is the value of the session cookie.
//
// Whether an identifier is ALSO a bearer value cannot be read off a route's pattern — the grant route's
// parameter is plainly "{id}" — so this is a list kept by hand, and the test beside it names each entry and
// fails for a route whose parameter is named like a secret and is not here.
var pathsOfThisProductThatCarryACredential = []struct{ prefix, what string }{
	{adminExportDownloadPath, "an export download link"},
	{"/admin/grants/", "an access grant's link"},
	{"/control/admin/grants/", "an access grant's link"},
	{"/sessions/", "a session's link"},
}

// adminTargetCarriesAPathCredential reports whether value is, or contains, one of those paths with something
// after the prefix — absolute or relative, with or without the leading slash, in any letter case,
// percent-encoded or not. The prefix has to begin a path segment: "/my-sessions/7" is not a session's link.
func adminTargetCarriesAPathCredential(value string) (string, bool) {
	candidates := []string{value}
	if decoded, err := url.PathUnescape(value); err == nil {
		candidates = append(candidates, decoded)
	}
	for _, candidate := range candidates {
		lowered := "/" + strings.TrimLeft(strings.ToLower(candidate), "/")
		for _, known := range pathsOfThisProductThatCarryACredential {
			for at := 0; ; {
				found := strings.Index(lowered[at:], known.prefix)
				if found < 0 {
					break
				}
				after := lowered[at+found+len(known.prefix):]
				if strings.Trim(after, "/") != "" {
					return known.what, true
				}
				at += found + 1
			}
		}
	}
	return "", false
}

// adminTargetForReading is a stored audience or resource as a reader of the record may see it: as stored when
// it is a target this API would accept today, and absent when it is not — a value stored by an earlier build,
// or through another path, that carries a credential is not handed to everyone who can list the records.
func adminTargetForReading(stored *string) *string {
	if stored == nil {
		return nil
	}
	shown := *stored
	candidate := &shown
	if err := normalizeAdminTargetPtr(&candidate, "target"); err != nil || candidate == nil {
		return nil
	}
	return candidate
}

// delegatedGrantAsItLeavesTheStore is a delegation as anything outside the store is given it — an answer to a
// caller, a line in the delegation event file (which the log query serves to readers), an event for delivery.
// What it is FOR is shown only when it is a target this API would accept today; everything else is as stored,
// and the store's own copy is not touched. One function, because each of those was written separately and
// each handed out the stored record whole: the read was corrected and the answer to a revocation was not.
func delegatedGrantAsItLeavesTheStore(grant model.DelegatedAccessGrant) model.DelegatedAccessGrant {
	grant.Audience, grant.Resource = adminTargetForReading(grant.Audience), adminTargetForReading(grant.Resource)
	return grant
}

// humanApprovalAsItLeavesTheStore is the same for an approval.
func humanApprovalAsItLeavesTheStore(approval model.HumanApprovalEvent) model.HumanApprovalEvent {
	approval.Audience, approval.Resource = adminTargetForReading(approval.Audience), adminTargetForReading(approval.Resource)
	return approval
}

const maxAdminTargetLength = 2048

func safeAdminDelegatedGrantRef(value string) bool {
	if value == "" {
		return false
	}
	for _, ch := range value {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' || ch == ':' || ch == '@' {
			continue
		}
		return false
	}
	return true
}

func copyStringPtr(value *string) *string {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func copyIntPtr(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func sortAdminDelegatedAccessGrants(grants []adminDelegatedAccessGrant) {
	sort.SliceStable(grants, func(i, j int) bool {
		if grants[i].Status != grants[j].Status {
			return grants[i].Status < grants[j].Status
		}
		return grants[i].ID < grants[j].ID
	})
}

func adminDelegatedAccessGrantAuditLog(eventType string, grant adminDelegatedAccessGrant, evaluator decision.Evaluator, now time.Time) model.AuditLog {
	action := strings.TrimPrefix(eventType, "admin_delegated_access_grant_")
	result := grant.Status
	reason := "Delegated access grant admin metadata updated."
	targetType := "admin_delegated_access_grant"
	return model.AuditLog{
		ID:             randomEdgeID("audit_", now),
		TenantID:       grant.TenantID,
		EventType:      eventType,
		TargetType:     &targetType,
		TargetID:       &grant.ID,
		Action:         &action,
		Result:         &result,
		Reason:         &reason,
		PolicyBundleID: &evaluator.PolicyBundle.ID,
		EdgeRegionID:   &evaluator.EdgeRegionID,
		EdgeClusterID:  &evaluator.EdgeClusterID,
		Timestamp:      now.UTC().Format(time.RFC3339),
		Metadata: map[string]any{
			"status":                                  grant.Status,
			"subject_user_id_present":                 grant.SubjectUserID != "",
			"actor_nhi_id_present":                    grant.ActorNHIID != "",
			"device_id_present":                       grant.DeviceID != nil && *grant.DeviceID != "",
			"application_id_present":                  grant.ApplicationID != nil && *grant.ApplicationID != "",
			"audience_present":                        grant.Audience != nil && *grant.Audience != "",
			"resource_present":                        grant.Resource != nil && *grant.Resource != "",
			"scope_count":                             len(grant.Scopes),
			"tool_id_count":                           len(grant.ToolIDs),
			"approval_event_id_present":               grant.ApprovalEventID != nil && *grant.ApprovalEventID != "",
			"token_binding_required":                  grant.TokenBindingRequired,
			"max_session_duration_present":            grant.MaxSessionDuration != nil,
			"expires_at_present":                      grant.ExpiresAt != "",
			"revoked_at_present":                      grant.RevokedAt != nil && *grant.RevokedAt != "",
			"revocation_reason_code_present":          grant.RevocationReasonCode != nil && *grant.RevocationReasonCode != "",
			"delegated_grant_metadata_recorded_scope": "none",
			"delegated_token_issued":                  false,
			"runtime_hot_reload":                      false,
			"reason_codes":                            []string{"admin_delegated_access_grant_lifecycle"},
		},
	}
}
