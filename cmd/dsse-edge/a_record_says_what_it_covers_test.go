package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/delegatedgrant"
	"github.com/lantern-networks/dsse-core/humanapproval"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	tenantca "github.com/lantern-networks/dsse-core/tenantca"
)

// The audience and resource of an approval or a delegation are named the way the thing is — a URL, a path — and
// the administrator's API keeps them as written. The values are the ones the bundled examples use.
func TestAnApprovalAndADelegationKeepTheTargetsTheBundledExamplesName(t *testing.T) {
	now := time.Now().UTC()
	var sampleApproval, sampleGrant struct {
		Audience string `json:"audience"`
		Resource string `json:"resource"`
	}
	for path, into := range map[string]any{"../../samples/phase1/human_approval_event_lab.json": &sampleApproval, "../../samples/phase1/delegated_access_grant_lab.json": &sampleGrant} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(sampleApproval.Audience, "://") || !strings.Contains(sampleApproval.Resource, "/") || sampleGrant.Audience == "" || sampleGrant.Resource == "" {
		t.Fatalf("fixture: the bundled examples no longer name a URL and a path (%+v %+v)", sampleApproval, sampleGrant)
	}
	expires := now.Add(10 * time.Minute).Format(time.RFC3339)
	approval, err := normalizeAdminHumanApprovalEvent(adminHumanApprovalEvent{ID: "approval-1", ApprovalSource: "console", ApprovalResult: "approved", ApproverUserID: stringPtr("approver-1"),
		ActorNHIID: stringPtr("agent-1"), ActionType: stringPtr("ticket:create"), Audience: &sampleApproval.Audience, Resource: &sampleApproval.Resource,
		ExpiresAt: &expires}, "tenant_lab_001", now)
	if err != nil {
		t.Fatalf("an approval for the bundled example's audience and resource was refused: %v", err)
	}
	if approval.Audience == nil || *approval.Audience != sampleApproval.Audience || approval.Resource == nil || *approval.Resource != sampleApproval.Resource {
		t.Fatalf("the approval does not keep what it covers: audience=%v resource=%v", approval.Audience, approval.Resource)
	}
	grant, err := normalizeAdminDelegatedAccessGrant(adminDelegatedAccessGrant{ID: "grant-1", SubjectUserID: "user-1", ActorNHIID: "agent-1",
		Audience: &sampleGrant.Audience, Resource: &sampleGrant.Resource, ExpiresAt: expires}, "tenant_lab_001", now)
	if err != nil {
		t.Fatalf("a delegation for the bundled example's audience and resource was refused: %v", err)
	}
	if grant.Audience == nil || *grant.Audience != sampleGrant.Audience || grant.Resource == nil || *grant.Resource != sampleGrant.Resource {
		t.Fatalf("the delegation does not keep what it covers: audience=%v resource=%v", grant.Audience, grant.Resource)
	}

	// And through the administrator's store functions, saved and read back.
	approvals, grants := humanapproval.NewStore(0), delegatedgrant.NewStore(0)
	if _, err := adminUpsertDelegatedAccessGrant(grants, context.Background(), adminDelegatedAccessGrant{ID: "grant-1", SubjectUserID: "user-1", ActorNHIID: "agent-1",
		Audience: &sampleGrant.Audience, Resource: &sampleGrant.Resource, ExpiresAt: expires}, "tenant_lab_001", now); err != nil {
		t.Fatalf("saving the delegation: %v", err)
	}
	if held, ok := grants.GetForTenant("tenant_lab_001", "grant-1"); !ok || held.Resource == nil || *held.Resource != sampleGrant.Resource || held.Audience == nil || *held.Audience != sampleGrant.Audience {
		t.Fatalf("the saved delegation does not say what it covers: %+v", held)
	}
	if _, err := adminUpsertHumanApprovalEvent(approvals, context.Background(), adminHumanApprovalEvent{ID: "approval-1", ApprovalSource: "console", ApprovalResult: "approved",
		ApproverUserID: stringPtr("approver-1"), ActorNHIID: stringPtr("agent-1"), ActionType: stringPtr("ticket:create"), Audience: &sampleApproval.Audience,
		Resource: &sampleApproval.Resource, ExpiresAt: &expires}, "tenant_lab_001", now); err != nil {
		t.Fatalf("saving the approval: %v", err)
	}
	if held, ok := approvals.GetForTenant("tenant_lab_001", "approval-1"); !ok || held.Resource == nil || *held.Resource != sampleApproval.Resource || held.Audience == nil || *held.Audience != sampleApproval.Audience {
		t.Fatalf("the saved approval does not say what it covers: %+v", held)
	}

	// What is not part of a URI is still refused, in both fields, and so is an unbounded value. Ids keep their
	// own, narrower check.
	for _, bad := range []string{"https://mcp.local/soc\nx-injected: 1", "incident/inc 001", "incident/<script>", "incident/\x00", strings.Repeat("a", maxAdminTargetLength+1)} {
		value := bad
		if err := normalizeAdminTargetPtr(&[]*string{&value}[0], "resource"); err == nil {
			t.Errorf("%q was accepted as a resource", bad[:min(len(bad), 40)])
		}
	}
	// ★ A target is a name, not a way in. These records are shown whole to anyone who may read approvals or
	// delegations, so a URL that carries a credential is refused, for both fields of both records — and the
	// refusal does not repeat it.
	const secret = "s3cr3t-signature-value"
	for _, carrying := range []string{
		"https://service-user:" + secret + "@mcp.local/soc",
		"https://" + secret + "@mcp.local/soc",
		"https://mcp.local/soc?X-Amz-Signature=" + secret,
		"https://mcp.local/soc?token=" + secret,
		"incident/inc_lab_001?sig=" + secret,
		"https://mcp.local/soc#access_token=" + secret,
		"incident/inc_lab_001#access_token=" + secret,
		"//user:" + secret + "@mcp.local/soc",
		"mcp://user:" + secret + "@host/thing",
		// This product's own export download link: the one-time token is in the path.
		"https://console.example.test" + adminExportDownloadPath + secret,
		adminExportDownloadPath + secret,
		"admin/export-downloads/" + secret,
		"https://console.example.test/ADMIN/Export-Downloads/" + secret,
		"https://console.example.test/admin%2Fexport-downloads%2F" + secret,
		// An access grant's revocation link: the grant id is the clientless cookie's value.
		"https://console.example.test/admin/grants/" + secret + "/revoke",
		"/control/admin/grants/" + secret + "/revoke",
		"admin/grants/" + secret,
		// A session's own route: the session id is the session cookie's value.
		"https://edge.example.test/sessions/" + secret,
		"/sessions/" + secret,
	} {
		for _, field := range []string{"audience", "resource"} {
			a := adminHumanApprovalEvent{ID: "approval-3", ApprovalSource: "console", ApprovalResult: "approved", ApproverUserID: stringPtr("approver-1"),
				ActorNHIID: stringPtr("agent-1"), ActionType: stringPtr("ticket:create"), ExpiresAt: &expires}
			g := adminDelegatedAccessGrant{ID: "grant-3", SubjectUserID: "user-1", ActorNHIID: "agent-1", ExpiresAt: expires}
			value := carrying
			if field == "audience" {
				a.Audience, g.Audience = &value, &value
			} else {
				a.Resource, g.Resource = &value, &value
			}
			_, aerr := normalizeAdminHumanApprovalEvent(a, "tenant_lab_001", now)
			_, gerr := normalizeAdminDelegatedAccessGrant(g, "tenant_lab_001", now)
			for record, err := range map[string]error{"approval": aerr, "delegation": gerr} {
				if err == nil {
					t.Errorf("an %s %s carrying a credential was accepted (%s…)", record, field, carrying[:14])
				} else if strings.Contains(err.Error(), secret) {
					t.Errorf("the refusal of an %s %s repeats the credential", record, field)
				}
			}
		}
	}
	// The export itself can still be named: by its job, not by its link.
	for _, named := range []string{"export-job/exp_20261130_001", "https://console.example.test/admin/export-jobs/exp_1", "admin/export-downloads",
		"https://app.example.test/my-sessions/7", "https://console.example.test/admin/delegated-grants/grant-1", "https://console.example.test/admin/grants"} {
		value := named
		if err := normalizeAdminTargetPtr(&[]*string{&value}[0], "resource"); err != nil {
			t.Errorf("%q, which names an export without its token, was refused: %v", named, err)
		}
	}

	// ★ AND WHAT IS ALREADY STORED. A record written before these checks, or through another path, may hold such
	// a value. Read through the administrator's API it is withheld; an ordinary target is shown as stored.
	for name, stored := range map[string]string{
		"user information": "https://service-user:" + secret + "@mcp.local/soc",
		"a signed query":   "https://mcp.local/soc?X-Amz-Signature=" + secret,
		"an export link":   "https://console.example.test" + adminExportDownloadPath + secret,
		"a grant's link":   "https://console.example.test/admin/grants/" + secret + "/revoke",
		"a session's link": "https://edge.example.test/sessions/" + secret,
	} {
		value := stored
		if _, err := grants.Upsert(model.DelegatedAccessGrant{ID: "old-grant", TenantID: "tenant_lab_001", SubjectUserID: "user-1", ActorNHIID: "agent-1",
			Status: "active", ExpiresAt: expires, Audience: &value, Resource: &value}); err != nil {
			t.Fatal(err)
		}
		if _, err := approvals.Upsert(model.HumanApprovalEvent{ID: "old-approval", TenantID: "tenant_lab_001", ApprovalSource: "console", ApprovalResult: "approved",
			ApproverUserID: stringPtr("approver-1"), ExpiresAt: &expires, Audience: &value, Resource: &value}); err != nil {
			t.Fatal(err)
		}
		readGrant, ok, err := adminGetDelegatedAccessGrant(grants, context.Background(), "tenant_lab_001", "old-grant")
		if err != nil || !ok {
			t.Fatalf("%s: reading the delegation: %v %v", name, ok, err)
		}
		readApproval, ok, err := adminGetHumanApprovalEvent(approvals, context.Background(), "tenant_lab_001", "old-approval")
		if err != nil || !ok {
			t.Fatalf("%s: reading the approval: %v %v", name, ok, err)
		}
		shown, _ := json.Marshal([]any{readGrant, readApproval})
		if strings.Contains(string(shown), secret) {
			t.Errorf("a stored target with %s is shown to a reader of the record: %s", name, shown)
		}
	}
	if kept, ok, _ := adminGetDelegatedAccessGrant(grants, context.Background(), "tenant_lab_001", "grant-1"); !ok || kept.Resource == nil || *kept.Resource != sampleGrant.Resource {
		t.Error("an ordinary stored target is no longer shown")
	}

	// An "@" that is not user information is part of a name.
	named := "mailbox/alerts@example.test"
	if err := normalizeAdminTargetPtr(&[]*string{&named}[0], "resource"); err != nil {
		t.Errorf("a resource path containing @ was refused: %v", err)
	}

	slashed := "agent/1"
	if _, err := normalizeAdminHumanApprovalEvent(adminHumanApprovalEvent{ID: "approval-2", ApprovalSource: "console", ApprovalResult: "approved", ApproverUserID: stringPtr("approver-1"),
		ActorNHIID: &slashed, ActionType: stringPtr("ticket:create"), ExpiresAt: &expires}, "tenant_lab_001", now); err == nil {
		t.Fatal("an id with a slash was accepted: the wider check is for targets only")
	}
}

// A decision about one application is not attached to a tool call in another.
func TestAToolCallIsNotFiledUnderAnotherApplicationsDecision(t *testing.T) {
	decision := model.AccessDecision{ID: "dec-1", TenantID: "t", Decision: "allow", ApplicationID: "app-b"}
	call := func(app *string) model.ToolCallEvent {
		return model.ToolCallEvent{TenantID: "t", ActorNHIID: "agent-1", ToolID: "tool-1", ActionType: "create", ApplicationID: app}
	}
	if err := validateToolCallAgainstDecision(call(stringPtr("app-b")), decision); err != nil {
		t.Fatalf("fixture: a tool call in the decision's own application was refused: %v", err)
	}
	if err := validateToolCallAgainstDecision(call(stringPtr("app-a")), decision); err == nil {
		t.Fatal("a tool call in app-a was filed under a decision about app-b")
	}
	// A call that names no application, or a decision that names none, is not a contradiction.
	if err := validateToolCallAgainstDecision(call(nil), decision); err != nil {
		t.Fatalf("a tool call naming no application was refused: %v", err)
	}
	decision.ApplicationID = ""
	if err := validateToolCallAgainstDecision(call(stringPtr("app-a")), decision); err != nil {
		t.Fatalf("a decision naming no application was refused: %v", err)
	}
}

// The paths of this product that carry a bearer value are a list kept by hand, because a route's pattern does
// not say whether its identifier is also a credential. Each entry is named here with the route it stands for
// and the reason; and a route whose parameter is NAMED like a secret has to be in the list or be declared an
// identifier below.
func TestThePathsThatCarryACredentialAreNamed(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var sources strings.Builder
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		sources.Write(source)
	}
	registered := map[string]bool{}
	for _, match := range regexp.MustCompile(`HandleFunc\("[A-Z]+ ([^"]+)"`).FindAllStringSubmatch(sources.String(), -1) {
		registered[match[1]] = true
	}
	// Every entry of the list stands for a route that exists, and is recognised with a value in its place.
	for route, why := range map[string]string{
		"/admin/export-downloads/{download_token}": "the one-time download token",
		"/admin/grants/{id}/revoke":                "the grant id is the clientless sign-in cookie's value",
		"/sessions/{session_id}":                   "the session id is the session cookie's value",
	} {
		if !registered[route] {
			t.Errorf("%s (%s) is no longer a route: the list names a path that is not there", route, why)
		}
		concrete := regexp.MustCompile(`\{[a-z_]+\}`).ReplaceAllString(route, "the-value")
		if _, found := adminTargetCarriesAPathCredential("https://node.example.test" + concrete); !found {
			t.Errorf("a link to %s is not recognised as carrying a credential (%s)", route, why)
		}
	}
	covered := map[string]bool{}
	for _, known := range pathsOfThisProductThatCarryACredential {
		covered[known.prefix] = true
	}
	if len(covered) != 4 {
		t.Errorf("the list has %d prefixes; this test names the routes behind 4 (the grant's has two: node and control-plane). Name the new one here with its reason", len(covered))
	}
	// A parameter named like a secret is in the list, or is an identifier of a record and declared so here.
	identifiers := map[string]bool{"/admin/api-tokens/{token_id}/revoke": true, "/admin/api-tokens/{token_id}/rotate": true}
	for route := range registered {
		if !regexp.MustCompile(`\{[a-z_]*(?:token|secret|code|ticket|nonce|key|password|session)[a-z_]*\}`).MatchString(route) || identifiers[route] {
			continue
		}
		concrete := regexp.MustCompile(`\{[a-z_]+\}`).ReplaceAllString(route, "the-value")
		if _, found := adminTargetCarriesAPathCredential(concrete); !found {
			t.Errorf("%s has a parameter named like a secret and a link to it is not recognised: add it to pathsOfThisProductThatCarryACredential, or declare it an identifier here", route)
		}
	}
}

// A connector reading an approval or a delegation is shown what the administrator's API shows: a stored target
// that carries a credential is withheld, and the rest of the record is as stored.
func TestAConnectorIsNotShownAStoredTargetThatCarriesACredential(t *testing.T) {
	const own, secret = "tenant_lab_001", "s3cr3t-signature-value"
	previous := connectorMTLSPresentationRelaxed
	setConnectorMTLSPresentationRelaxed(true, false)
	t.Cleanup(func() { connectorMTLSPresentationRelaxed = previous })
	dir := t.TempDir()
	reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{own: makeTestCA(t, dir, "stored-target", 99).pemPath}))
	if err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	if _, err := registry.Register(model.ConnectorRegistration{ID: "conn-own", TenantID: own, Status: "active", PrivateBaseURL: "http://127.0.0.1:1",
		ConnectorGroupID: "site", Metadata: map[string]any{"runtime_secret_hash": connectorRuntimeSecretHash("the-secret")}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	logDir := t.TempDir()
	writer, err := logs.NewWriter(logDir)
	if err != nil {
		t.Fatal(err)
	}
	approvals, grants := humanapproval.NewStore(0), delegatedgrant.NewStore(0)
	expires := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	signed, link, plain := "https://files.example.test/report?X-Amz-Signature="+secret, "https://console.example.test"+adminExportDownloadPath+secret, "incident/inc_lab_001"
	if _, err := approvals.Upsert(model.HumanApprovalEvent{ID: "old-approval", TenantID: own, ApprovalSource: "console", ApprovalResult: "approved",
		ApproverUserID: stringPtr("approver-1"), ExpiresAt: &expires, Audience: &signed, Resource: &link}); err != nil {
		t.Fatal(err)
	}
	if _, err := grants.Upsert(model.DelegatedAccessGrant{ID: "old-grant", TenantID: own, SubjectUserID: "user-1", ActorNHIID: "agent-1", Status: "active",
		ExpiresAt: expires, Audience: &signed, Resource: &plain}); err != nil {
		t.Fatal(err)
	}
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), Writer: writer, Registry: registry, HumanApprovals: approvals,
		DelegatedGrants: grants, TenantCARegistry: reg, LabMode: boolPtr(false)})
	read := func(path string) string {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set(connectorIDHeader, "conn-own")
		r.Header.Set(connectorSecretHeader, "the-secret")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	approval, grant := read("/human-approvals/events/old-approval"), read("/delegated-grants/old-grant")
	for name, body := range map[string]string{"approval": approval, "delegation": grant} {
		if strings.Contains(body, secret) {
			t.Errorf("the %s a connector reads carries the stored credential: %s", name, body)
		}
	}
	if !strings.Contains(approval, "approver-1") || !strings.Contains(grant, "agent-1") || !strings.Contains(grant, plain) {
		t.Errorf("the rest of the record, or an ordinary target, is no longer shown: %s %s", approval, grant)
	}
	// ★ REVOKING IT DOES NOT HAND IT BACK. The answer to a revocation is the record again, and so is the line
	// written to the delegation event file — which the log search serves to readers. Revoking a delegation
	// does not revoke the signed link stored as its target.
	post := httptest.NewRequest(http.MethodPost, "/delegated-grants/old-grant/revoke", strings.NewReader(`{"revocation_reason":"test"}`))
	post.Header.Set(connectorIDHeader, "conn-own")
	post.Header.Set(connectorSecretHeader, "the-secret")
	answered := httptest.NewRecorder()
	handler.ServeHTTP(answered, post)
	if answered.Code != http.StatusOK {
		t.Fatalf("revoking the delegation: %d %s", answered.Code, answered.Body.String())
	}
	if strings.Contains(answered.Body.String(), secret) {
		t.Errorf("the answer to a revocation carries the stored credential: %s", answered.Body.String())
	}
	if !strings.Contains(answered.Body.String(), `"revoked"`) || !strings.Contains(answered.Body.String(), plain) {
		t.Errorf("the answer to a revocation no longer says it was revoked, or lost an ordinary target: %s", answered.Body.String())
	}
	if held, _ := grants.GetForTenant(own, "old-grant"); held.Status != "revoked" || held.Audience == nil || *held.Audience != signed {
		t.Errorf("the stored delegation after the revocation: status=%q, and its stored target was rewritten=%v", held.Status, held.Audience == nil || *held.Audience != signed)
	}
	writer.Close()
	eventFile, err := os.ReadFile(filepath.Join(logDir, "delegated_access_grants.log.jsonl"))
	if err != nil || !strings.Contains(string(eventFile), "old-grant") {
		t.Fatalf("fixture: the revocation wrote no delegation event (%v): %s", err, eventFile)
	}
	if strings.Contains(string(eventFile), secret) {
		t.Errorf("the delegation event file carries the stored credential: %s", eventFile)
	}

	// And the stored records are untouched: withholding is in the answer, not a rewrite.
	if held, _ := approvals.GetForTenant(own, "old-approval"); held.Audience == nil || *held.Audience != signed {
		t.Error("reading the record changed what is stored")
	}
}

// A line of the approval or delegation event stream written before the check existed is shown through the log
// search and the export the way the record itself is: without a target that carries a credential.
func TestAnOlderEventLineIsNotShownWithItsCredential(t *testing.T) {
	const secret = "s3cr3t-signature-value"
	rows := []map[string]any{
		{"id": "g1", "audience": "https://files.example.test/r?X-Amz-Signature=" + secret, "resource": "incident/inc_lab_001", "status": "active"},
		{"id": "g2", "audience": "https://mcp.local/soc", "resource": "https://console.example.test" + adminExportDownloadPath + secret},
		{"id": "g3", "resource": "https://edge.example.test/sessions/" + secret},
	}
	for _, stream := range []string{"human_approval_events", "delegated_access_grants"} {
		shown, _ := json.Marshal(adminLogRowsAsTheyLeaveTheStore(stream, rows))
		if strings.Contains(string(shown), secret) {
			t.Errorf("%s: an older line is shown with its credential: %s", stream, shown)
		}
		for _, kept := range []string{"incident/inc_lab_001", "https://mcp.local/soc", `"status":"active"`, "g3"} {
			if !strings.Contains(string(shown), kept) {
				t.Errorf("%s: %s is no longer shown: %s", stream, kept, shown)
			}
		}
	}
	// The rows handed in are not changed, and other streams are returned as they are.
	if rows[0]["audience"] == nil {
		t.Fatal("the stored rows were rewritten")
	}
	if other, _ := json.Marshal(adminLogRowsAsTheyLeaveTheStore("access", rows)); !strings.Contains(string(other), secret) {
		t.Fatal("fixture: a stream this does not apply to was changed, so the test cannot tell which streams it covers")
	}
}
