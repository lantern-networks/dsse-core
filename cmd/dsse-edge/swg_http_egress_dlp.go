package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/dlp"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/fileextract"
	"github.com/lantern-networks/dsse-core/model"
)

// Minimal DLP on decrypted egress upload bodies. The engine (oss/dlp) scans the request body for a small,
// high-precision identifier set (My Number, Corporate Number, credit-card, API keys) and records a NON-SECRET
// dlp_match inspection event (identifier type + count, never the raw value). Two modes, chosen per tenant
// policy:
//   - observe (default / observe-only policy): the body is tee'd through a dlp.Scanner off the forwarding
//     critical path; traffic is never altered; the event is emitted best-effort at handler exit.
//   - block / authenticate (policy has an interrupting rule): the body is wrapped in a dlp.GuardReader
//     (hold-before-release) so a governed identifier is denied BEFORE it leaves; on trip the handler returns
//     403 (block) / 401 (authenticate) and never relays.
// Design: docs/dlp_minimal_design.md.

// DLP-Findings view served from the aggregation hot store (S2, event_log_design.md). The inspection_events
// stream carries the findings; the view scans a bounded recent window (newest-first) and the handler filters to
// DLP finding types + re-caps. The scan cap is generous for the lab; cardinality control (design/S4) is what
// keeps this cheap at production scale.
const (
	dlpFindingsHotStoreStream = "inspection_events"
	dlpFindingsHotStoreWindow = 30 * 24 * time.Hour
	dlpFindingsHotStoreScan   = 20000
)

// inspectionEventFromRow reconstructs a model.InspectionEvent from a hot-store row (the row IS the event's JSON,
// written via writer.Append("inspection_events.log.jsonl", event)). Returns false for a row that is not a
// well-formed inspection event, so a malformed line never breaks the findings view.
func inspectionEventFromRow(row map[string]any) (model.InspectionEvent, bool) {
	b, err := json.Marshal(row)
	if err != nil {
		return model.InspectionEvent{}, false
	}
	var ev model.InspectionEvent
	if err := json.Unmarshal(b, &ev); err != nil || strings.TrimSpace(ev.ID) == "" {
		return model.InspectionEvent{}, false
	}
	return ev, true
}

type missingDLPPolicy struct {
	ruleID, policyID string
}

// An empty policy means no directive applies. A missing tenant-scoped reference instead
// means the matched upload cannot be inspected under its assigned policy.
func dlpPolicyFromDecision(dec model.AccessDecision, instanceClass string, resolver dlpPolicyObjectResolver) (dlp.Policy, *missingDLPPolicy) {
	for _, a := range dec.Actions {
		if a.Type != "dlp_inspect" {
			continue
		}
		identifiers := dlpMetaStrings(a.Metadata, "identifiers")
		action := dlpMetaString(a.Metadata, "action")
		minCount := dlpMetaInt(a.Metadata, "min_count")
		instanceScope := dlpMetaString(a.Metadata, "instance_scope")
		ruleID := dlpMetaString(a.Metadata, "dlp_rule_id")
		if pid := dlpMetaString(a.Metadata, "dlp_policy_id"); pid != "" {
			if resolver == nil {
				return dlp.Policy{}, &missingDLPPolicy{ruleID: ruleID, policyID: pid}
			}
			obj, ok := resolver.Get(dec.TenantID, pid)
			if !ok {
				return dlp.Policy{}, &missingDLPPolicy{ruleID: ruleID, policyID: pid}
			}
			if !strings.EqualFold(obj.Status, "disabled") {
				identifiers = obj.Identifiers
				action = obj.OnMatch
				minCount = obj.MinCount
				instanceScope = obj.InstanceScope
				ruleID = pid
			}
		}
		recordOnly := a.Metadata["record_only"] == true
		if recordOnly && (action == string(dlp.ActionBlock) || action == string(dlp.ActionAuthenticate)) {
			action = string(dlp.ActionObserve)
		}
		if !recordOnly && !dlpInstanceScopeApplies(instanceScope, instanceClass) {
			continue // the policy is scoped to a different instance class than this destination
		}
		rule := dlp.Rule{ID: ruleID, Action: dlp.Action(action), MinCount: minCount}
		for _, id := range identifiers {
			rule.Identifiers = append(rule.Identifiers, dlp.IdentifierType(id))
		}
		return dlp.Policy{TenantID: dec.TenantID, Rules: []dlp.Rule{rule}}, nil
	}
	return dlp.Policy{}, nil
}

// stopsOnContent reports whether a decision that lets a connection through asks for a check of what is sent in it that
// can stop it: a DLP rule that blocks, or one whose policy cannot be found (which stops every upload), or the
// restriction of a service to the organization's accounts. Only a decrypted connection is checked so. A rule that
// observes or warns stops nothing.
func stopsOnContent(dec model.AccessDecision, policies dlpPolicyObjectResolver) bool {
	for _, a := range dec.Actions {
		if a.Type == "inject_saas_tenant_restriction_header" {
			return true
		}
	}
	policy, missing := dlpPolicyFromDecision(dec, dlpInstanceClassFor(edgeSWGHTTPEgressHandlerConfig{}, dec), policies)
	return missing != nil || policy.Interrupts()
}

// dlpDeviceRiskConditionsFromDecision returns the composite device-risk conditions of the referenced DLP Policy
// (S4). Empty when the directive references no named policy or it has none.
func dlpDeviceRiskConditionsFromDecision(dec model.AccessDecision, resolver dlpPolicyObjectResolver) []model.DLPDeviceRiskCondition {
	if resolver == nil {
		return nil
	}
	for _, a := range dec.Actions {
		if a.Type != "dlp_inspect" {
			continue
		}
		if pid := dlpMetaString(a.Metadata, "dlp_policy_id"); pid != "" {
			if obj, ok := resolver.Get(dec.TenantID, pid); ok {
				return obj.DeviceRisk
			}
		}
	}
	return nil
}

// dlpInstanceClassFor answers "corporate" only for a request the Edge itself knows goes to the organization's own
// account (recordOnlyForCompanyAccount), and unknown for every other. ai_email/ai_account only decode request tokens; neither their claims, metadata flags,
// organization domains nor the authenticated DSSE user/device prove which SaaS account receives this upload.
// Unknown retains both corporate- and personal-scoped inspection. Do not add a metadata-based trust bypass.
func dlpInstanceClassFor(_ edgeSWGHTTPEgressHandlerConfig, dec model.AccessDecision) string {
	if dlpRecordsOnly(dec) {
		return "corporate"
	}
	return ""
}

func dlpRecordsOnly(dec model.AccessDecision) bool {
	return slices.ContainsFunc(dec.Actions, func(a model.DecisionAction) bool {
		return a.Type == "dlp_inspect" && a.Metadata["record_only"] == true
	})
}

func dlpMetaString(m map[string]any, key string) string {
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func dlpMetaInt(m map[string]any, key string) int {
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return 0
}

func dlpMetaStrings(m map[string]any, key string) []string {
	switch v := m[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// edgeSWGHTTPEgressDLPMethod reports whether a method can carry an upload body worth DLP-scanning.
func edgeSWGHTTPEgressDLPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

// observedUpload scans an upload as it is forwarded, and stops forwarding it once its findings are taken.
//
// A destination may answer before it has read the whole request. The transport then goes on reading the body
// after the handler has recorded what it saw, and those bytes left with no finding and no device-risk count: a
// destination that answers early on purpose could be sent anything. After finish, nothing more is handed out, so
// what was forwarded is exactly what was scanned.
//
// The source is read outside the lock: a read may wait for the client, and finish must not wait with it.
type observedUpload struct {
	src      io.ReadCloser
	mu       sync.Mutex
	scanner  *dlp.Scanner
	finished bool
}

func (u *observedUpload) Read(p []byte) (int, error) {
	n, err := u.src.Read(p)
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.finished {
		return 0, http.ErrBodyReadAfterClose
	}
	if n > 0 {
		_, _ = u.scanner.Write(p[:n])
	}
	return n, err
}

func (u *observedUpload) Close() error { return u.src.Close() }

func (u *observedUpload) finish() []dlp.Finding {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.finished = true
	return u.scanner.Findings()
}

// dlpObserver watches an upload pass and says at its end what was in it.
type dlpObserver interface {
	io.ReadCloser
	finish() []dlp.Finding
}

// decodedUpload observes a compressed upload that is not held: the bytes pass as they came, and what they decode to
// is inspected beside them.
type decodedUpload struct {
	src      io.ReadCloser
	mu       sync.Mutex
	decoder  *io.PipeWriter
	found    chan []dlp.Finding
	finished bool
}

func newDecodedUpload(src io.ReadCloser, codings []string, opts dlp.Options, destination string) *decodedUpload {
	in, out := io.Pipe()
	u := &decodedUpload{src: src, decoder: out, found: make(chan []dlp.Finding, 1)}
	go func() {
		scanner := dlp.NewScannerWithOptions(opts)
		content, release, err := edgeplane.RequestContentDecoder(codings, in)
		if err == nil {
			var n int64
			n, err = io.Copy(scanner, io.LimitReader(content, edgeSWGHTTPEgressFileInspectCap+1))
			if err == nil && n > edgeSWGHTTPEgressFileInspectCap {
				err = edgeplane.ErrContentTooLarge
			}
		}
		release()
		_ = in.Close() // whatever follows is let past
		findings := scanner.Findings()
		if err != nil {
			dlpAtLeast(findings)
			logWarnf("dlp upload NOT FULLY DECODED for inspection (content encoding %q; dest=%s): %v", codings, destination, err)
		}
		u.found <- findings
	}()
	return u
}

func (u *decodedUpload) Read(p []byte) (int, error) {
	n, err := u.src.Read(p)
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.finished {
		return 0, http.ErrBodyReadAfterClose
	}
	if n > 0 {
		_, _ = u.decoder.Write(p[:n])
	}
	return n, err
}

func (u *decodedUpload) Close() error { return u.src.Close() }

func (u *decodedUpload) finish() []dlp.Finding {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.finished {
		return nil
	}
	u.finished = true
	_ = u.decoder.Close()
	return <-u.found
}

// dlpAtLeast marks what was found in an upload that was not read to its end.
func dlpAtLeast(findings []dlp.Finding) {
	for i := range findings {
		findings[i].AtLeast = true
	}
}

// heldBody gives a held body back for forwarding, and its memory back once it has been read or closed. An answer may
// go on long after the upload has left.
type heldBody struct {
	mu   sync.Mutex
	rest io.Reader // nil once it has gone
	hold *dlp.Hold
}

func (b *heldBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rest == nil {
		return 0, io.EOF
	}
	n, err := b.rest.Read(p)
	if err != nil {
		b.rest = nil
		b.hold.Release()
	}
	return n, err
}

func (b *heldBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rest = nil
	b.hold.Release()
	return nil
}

// forwardHeld is a body that was read, and what is still to come after it (nil when that was all of it).
func forwardHeld(buf []byte, readErr error, rest io.Reader, orig io.Closer, hold *dlp.Hold) io.ReadCloser {
	held := &heldBody{rest: bytes.NewReader(buf), hold: hold}
	readers := []io.Reader{held}
	if readErr != nil {
		readers = append(readers, failedRead{readErr})
	}
	if rest != nil {
		readers = append(readers, rest)
	}
	return teeReadCloser{Reader: io.MultiReader(readers...), closer: closeBoth{held, orig}}
}

type closeBoth struct{ held, orig io.Closer }

func (c closeBoth) Close() error { return errors.Join(c.held.Close(), c.orig.Close()) }

// teeReadCloser adapts a Reader (tee scanner or guard) back to a ReadCloser, preserving Close on the original body.
type teeReadCloser struct {
	io.Reader
	closer io.Closer
}

func (t teeReadCloser) Close() error { return t.closer.Close() }

// refusedUpload is the body of an upload that was stopped before any of it was sent.
type refusedUpload struct{ io.Closer }

func (refusedUpload) Read([]byte) (int, error) { return 0, dlp.ErrBlocked }

// failedRead ends the forwarding of a body whose client broke off: the destination must not take the part that arrived
// for the upload.
type failedRead struct{ err error }

func (r failedRead) Read([]byte) (int, error) { return 0, r.err }

// edgeSWGHTTPEgressDLPHook carries the DLP state for one request: the observe scanner or the block guard, plus
// enough context to emit the non-secret event and, on a block, respond.
type edgeSWGHTTPEgressDLPHook struct {
	config        edgeSWGHTTPEgressHandlerConfig
	dec           model.AccessDecision
	contentType   string
	policy        dlp.Policy
	missingPolicy *missingDLPPolicy
	observed      dlpObserver      // observe mode (streaming)
	guard         *dlp.GuardReader // block/authenticate mode (streaming text)
	skipReason    string           // non-scannable body
	active        bool             // a scannable body is being inspected
	instanceClass string           // destination instance class (corporate/personal/""), for instance-aware action + findings
	destination   string           // upstream host the upload is going to (the finding's "where")
	// deviceRiskConditions are the matched DLP Policy's composite device-risk conditions (S4); a detection is fed
	// to the aggregator with these so a device is flagged only when a condition is fully satisfied.
	deviceRiskConditions []model.DLPDeviceRiskCondition
	// File path (buffered): Office/PDF/multipart uploads are buffered, text-extracted, and decided at install.
	fileHandled  bool          // the body was handled by the buffered file path
	fileFindings []dlp.Finding // findings from the extracted file text
	fileTripped  bool          // a block/authenticate rule fired on the file
	// fileUninspectable: the block fired because the file could NOT be extracted (encrypted/corrupt) under
	// DLPBlockUninspectableFiles — the deny response explains "could not be inspected", not "contains X".
	fileUninspectable bool
	unread            string // why a file that was let through could not be read (dlpUnread…), or ""
	resourceReported  bool
	refusalRecorded   bool     // respondBlocked recorded the refusal
	codings           []string // the Content-Encoding to undo before inspecting
	websocket         bool     // the messages of this WebSocket are inspected (swg_websocket_dlp.go)
	// hold is charged for a body that is held until its verdict; it is released with the guard. A plain file
	// upload is held up to edgeSWGHTTPEgressFileInspectCap and is not charged.
	hold        *dlp.Hold
	holdRefused bool // the policy interrupts, and there was no room to hold the body
}

// newDLPHold opens a reservation on the budget the streaming guards share.
func newDLPHold(config edgeSWGHTTPEgressHandlerConfig) *dlp.Hold {
	return config.DLPRetentionBudget.Hold()
}

func (h *edgeSWGHTTPEgressDLPHook) resourceLimited() bool {
	return h.holdRefused || h.guard != nil && h.guard.ResourceLimited()
}

// edgeSWGHTTPEgressFileInspectCap bounds how much of a file upload is buffered for extraction. A larger file is
// forwarded uninspected (fail-open) and logged — inspection capacity must not break legitimate large uploads.
const edgeSWGHTTPEgressFileInspectCap = fileextract.DefaultMaxExtractedBytes

const dlpSkipOversize = "oversize_not_inspected"

// Why a file was let through without being read.
const (
	dlpUnreadTooLarge = "too_large"
	dlpUnreadUnopened = "not_opened" // it has a password, is broken or is one piece of a file, or is of a kind that is not read
)

// dlpWholeBodyBytes is the largest body that is read whole before it is sent on, so that what it carries can be
// looked at as well as how it was sent (dlp.DetectBody). A larger one, and one whose length the client did not
// give, is inspected as it passes: waiting for its end could stall an exchange that never ends.
const dlpWholeBodyBytes = 4 << 20

func dlpReadsWholeBody(req *http.Request) bool {
	return req.ContentLength > 0 && req.ContentLength <= dlpWholeBodyBytes
}

// isEdgeSWGHTTPEgressFileUpload reports whether a body is a file/multipart upload routed to the buffered file
// path (multipart is parsed part-by-part; a direct Office/PDF body is extracted whole).
func isEdgeSWGHTTPEgressFileUpload(contentType string) bool {
	mt := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(mt, ';'); i >= 0 {
		mt = strings.TrimSpace(mt[:i])
	}
	return strings.HasPrefix(mt, "multipart/") ||
		fileextract.IsOOXML("", contentType) ||
		fileextract.IsPDF("", contentType)
}

// dlpScanOptionsFor bundles the scan configuration for a flow, SCOPED to the detectors the rule selected (S2,
// policy-scoped detection): custom classifiers (slice C) and EDM datasets (slice E) are filtered to `selected` so
// only the rule's chosen detectors run — not every tenant detector. The allowlist (slice F) is global tuning and
// always applies. All are nil-safe. `selected` is the rule's identifier list (built-in + custom + EDM names).
func dlpScanOptionsFor(config edgeSWGHTTPEgressHandlerConfig, tenantID string, selected []string) dlp.Options {
	opts := dlp.Options{RetentionBudget: config.DLPRetentionBudget}
	if config.DLPClassifiers != nil {
		opts.Classifiers = config.DLPClassifiers.ClassifierSetForTenant(tenantID).Subset(selected)
	}
	if config.DLPFingerprints != nil {
		opts.Fingerprints = config.DLPFingerprints.FingerprintSetForTenant(tenantID).Subset(selected)
	}
	if config.DLPAllowlist != nil {
		opts.Allowlist = config.DLPAllowlist.AllowlistForTenant(tenantID)
	}
	return opts
}

// dlpSelectedIdentifiers returns the identifier names the matched rule selected (its detect list) — built-in,
// custom, and EDM names. Used to scope both the scan (which detectors run) and the recorded findings.
func dlpSelectedIdentifiers(policy dlp.Policy) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range policy.Rules {
		for _, id := range r.Identifiers {
			if s := string(id); s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// dlpFilterFindingsToSelected drops any finding whose identifier the rule did not select — so a rule that inspects
// for My Number does not also report an incidental credit-card the built-in pass happened to see. An empty
// `selected` means "no restriction" (defensive; a real directive always names identifiers).
func dlpFilterFindingsToSelected(findings []dlp.Finding, selected []string) []dlp.Finding {
	if len(selected) == 0 {
		return findings
	}
	want := make(map[string]bool, len(selected))
	for _, n := range selected {
		want[n] = true
	}
	out := findings[:0]
	for _, f := range findings {
		if want[string(f.Type)] {
			out = append(out, f)
		}
	}
	return out
}

// installEdgeSWGHTTPEgressDLP wires DLP onto the outbound request per the tenant policy. It returns a hook
// whose finalizeObserve must run at handler exit. The handler checks for a refusal before forwarding,
// then checks the streaming guard as it handles the upstream response.
func installEdgeSWGHTTPEgressDLP(req *http.Request, config edgeSWGHTTPEgressHandlerConfig, dec model.AccessDecision) *edgeSWGHTTPEgressDLPHook {
	h := &edgeSWGHTTPEgressDLPHook{config: config, dec: dec}
	// License/entitlement gate: DLP is an optional paid feature — a tenant not entitled to it is never inspected,
	// regardless of any rule. nil Entitlements = everything entitled (no licensing).
	if config.Entitlements != nil && !config.Entitlements.Entitled(dec.TenantID, featureDLP) {
		return h
	}
	// Capture the upstream destination host from the request's target URL (the reliable "where" for a finding —
	// dec.FQDN/Destination are not populated on the in-process decrypt-all path). Non-secret (a hostname).
	if req != nil {
		if target, err := swgHTTPEgressTargetURLFromRequest(req); err == nil && target != nil {
			h.destination = target.Hostname()
		}
	}
	if swgHTTPEgressIsWebSocketUpgrade(req) {
		h.installWebSocketDLP(req)
		return h
	}
	if req == nil || req.Body == nil || req.Body == http.NoBody || !edgeSWGHTTPEgressDLPMethod(req.Method) {
		return h
	}
	h.contentType = req.Header.Get("Content-Type")
	// DLP is a POLICY ACTION, not a global scanner (docs/dlp_policy_ux_integration.md): a flow is inspected ONLY
	// when a matching egress rule surfaced a dlp_inspect directive for it (per-destination, decrypt-gated,
	// instance-scoped). No directive → the flow is not DLP-scanned at all — no blanket scanning, so unscoped
	// destinations (e.g. the Edge's own telemetry) never generate false-positive findings. There is deliberately
	// no tenant-wide fallback: DLP is meaningful only when scoped to a destination.
	h.instanceClass = dlpInstanceClassFor(config, dec)
	h.policy, h.missingPolicy = dlpPolicyFromDecision(dec, h.instanceClass, config.DLPPolicies)
	h.codings = edgeplane.RequestContentCodings(req.Header)
	if h.missingPolicy != nil {
		if len(h.codings) > 0 {
			return h // what it holds is unknown without decoding it: refused, as every text upload is
		}
		// The refusal covers only what the assigned policy would have inspected: file uploads and text bodies
		// stay refused (fail closed); a body with no text in it, which DLP inspects under no policy, is forwarded
		// and skipped exactly as it would be with the policy present.
		h.hold = newDLPHold(config)
		if !isEdgeSWGHTTPEgressFileUpload(h.contentType) && !edgeSWGHTTPEgressDLPReadableBody(req, h.contentType, h.hold, config.DLPBlockUninspectableFiles) {
			h.missingPolicy = nil
			h.skipReason = "non_text_content_type"
		}
		return h
	}
	if len(h.policy.Rules) == 0 {
		return h
	}
	h.deviceRiskConditions = dlpDeviceRiskConditionsFromDecision(dec, config.DLPPolicies)
	// File / multipart uploads: buffer-with-cap, extract text, decide now (block is enforced before Do). A
	// compressed upload takes the same path: its bytes say nothing until they are decoded. So does any body small
	// enough to be read whole, and one that begins as a document whatever its type says.
	textType := h.contentType
	if isEdgeSWGHTTPEgressFileUpload(h.contentType) || len(h.codings) > 0 || dlpReadsWholeBody(req) || edgeSWGHTTPEgressBeginsAsDocument(req, h.contentType) {
		h.inspectFile(req)
		if h.fileTripped || h.holdRefused {
			req.Body = refusedUpload{req.Body} // refused before it is sent; nothing can be read from it either
			return h
		}
		if h.skipReason != dlpSkipOversize || isEdgeSWGHTTPEgressFileUpload(h.contentType) && (len(h.codings) == 0 || h.policy.Interrupts()) {
			return h
		}
		// Too large to decode, or no room to hold it. It is inspected as a stream. A destination may ignore the
		// coding it was told, so a body that is plain text after all counts: there the first bytes decide, not the
		// declared type.
		h.skipReason = ""
		if len(h.codings) > 0 {
			textType = "application/octet-stream"
		}
	}
	if text, skipReason := edgeSWGHTTPEgressDLPTextBody(req, textType); !text {
		if len(h.codings) > 0 && !h.policy.Interrupts() {
			h.active = true
			h.observed = newDecodedUpload(req.Body, h.codings, dlpScanOptionsFor(config, dec.TenantID, dlpSelectedIdentifiers(h.policy)), h.destination)
			req.Body = h.observed
			return h
		}
		h.skipReason = skipReason
		return h
	}
	h.active = true
	opts := dlpScanOptionsFor(config, dec.TenantID, dlpSelectedIdentifiers(h.policy))
	if h.policy.Interrupts() {
		h.guard = dlp.NewGuardReaderWithOptions(req.Body, h.policy.TripThresholds(), opts)
		// The guard owns pending encrypted spill as well as the original body.
		// Closing only the source would leave that pending data behind on abort.
		req.Body = h.guard
	} else {
		h.observed = &observedUpload{src: req.Body, scanner: dlp.NewScannerWithOptions(opts)}
		req.Body = h.observed
	}
	return h
}

// edgeSWGHTTPEgressDLPTextBody reports whether a non-file body is text that DLP streams through its detector,
// and otherwise the skip reason. The declared Content-Type is CLIENT-ASSERTED (review #18): relabeling a JSON
// upload as application/octet-stream skipped the scan entirely — a one-header DLP bypass on exactly the
// destinations an operator chose to govern. So a body declared non-text has its first bytes sniffed: a body
// that IS text counts as text regardless of its label; genuinely binary bodies still skip. The sniffed prefix
// is stitched back so the forwarded bytes are unchanged.
func edgeSWGHTTPEgressDLPTextBody(req *http.Request, contentType string) (bool, string) {
	scannable, skipReason := dlp.ShouldScan(contentType)
	if scannable {
		return true, ""
	}
	prefix := make([]byte, 512)
	n, _ := io.ReadFull(req.Body, prefix)
	req.Body = teeReadCloser{Reader: io.MultiReader(bytes.NewReader(prefix[:n]), req.Body), closer: req.Body}
	if sniffedOK, _ := dlp.ShouldScan(http.DetectContentType(prefix[:n])); sniffedOK {
		return true, ""
	}
	return false, skipReason
}

// edgeSWGHTTPEgressBeginsAsDocument looks at the first bytes of a body, and leaves the body as it was. Text of unknown
// length and a message stream are not looked at: their client may wait for an answer before it says anything.
func edgeSWGHTTPEgressBeginsAsDocument(req *http.Request, contentType string) bool {
	ct := strings.ToLower(contentType)
	text, _ := dlp.ShouldScan(contentType)
	if text && req.ContentLength <= 0 || strings.HasPrefix(ct, "application/grpc") || strings.HasPrefix(ct, "application/connect+") {
		return false
	}
	prefix := make([]byte, 5)
	n, err := io.ReadFull(req.Body, prefix)
	rest := io.Reader(req.Body)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		rest = failedRead{err}
	}
	req.Body = teeReadCloser{Reader: io.MultiReader(bytes.NewReader(prefix[:n]), rest), closer: req.Body}
	return fileextract.LooksLikeFile(prefix[:n])
}

// edgeSWGHTTPEgressDLPReadableBody reports whether DLP would find text in this body, and leaves the body as it was.
func edgeSWGHTTPEgressDLPReadableBody(req *http.Request, contentType string, hold *dlp.Hold, blockUninspectable bool) bool {
	limit := dlpWholeBodyBytes
	if !dlpReadsWholeBody(req) {
		if !edgeSWGHTTPEgressBeginsAsDocument(req, contentType) {
			text, _ := edgeSWGHTTPEgressDLPTextBody(req, contentType)
			return text
		}
		limit = edgeSWGHTTPEgressFileInspectCap // a ZIP archive begins as a document does: only the whole tells
	}
	body, err := dlp.ReadHeld(req.Body, limit+1, hold)
	if errors.Is(err, dlp.ErrRetentionLimit) {
		return true // nobody looked, so it counts as text and is refused
	}
	if len(body) > limit {
		defer func(orig io.ReadCloser) { req.Body = forwardHeld(body, nil, orig, orig, hold) }(req.Body)
		return blockUninspectable // as under a policy: too large to open
	}
	defer func(orig io.Closer) { req.Body = forwardHeld(body, err, nil, orig, hold) }(req.Body)
	r := dlp.DetectBody(body, contentType, dlp.Options{Hold: hold})
	return r.Readable || r.Incomplete
}

// inspectFile buffers a file/multipart upload (up to the cap), extracts its text, runs the detector, and — if
// an interrupting rule fires — marks it tripped so the handler denies it BEFORE forwarding (the file is never
// sent). Otherwise the buffered body is put back for forwarding and any findings are observed. A body larger
// than the cap is forwarded uninspected (fail-open) and logged. Never alters the forwarded bytes.
func (h *edgeSWGHTTPEgressDLPHook) inspectFile(req *http.Request) {
	orig := req.Body
	if !isEdgeSWGHTTPEgressFileUpload(h.contentType) || len(h.codings) > 0 {
		h.hold = newDLPHold(h.config)
	}
	buf, readErr := dlp.ReadHeld(orig, edgeSWGHTTPEgressFileInspectCap+1, h.hold)
	if errors.Is(readErr, dlp.ErrRetentionLimit) {
		if h.policy.Interrupts() {
			h.holdRefused = true
			return
		}
		req.Body = forwardHeld(buf, nil, orig, orig, h.hold)
		h.skipReason = dlpSkipOversize
		if isEdgeSWGHTTPEgressFileUpload(h.contentType) || fileextract.LooksLikeFile(buf) {
			h.unread = dlpUnreadUnopened
		}
		logWarnf("dlp upload NOT HELD for inspection (no room in the retention budget; dest=%s type=%q)", h.destination, h.contentType)
		return
	}
	if len(buf) > edgeSWGHTTPEgressFileInspectCap {
		// Oversize: cannot fully buffer/inspect — which makes PADDING a governed secret past the cap a DLP
		// bypass on exactly the interrupting destinations (review #19). Same posture as the extract-error
		// case: fail LOUD always; fail CLOSED under -dlp-block-uninspectable-files when the governing rule
		// interrupts. Default stays forward-and-log (availability of large legitimate uploads wins).
		req.Body = forwardHeld(buf, nil, orig, orig, h.hold)
		h.skipReason = dlpSkipOversize
		if isEdgeSWGHTTPEgressFileUpload(h.contentType) || fileextract.LooksLikeFile(buf) {
			h.unread = dlpUnreadTooLarge
		}
		if h.config.DLPBlockUninspectableFiles && h.policy.Interrupts() {
			h.fileTripped = true
			h.fileUninspectable = true
			logWarnf("dlp file upload BLOCKED as uninspectable (oversize; dest=%s type=%q cap=%d)", h.destination, h.contentType, edgeSWGHTTPEgressFileInspectCap)
			return
		}
		logWarnf("dlp file upload forwarded UNINSPECTED (oversize; dest=%s type=%q cap=%d)", h.destination, h.contentType, edgeSWGHTTPEgressFileInspectCap)
		return
	}
	// Put the buffered file back so it forwards unchanged (on observe/allow).
	content := buf
	decoded := false // to its end
	beforeDecoding := h.hold.Size()
	defer func() {
		h.hold.Shrink(h.hold.Size() - beforeDecoding) // the verdict is in; only what is forwarded still waits
		req.Body = forwardHeld(buf, readErr, nil, orig, h.hold)
	}()
	if len(h.codings) > 0 {
		var err error
		content, err = edgeplane.DecodeRequestContent(h.codings, buf, edgeSWGHTTPEgressFileInspectCap,
			func(r io.Reader, limit int) ([]byte, error) { return dlp.ReadHeld(r, limit, h.hold) })
		if errors.Is(err, dlp.ErrRetentionLimit) && h.policy.Interrupts() {
			h.holdRefused = true
			return
		}
		if errors.Is(err, dlp.ErrRetentionLimit) {
			h.skipReason = dlpSkipOversize
			logWarnf("dlp upload NOT HELD for inspection (no room in the retention budget; dest=%s type=%q)", h.destination, h.contentType)
			return
		}
		decoded = err == nil
		if err != nil {
			// Same posture as a file that does not open. When it is let through, what did decode is inspected, and so
			// is a body that is plain text whatever it was labelled: a destination may ignore the label.
			if h.config.DLPBlockUninspectableFiles && h.policy.Interrupts() {
				h.fileTripped, h.fileUninspectable = true, true
				logWarnf("dlp upload BLOCKED as uninspectable (content encoding %q; dest=%s type=%q): %v", h.codings, h.destination, h.contentType, err)
				return
			}
			logWarnf("dlp upload NOT FULLY DECODED for inspection (content encoding %q; dest=%s type=%q): %v", h.codings, h.destination, h.contentType, err)
			if text, _ := dlp.ShouldScan(http.DetectContentType(buf)); text {
				content = buf
			}
		}
	}
	h.fileHandled = true
	partial := false // the file could only be read in part
	textType := h.contentType
	if isEdgeSWGHTTPEgressFileUpload(h.contentType) {
		var (
			text      string
			extracted bool
			err       error
		)
		text, extracted, err = fileextract.Extract(h.contentType, content)
		if errors.Is(err, fileextract.ErrNotRead) {
			h.unread, err = dlpUnreadUnopened, nil
		}
		if err == nil && !extracted {
			h.skipReason = "binary_not_inspected"
			return
		}
		content, textType = []byte(text), "text/plain"
		if err != nil {
			// Extraction failed on a file the policy WANTED inspected (encrypted/corrupt/adversarial container).
			// This is not the benign "binary type we don't extract" case: a deliberately broken container is a
			// DLP bypass vehicle. Fail LOUD always; fail CLOSED when the operator opted in and the governing rule
			// interrupts (a pure observe rule never blocks). What could be read is inspected in either case.
			partial = true
			logWarnf("dlp file upload NOT FULLY INSPECTED (extract failed; dest=%s type=%q): %v", h.destination, h.contentType, err)
		}
	}
	selected := dlpSelectedIdentifiers(h.policy)
	opts := dlpScanOptionsFor(h.config, h.dec.TenantID, selected)
	opts.Hold = h.hold
	found := dlp.DetectBody(content, textType, opts)
	found.Incomplete = found.Incomplete || partial
	h.fileFindings = dlpFilterFindingsToSelected(found.Findings, selected)
	if partial || len(h.codings) > 0 && !decoded {
		dlpAtLeast(h.fileFindings)
	}
	if partial || fileextract.LooksLikeFile(content) && (!found.Readable || found.Incomplete) {
		h.unread = dlpUnreadUnopened
	}
	if partial && len(h.fileFindings) == 0 {
		h.skipReason = "extract_error_not_inspected"
	}
	h.fileTripped = dlpPolicyStops(h.policy, h.fileFindings)
	switch dlpIncompleteVerdict(h.config, h.policy, found, h.fileTripped, h.destination, h.contentType) {
	case dlpRefuseForRoom:
		h.holdRefused = true
	case dlpRefuseUninspectable:
		h.fileTripped, h.fileUninspectable = true, true
	default:
		if !found.Readable && !partial {
			h.skipReason = "binary_not_inspected"
		}
	}
}

type dlpIncompleteAnswer int

const (
	dlpGoOn dlpIncompleteAnswer = iota
	dlpRefuseForRoom
	dlpRefuseUninspectable
)

// dlpIncompleteVerdict decides about a body that carries more than could be looked at. A policy that stops what was
// found decides by itself. Otherwise it is refused under an interrupting policy when the budget had no room, and
// when files that cannot be inspected are refused; in every other case it is let through, and that is logged.
func dlpIncompleteVerdict(config edgeSWGHTTPEgressHandlerConfig, policy dlp.Policy, r dlp.Inspection, stopped bool, destination, contentType string) dlpIncompleteAnswer {
	switch {
	case !r.Incomplete || stopped:
		return dlpGoOn
	case r.ResourceLimited && policy.Interrupts():
		return dlpRefuseForRoom
	case config.DLPBlockUninspectableFiles && policy.Interrupts():
		logWarnf("dlp upload BLOCKED as uninspectable (it carries more than the unwrapping limits allow, or a broken part; dest=%s type=%q)", destination, contentType)
		return dlpRefuseUninspectable
	}
	logWarnf("dlp upload NOT FULLY INSPECTED (it carries more than the unwrapping limits allow, or a broken part; dest=%s type=%q)", destination, contentType)
	return dlpGoOn
}

// dlpPolicyStops reports whether the policy stops an upload with these findings.
func dlpPolicyStops(policy dlp.Policy, findings []dlp.Finding) bool {
	counts := map[dlp.IdentifierType]int{}
	for _, f := range findings {
		counts[f.Type] = f.Count
	}
	action, _ := policy.Decide(counts)
	return action == dlp.ActionBlock || action == dlp.ActionAuthenticate
}

// blocked covers unavailable policy, file inspection and streaming guard refusals.
func (h *edgeSWGHTTPEgressDLPHook) blocked() bool {
	if h == nil {
		return false
	}
	if h.missingPolicy != nil || h.fileTripped || h.resourceLimited() {
		return true
	}
	return h.guard != nil && h.guard.Tripped()
}

func (h *edgeSWGHTTPEgressDLPHook) closeGuard() {
	if h == nil {
		return
	}
	h.hold.Release()
	if h.guard != nil {
		if err := h.guard.Close(); err != nil {
			log.Printf("dlp_guard_cleanup result=failed")
		}
	}
}

func (h *edgeSWGHTTPEgressDLPHook) reportResourceRefusal(ctx context.Context) {
	if h.resourceReported {
		return
	}
	h.resourceReported = true
	emitEdgeSWGHTTPEgressDLPEvent(ctx, h.config, h.dec, "dlp_inspection_resource_exhausted", "warning",
		map[string]any{"dlp_metadata_scope": "non_secret", "dlp_action": "block", "reason": "undecided_body_retention_limit"}, time.Now())
}

// respondBlocked records the reason for refusing the upload and returns the corresponding status.
func (h *edgeSWGHTTPEgressDLPHook) respondBlocked(w http.ResponseWriter, r *http.Request) {
	h.refusalRecorded = true
	if missing := h.missingPolicy; missing != nil {
		h.recordMissingPolicy(r.Context(), missing)
		setSWGHTTPEgressOutcome(w, edgeplane.EdgeSWGHTTPEgressOutcomePolicyDenied)
		if wantsHTMLResponse(r) {
			writeCeremonyDeniedHTML(w, http.StatusForbidden, "Upload blocked", "The DLP policy assigned to this destination is unavailable. Contact your administrator.", r)
		} else {
			writeJSON(w, http.StatusForbidden, map[string]any{"decision": "dlp_policy_unavailable", "dlp_action": "block"})
		}
		return
	}
	if h.resourceLimited() {
		// A capacity refusal is not evidence of a secret and reauthentication
		// cannot make undecided bytes safe. Never turn this into a DLP match.
		h.reportResourceRefusal(r.Context())
		setSWGHTTPEgressOutcome(w, edgeplane.EdgeSWGHTTPEgressOutcomePolicyDenied)
		if wantsHTMLResponse(r) {
			writeCeremonyDeniedHTML(w, http.StatusForbidden, "Upload could not be inspected", "This upload was stopped because inspection could not safely retain its undecided data. Retry later or contact your administrator.", r)
		} else {
			writeJSON(w, http.StatusForbidden, map[string]any{"decision": "dlp_inspection_resource_exhausted", "reason": "undecided_body_retention_limit", "dlp_action": "block"})
		}
		return
	}
	findings := h.fileFindings // already scoped in inspectFile
	if h.guard != nil {
		findings = dlpFilterFindingsToSelected(h.guard.Findings(), dlpSelectedIdentifiers(h.policy))
	}
	counts := map[dlp.IdentifierType]int{}
	for _, f := range findings {
		counts[f.Type] = f.Count
	}
	action, _ := h.policy.Decide(counts)
	if action == "" {
		// No finding decided the refusal (an oversize or unopenable file refused as uninspectable): the
		// matching policy's own action decides the status and the recorded action.
		action = dlpRefusalAction(h.policy)
	}
	appendEdgeSWGHTTPEgressDLPMatch(r.Context(), h.config, h.dec, h.contentType, findings, string(action), h.instanceClass, h.destination, h.ruleID(), h.deviceRiskConditions, time.Now())
	setSWGHTTPEgressOutcome(w, edgeplane.EdgeSWGHTTPEgressOutcomePolicyDenied)
	// The 401 action is a block with another status code (owner's decision, 2026-12-14): an API client reads the
	// same decision as for a block, and the action by the name the Console gives it ("Stop upload"). It no
	// longer says "authenticate_required": signing in cannot clear a DLP refusal. The policy and the findings
	// keep recording the action as "authenticate".
	status := http.StatusForbidden
	decision := "dlp_blocked"
	responseAction := string(action)
	if action == dlp.ActionAuthenticate {
		status = http.StatusUnauthorized
		responseAction = "stop_upload"
	}
	// Coaching: a browser upload gets a branded, human-readable page saying WHAT was detected (non-secret — types
	// only) and why it was stopped; an API client gets the JSON. DLP that teaches, not just a bare 403.
	// The 401 action is a block with another status code: signing in cannot clear it, so its page is the block
	// page word for word and never asks the user to verify. No redirect and no challenge header are sent.
	if wantsHTMLResponse(r) {
		if h.fileUninspectable {
			writeCeremonyDeniedHTML(w, status, "Upload blocked", "This file could not be inspected (it may be encrypted or corrupted), and your organization requires this destination's uploads to be inspected. Contact your administrator if you believe this is a mistake.", r)
			return
		}
		writeDLPStoppedUploadHTML(w, status, findings, r)
		return
	}
	body := map[string]any{"decision": decision, "dlp_action": responseAction, "dlp_findings": findings}
	if h.fileUninspectable {
		body["dlp_uninspectable"] = true
	}
	writeJSON(w, status, body)
}

// dlpRefusalAction returns the interrupting action of the matched policy, for a refusal no finding decided. Each
// policy carries one action; should several rules interrupt, block outranks authenticate as it does in Decide.
func dlpRefusalAction(policy dlp.Policy) dlp.Action {
	action := dlp.ActionBlock
	for _, rule := range policy.Rules {
		switch rule.Action {
		case dlp.ActionBlock:
			return dlp.ActionBlock
		case dlp.ActionAuthenticate:
			action = dlp.ActionAuthenticate
		}
	}
	return action
}

// dlpStoppedUploadLead and dlpStoppedUploadAdvice are the stop page's two sentences; the detected types sit
// between them as a list. Each is a fixed string with its own entry in the page's translations.
//
// ★ THE JAPANESE PAGE SAID NOTHING ABOUT WHAT WAS FOUND (2026-12-14, a Windows lab in Chrome). The detail was one
// English sentence composed from the detected types, so no translation could match it, and a Japanese browser
// fell back to "the request could not be completed". The sentence is now fixed text and the types are named one
// by one, so both languages say what was found.
const (
	dlpStoppedUploadLead   = "This upload contains:"
	dlpStoppedUploadAdvice = "Your organization does not permit sending this to this destination. Contact your administrator if you believe this is a mistake."
)

// dlpIdentifierDisplayNames name the detected identifier TYPES (never values). Their Japanese is word for word the
// Console's Sensitive Data screen. A type without a name here (a custom identifier or a dataset) is shown as
// sensitive data the organization specified.
var dlpIdentifierDisplayNames = map[dlp.IdentifierType]string{
	dlp.MyNumber:        "My Number",
	dlp.CorporateNumber: "Corporate Number",
	dlp.CreditCard:      "Credit card numbers",
	dlp.APIKey:          "API keys or secrets",
	dlp.Email:           "Email addresses",
	dlp.Phone:           "Mobile phone numbers (Japan)",
}

const dlpUnnamedIdentifier = "Sensitive data your organization specified"

// dlpDetectedTypeNames lists the detected types once each, in the order they were found.
func dlpDetectedTypeNames(findings []dlp.Finding) []string {
	seen := map[string]bool{}
	var names []string
	for _, f := range findings {
		n := dlpIdentifierDisplayNames[f.Type]
		if n == "" {
			n = dlpUnnamedIdentifier
		}
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		names = []string{dlpUnnamedIdentifier}
	}
	return names
}

// writeDLPStoppedUploadHTML renders the stop page for a browser upload: what was found, and that the organization
// does not permit sending it here. The 401 action shows the same page.
func writeDLPStoppedUploadHTML(w http.ResponseWriter, status int, findings []dlp.Finding, r *http.Request) {
	var items strings.Builder
	for _, name := range dlpDetectedTypeNames(findings) {
		items.WriteString("<li>" + ceremonyLabel(name, r) + "</li>")
	}
	page := ceremonyPageShell(
		`<div class="icon deny"><svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg></div>`,
		html.EscapeString("Upload blocked"),
		`<p class="detail">`+ceremonyLabel(dlpStoppedUploadLead, r)+`</p>`+
			`<ul class="detail" style="display:inline-block;text-align:left;margin:6px 0;padding-left:20px">`+items.String()+`</ul>`+
			`<p class="detail">`+ceremonyLabel(dlpStoppedUploadAdvice, r)+`</p>`,
		"", r,
	)
	writeCeremonyPage(w, status, page)
}

// finalizeObserve emits the observe-mode dlp_match (or scan-skip) at handler exit. On a blocked upload it is a
// no-op — respondBlocked already emitted the enforcing event.
func (h *edgeSWGHTTPEgressDLPHook) finalizeObserve(ctx context.Context) {
	if h == nil {
		return
	}
	if h.resourceLimited() {
		// An origin may already have sent response headers on a duplex upload.
		// The Guard still refuses undecided bytes; record the refusal even when
		// those already-sent headers can no longer be replaced by our 403.
		h.reportResourceRefusal(ctx)
		return
	}
	if h.skipReason != "" {
		// Non-scannable content in general (pictures, video, protocol bytes) is NOT logged: a record for every such
		// body is noise, and the flow itself is in the access stream. A FILE that a person sent and nobody could
		// read is recorded, once: DLP lets it through, so the record is what is left of it.
		h.recordUnread(ctx)
		return
	}
	if h.blocked() {
		if h.guard != nil && !h.refusalRecorded {
			// The destination answered first and the guard stopped the upload afterwards. The response is already
			// on its way and cannot become our refusal page, but the upload was stopped, and that is recorded.
			findings := dlpFilterFindingsToSelected(h.guard.Findings(), dlpSelectedIdentifiers(h.policy))
			counts := map[dlp.IdentifierType]int{}
			for _, f := range findings {
				counts[f.Type] = f.Count
			}
			action, _ := h.policy.Decide(counts)
			if action == "" {
				action = dlpRefusalAction(h.policy)
			}
			appendEdgeSWGHTTPEgressDLPMatch(ctx, h.config, h.dec, h.contentType, findings, string(action), h.instanceClass, h.destination, h.ruleID(), h.deviceRiskConditions, time.Now())
		}
		return
	}
	if !h.active && !h.fileHandled {
		return
	}
	var findings []dlp.Finding
	switch {
	case h.fileHandled:
		findings = h.fileFindings // already scoped to the selected identifiers in inspectFile
	case h.guard != nil:
		findings = dlpFilterFindingsToSelected(h.guard.Findings(), dlpSelectedIdentifiers(h.policy)) // sub-threshold findings in an interrupting policy are still observed
	case h.observed != nil:
		findings = dlpFilterFindingsToSelected(h.observed.finish(), dlpSelectedIdentifiers(h.policy))
	}
	if len(findings) == 0 {
		h.recordUnread(ctx)
		return
	}
	// Non-interrupting path records the DECIDED action: observe (quiet) or warn (the "would-block" ramp rung).
	// Both allow the upload; only the recorded action + severity differ, so the DLP Findings view distinguishes them.
	counts := map[dlp.IdentifierType]int{}
	for _, f := range findings {
		counts[f.Type] = f.Count
	}
	action, _ := h.policy.Decide(counts)
	if action != dlp.ActionWarn {
		action = dlp.ActionObserve // sub-threshold / observe-only findings record as observe
	}
	appendEdgeSWGHTTPEgressDLPMatch(ctx, h.config, h.dec, h.contentType, findings, string(action), h.instanceClass, h.destination, h.ruleID(), h.deviceRiskConditions, time.Now())
}

// recordUnread records a file that was let through although it could not be read, or not all of it. A refused one is
// recorded as a refusal.
func (h *edgeSWGHTTPEgressDLPHook) recordUnread(ctx context.Context) {
	if h.unread == "" || h.blocked() {
		return
	}
	metadata := map[string]any{
		"dlp_event_version":             "s2.v1",
		"dlp_metadata_scope":            "non_secret",
		"edge_http_egress_handler_path": edgeplane.EdgeSWGHTTPEgressPath,
		"dlp_action":                    "not_inspected",
		"dlp_not_inspected_reason":      h.unread,
		"request_content_type":          h.contentType,
	}
	if strings.TrimSpace(h.destination) != "" {
		metadata["dlp_destination"] = h.destination
	}
	if id := h.ruleID(); id != "" {
		metadata["dlp_rule_id"] = id
	}
	emitEdgeSWGHTTPEgressDLPEvent(ctx, h.config, h.dec, "dlp_not_inspected", "warning", metadata, time.Now())
}

// ruleID returns the id of the rule that governs this flow's DLP (for the finding's link back to policy).
func (h *edgeSWGHTTPEgressDLPHook) ruleID() string {
	if len(h.policy.Rules) > 0 {
		return string(h.policy.Rules[0].ID)
	}
	return ""
}

// dlpCountsDifferentValues marks an event whose counts are of different values. Events of 0.5.3 and before have no
// such mark: they counted every occurrence.
const dlpCountsDifferentValues = "different_values"

// appendEdgeSWGHTTPEgressDLPMatch records a dlp_match inspection event carrying only the non-secret findings
// (identifier type + count) and the enforced action. It never carries the matched value.
func appendEdgeSWGHTTPEgressDLPMatch(ctx context.Context, config edgeSWGHTTPEgressHandlerConfig, dec model.AccessDecision, contentType string, findings []dlp.Finding, action, instanceClass, destination, ruleID string, deviceRiskConditions []model.DLPDeviceRiskCondition, now time.Time) {
	types := make([]string, 0, len(findings))
	for _, f := range findings {
		types = append(types, string(f.Type))
	}
	metadata := map[string]any{
		"dlp_event_version":             "s2.v1",
		"dlp_metadata_scope":            "non_secret",
		"edge_http_egress_handler_path": edgeplane.EdgeSWGHTTPEgressPath,
		"dlp_action":                    action,
		"dlp_findings":                  findings,
		"dlp_count_basis":               dlpCountsDifferentValues,
		"dlp_identifier_types":          types,
		"request_content_type":          contentType,
	}
	// The destination host (where the data was going) — the finding's most meaningful "where".
	if strings.TrimSpace(destination) != "" {
		metadata["dlp_destination"] = destination
	}
	// The rule that caught it — so the findings view links back to policy (S3).
	if strings.TrimSpace(ruleID) != "" {
		metadata["dlp_rule_id"] = ruleID
	}
	// Instance-aware action: record which destination instance class the decision applied to (non-secret), so the
	// findings view can show "blocked to a personal account" vs "observed to the corporate tenant".
	if strings.TrimSpace(instanceClass) != "" {
		metadata["dlp_instance_class"] = instanceClass
	}
	if dlpRecordsOnly(dec) {
		metadata["dlp_company_account"] = true // known to the Edge, unlike the class above on records of old versions
	}
	// Both interrupting actions stopped the upload, so both rank above a warning that let it through.
	severity := "warning"
	if action == string(dlp.ActionBlock) || action == string(dlp.ActionAuthenticate) {
		severity = "high"
	}
	emitEdgeSWGHTTPEgressDLPEvent(ctx, config, dec, "dlp_match", severity, metadata, now)
	// DLP → device risk (S4): feed this detection (types, destination, instance class) to the aggregator with the
	// DLP Policy's COMPOSITE conditions; the device is flagged only when a condition is fully satisfied
	// (enough distinct types + concentration + burst), and existing risk-based policy then acts.
	if config.DLPDeviceRisk != nil && len(deviceRiskConditions) > 0 {
		rec := dlpDetectionRecord{tenantID: dec.TenantID, types: types, destination: destination, instanceClass: instanceClass}
		outcome := config.DLPDeviceRisk.Record(derefStringPtr(dec.DeviceID), rec, deviceRiskConditions, now)
		// A device that already has the risk, saved, is not given it again: every later upload would be recorded as a change,
		// under a destination that had nothing to do with it.
		if outcome.ConditionSeverity != "" && (!outcome.Settled || outcome.Err != nil) {
			result := "success"
			eventSeverity := "info"
			if !outcome.Applied {
				result, eventSeverity = "error", "high"
			} else if outcome.Err != nil || outcome.Persistence == "volatile" || outcome.Persistence == "saved_non_atomic" {
				result, eventSeverity = "partial", "warning"
			}
			log.Printf("dlp_device_risk device=%s condition_severity=%s applied=%t applied_severity=%s changed=%t persistence=%s result=%s",
				derefStringPtr(dec.DeviceID), outcome.ConditionSeverity, outcome.Applied, outcome.AutomaticRiskResult.Severity, outcome.Changed, outcome.Persistence, result)
			// Keep the original detection separate and recorded first. A failed risk
			// save must neither erase that finding nor count it twice in DLP Findings.
			riskMetadata := map[string]any{
				"dlp_event_version": "s2.v1", "dlp_metadata_scope": "non_secret",
				"dlp_rule_id": ruleID, "dlp_destination": destination,
				"condition_severity": outcome.ConditionSeverity, "applied": outcome.Applied,
				"applied_severity": outcome.AutomaticRiskResult.Severity, "changed": outcome.Changed,
				"persistence": outcome.Persistence, "result": result,
			}
			emitEdgeSWGHTTPEgressDLPEvent(ctx, config, dec, "dlp_device_risk", eventSeverity, riskMetadata, now)
		}
	}
}

// emitEdgeSWGHTTPEgressDLPEvent writes a DLP inspection event on the best-effort audit path (a write failure
// is logged, never surfaced to the request — observe must not affect availability of the decrypt path). The
// event is non-secret: PayloadStored=false, Masked=true, and the metadata carries only types/counts.
func emitEdgeSWGHTTPEgressDLPEvent(ctx context.Context, config edgeSWGHTTPEgressHandlerConfig, dec model.AccessDecision, findingType, severity string, metadata map[string]any, now time.Time) {
	if config.Writer == nil || config.InspectionEvents == nil {
		return
	}
	// Carry the SOURCE (who/where the upload came from) onto the finding so the operator sees not just what was
	// detected and where it was going, but WHO sent it — the corporate identity, the device, and (from the
	// decision metadata) the OS/corporate user, originating app, and unverified destination-account hint.
	if metadata != nil {
		if v := derefStringPtr(dec.SourceIP); v != "" {
			metadata["dlp_source_ip"] = v
		}
		if v := stringMetadata(dec.Metadata, "ai_app"); v != "" {
			metadata["dlp_source_app"] = v // the app on the endpoint that originated the flow (steer OPEN "a=")
		}
		if v := stringMetadata(dec.Metadata, "corporate_user"); v != "" {
			metadata["dlp_corporate_user"] = v // the OS/corporate user mapped from the NE OS user
		}
		// The person the decision is about, when it is not the flow's user: on a steered flow, the person
		// assigned to the device's OS account on the IdP screen (the one the rules naming people judged); the OS
		// account stays the event's user. AI service usage names the same person (2026-12-14).
		if person := strings.TrimSpace(derefStringPtr(dec.SubjectUserID)); person != "" && person != strings.TrimSpace(derefStringPtr(dec.UserID)) {
			metadata["dlp_person"] = person
			// And the people-directory source that lists them: two sources may list one subject for two people,
			// and the finding names the one the decision saw (0.5.2).
			if v := stringMetadata(dec.Metadata, "person_source"); v != "" {
				metadata["dlp_person_source"] = v
			}
		}
		if v := stringMetadata(dec.Metadata, "ai_email"); v != "" {
			metadata["dlp_account"] = v // visibility hint, not verified receiving-account evidence
		} else if v := stringMetadata(dec.Metadata, "ai_account"); v != "" {
			metadata["dlp_account"] = v
		}
		if stringMetadata(metadata, "dlp_account") != "" {
			metadata["dlp_account_trust"] = "unverified_request_hint"
		}
	}
	event := model.InspectionEvent{
		ID:               randomEdgeID("ie_dlp_", now),
		TenantID:         dec.TenantID,
		AccessDecisionID: stringPtr(dec.ID),
		ApplicationID:    stringPtr(dec.ApplicationID),
		SessionID:        dec.SessionID,
		UserID:           dec.UserID,   // corporate IdP identity (empty on device-only steered flows)
		DeviceID:         dec.DeviceID, // enrolled/transport device identity
		ContentType:      stringPtr("application/vnd.dsse.dlp-finding+json"),
		FindingType:      stringPtr(findingType),
		Severity:         stringPtr(severity),
		PayloadStored:    false,
		Masked:           true,
		Timestamp:        now.UTC().Format(time.RFC3339),
		Metadata:         metadata,
	}
	if err := normalizeInspectionEvent(&event, dec.TenantID, now); err != nil {
		log.Printf("dlp inspection event normalize failed (best-effort): %v", err)
		return
	}
	event = config.InspectionEvents.Upsert(event)
	if err := config.Writer.Append("inspection_events.log.jsonl", event); err != nil {
		log.Printf("dlp inspection event append failed (best-effort): %v", err)
		return
	}
	if envelope, err := domainEventOutboxEnvelopeFromInspectionEvent(event, now); err != nil {
		log.Printf("dlp inspection event outbox envelope (best-effort): %v", err)
	} else {
		appendDomainEventOutbox(ctx, config.DomainEventOutbox, envelope, now)
	}
}
