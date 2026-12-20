package main

// admin_agent_update_retry.go — the Console's "try again" for one device, from the button to the signed plan.
//
// ★★ WHY IT EXISTS (2026-12-08, sa.lab051). A version that fails three times on a device is poisoned there and
// never tried again. Three refusals caused by the lab's own observer poisoned a release that had nothing wrong
// with it, the device refused it for good, and the only way out was to publish a different version. The
// product decision the same night: an administrator can ask for one device to try a version again. It clears a version
// that FAILED; it never undoes a version the device was rolled back from (agentupdate.Journal.HonourRetry).
//
// The path, end to end:
//   - POST /admin/agent/device-updates/retry on a control plane records {version, requested_at} for the device
//     in agentrollout.RetryStore, persisted before it is acknowledged, and audited before it is applied.
//   - An enforcing Edge pulls the set (GET /admin/agent-update-retries) beside the halt.
//   - GET /steer/agent-update-plan puts it in the device's signed plan — ONLY when the device named "retry" in
//     its request (agentupdate.PlanAcceptsParam). A device built before the field refuses a plan carrying it,
//     whole, and with it a freeze; so nobody who cannot read it is sent it. And only when the plan is asked for
//     the platform and CPU type the request was bound to (agentrollout.Retry.Target).
//   - The device honours it once per request.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/agentrollout"
	"github.com/lantern-networks/dsse-core/agentupdate"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
)

// agentRetryCache is what an enforcing Edge was last told about retries. Unlike the halt, "not told" is answered
// as "no retry": a missing retry costs an administrator one more click and never moves or stops a fleet.
type agentRetryCache struct {
	mu  sync.RWMutex
	set agentrollout.RetriesByTenant
}

func (c *agentRetryCache) replace(set agentrollout.RetriesByTenant) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.set = set
}

func (c *agentRetryCache) retryFor(tenantID, device string) (agentrollout.Retry, bool) {
	if c == nil {
		return agentrollout.Retry{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	r, ok := c.set[strings.TrimSpace(tenantID)][enrolledinventory.NormalizeIdentity(device)]
	return r, ok
}

// retryForDevice is the request to put in this device's plan, asked for platform and arch: from the store on a
// control plane, from what was pulled on an enforcing Edge.
func retryForDevice(config serverConfig, tenantID, device, platform, arch string) (agentupdate.PlanRetry, bool) {
	var r agentrollout.Retry
	var ok bool
	switch {
	case config.AgentRolloutCache != nil:
		r, ok = config.AgentUpdateRetriesPulled.retryFor(tenantID, device)
	case config.AgentUpdateRetries != nil:
		r, ok = config.AgentUpdateRetries.For(tenantID, enrolledinventory.NormalizeIdentity(device))
	}
	// One place for both sources, just before the plan is signed (sixteenth review): a request older than
	// agentrollout.RetryKeepFor is not served from a control plane's store nor from an Edge's last pulled set.
	if !ok || !agentRetryStillFresh(r, time.Now()) {
		return agentupdate.PlanRetry{}, false
	}
	// ★ ONLY FOR THE TARGET IT WAS ASKED FOR (2026-12-19). The version stored is the release offered to the
	// platform and CPU type the request was bound to, and it was served to whatever this plan request names. A
	// request bound to one target is not put in a plan asked for another; one stored before targets were kept
	// names none, cannot be shown to match, and is not served either.
	if r.Target == "" || r.Target != updateTargetKey(platform, arch) {
		return agentupdate.PlanRetry{}, false
	}
	return r.Plan(), true
}

// agentRetryStillFresh reports whether r was asked for within agentrollout.RetryKeepFor of now.
func agentRetryStillFresh(r agentrollout.Retry, now time.Time) bool {
	at, err := time.Parse(time.RFC3339, r.RequestedAt)
	return err == nil && !at.Before(now.Add(-agentrollout.RetryKeepFor))
}

// agentRetrySource pulls the set from the control plane, on the halt's schedule and with its credential.
type agentRetrySource struct {
	url      string
	token    string
	interval time.Duration
	client   *http.Client
}

func (s agentRetrySource) fetch(ctx context.Context) (agentrollout.RetriesByTenant, bool, error) {
	// ★ IN PAGES, AND ALL OF THEM OR NONE (fifteenth review, R14-4). The whole deployment's requests came in one answer
	// read up to maxPublishedSetBytes, so one organization's many requests could make the answer too large to read,
	// and every other organization's new requests stopped reaching its devices. Each page is bounded; the set is
	// replaced only once every page has arrived, so a pull that fails part way keeps the last whole set.
	set := agentrollout.RetriesByTenant{}
	after := agentRetryCursor{}
	for page := 0; ; page++ {
		if page >= agentRetryMaxPages {
			return nil, false, fmt.Errorf("the retries did not end within %d pages", agentRetryMaxPages)
		}
		q := url.Values{"limit": {strconv.Itoa(agentRetryPageSize)}}
		if after.Tenant != "" || after.Device != "" {
			q.Set("after_tenant", after.Tenant)
			q.Set("after_device", after.Device)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.url, "/")+"/admin/agent-update-retries?"+q.Encode(), nil)
		if err != nil {
			return nil, false, err
		}
		req.Header.Set("Authorization", "Bearer "+s.token)
		resp, err := s.client.Do(req)
		if err != nil {
			return nil, false, err
		}
		if resp.StatusCode == http.StatusNotFound && page == 0 {
			resp.Body.Close()
			return nil, false, nil // a control plane older than retries: there are none
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, false, fmt.Errorf("control plane answered HTTP %d", resp.StatusCode)
		}
		var body struct {
			Retries json.RawMessage   `json:"retries"`
			Next    *agentRetryCursor `json:"next"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, maxPublishedSetBytes)).Decode(&body)
		resp.Body.Close()
		if err != nil {
			return nil, false, fmt.Errorf("decode the retries: %w", err)
		}
		got, err := agentrollout.DecodeRetries(body.Retries)
		if err != nil {
			return nil, false, err
		}
		for tenant, devices := range got {
			if set[tenant] == nil {
				set[tenant] = map[string]agentrollout.Retry{}
			}
			for device, r := range devices {
				set[tenant][device] = r
			}
		}
		if body.Next == nil {
			return set, true, nil
		}
		if !body.Next.after(after) {
			return nil, false, fmt.Errorf("the control plane's next page does not move forward")
		}
		after = *body.Next
	}
}

// agentRetryCursor names the last request of a page: the next page starts after it, in (organization, device) order.
type agentRetryCursor struct {
	Tenant string `json:"tenant"`
	Device string `json:"device"`
}

func (c agentRetryCursor) after(o agentRetryCursor) bool {
	return c.Tenant > o.Tenant || (c.Tenant == o.Tenant && c.Device > o.Device)
}

// agentRetryPageSize is how many requests one page carries: far inside maxPublishedSetBytes at any length a
// release's version and a device's name can have. agentRetryMaxPages bounds a pull that never ends.
const (
	agentRetryPageSize    = 1000
	agentRetryMaxPageSize = 5000
	agentRetryMaxPages    = 10000
)

// agentRetryPageBytes bounds one page's JSON well inside maxPublishedSetBytes, which is what a reader takes of one
// answer. agentRetryPageEnvelopeBytes is the answer around the requests (its schema and the next cursor).
const (
	agentRetryPageBytes         = 1 << 20
	agentRetryPageEnvelopeBytes = 1024
)

// agentRetryMaxDeviceBytes bounds the name a retry may be asked for: far above any device certificate's name, and
// small enough that one request always fits a page (sixteenth review, R14-4).
const agentRetryMaxDeviceBytes = 255

// agentRetryEntryBytes is what one request adds to a page's JSON; firstOfTenant adds the organization's key.
func agentRetryEntryBytes(tenant, device string, r agentrollout.Retry, firstOfTenant bool) int {
	d, _ := json.Marshal(device)
	v, _ := json.Marshal(r)
	n := len(d) + len(v) + 2
	if firstOfTenant {
		t, _ := json.Marshal(tenant)
		n += len(t) + 4
	}
	return n
}

// agentRetryPage is one page of set from after, in (organization, device) order, and the cursor of the next page —
// nil when this page is the last. Requests older than agentrollout.RetryKeepFor are not served.
func agentRetryPage(set agentrollout.RetriesByTenant, after agentRetryCursor, limit int, now time.Time) (agentrollout.RetriesByTenant, *agentRetryCursor) {
	tenants := make([]string, 0, len(set))
	for tenant := range set {
		tenants = append(tenants, tenant)
	}
	sort.Strings(tenants)
	out := agentrollout.RetriesByTenant{}
	n, size := 0, agentRetryPageEnvelopeBytes
	for _, tenant := range tenants {
		devices := make([]string, 0, len(set[tenant]))
		for device := range set[tenant] {
			devices = append(devices, device)
		}
		sort.Strings(devices)
		for _, device := range devices {
			at := agentRetryCursor{Tenant: tenant, Device: device}
			if !at.after(after) {
				continue
			}
			r := set[tenant][device]
			if !agentRetryStillFresh(r, now) {
				continue
			}
			// ★ BY SIZE AS WELL AS COUNT (sixteenth review, R14-4): the reader takes maxPublishedSetBytes of one
			// answer, and a page of long names could pass it before it reached the count.
			entry := agentRetryEntryBytes(tenant, device, r, out[tenant] == nil)
			if n == limit || (n > 0 && size+entry > agentRetryPageBytes) {
				last := after
				return out, &last
			}
			if out[tenant] == nil {
				out[tenant] = map[string]agentrollout.Retry{}
			}
			out[tenant][device] = r
			after = at
			n++
			size += entry
		}
	}
	return out, nil
}

func (s agentRetrySource) run(ctx context.Context, cache *agentRetryCache) {
	log.Printf("agent-update retries: pulling administrators' retries from %s every %s", s.url, s.interval)
	pull := func() {
		set, served, err := s.fetch(ctx)
		switch {
		case err != nil:
			log.Printf("agent-update retries: pull failed (keeping the last set): %v", err)
		case !served:
			cache.replace(agentrollout.RetriesByTenant{})
		default:
			cache.replace(set)
		}
	}
	pull()
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pull()
		}
	}
}

// registerAgentUpdateRetryRoutes serves the set to Edges and takes an administrator's request.
//
// offeredTo is the release this node offers one device of an organization, and the target it is offered for
// (agentUpdateOfferedToDevice). A request is bound to it: the version stored, and signed into a plan, is the
// release's own string, never the caller's (fourteenth review, R14-4 — any non-empty string was stored and signed
// into every plan of the device, so one oversized value made the plan too large for the device to accept, freezes
// included), and it is the string of the device's own platform and architecture (fifteenth review, R14-3), stored
// with that target so it is served only to a plan asked for the same one.
func registerAgentUpdateRetryRoutes(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc,
	store *agentrollout.RetryStore, pulling bool, configSourceURL string, enrolled *enrolledinventory.Ledger,
	offeredTo func(ctx context.Context, tenantID, device string, now time.Time) (agentDeviceOffer, error),
	evaluator decision.Evaluator, writer *logs.Writer, outbox adminAuditOutboxDeadReader) {
	mux.HandleFunc("GET /admin/agent-update-retries", adminEndpoint("admin.agents.read", func(w http.ResponseWriter, r *http.Request) {
		set, err := store.SnapshotChecked()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err)
			return
		}
		// Every organization only to the fleet's credential (an Edge) or a caller answered for the whole deployment
		// (adminAnsweredForEveryOrganization). Anybody else — a customer, and
		// a member of the operating organization who holds only a read role (fourteenth review, R14-2: being IN
		// the operating organization was once enough) — is answered the organization the request is scoped to.
		tenant, _ := adminAnswerScope(r)
		scoped := agentrollout.RetriesByTenant{}
		if adminAnsweredForEveryOrganization(r) {
			scoped = set
		} else if tenant = strings.TrimSpace(tenant); tenant != "" && set[tenant] != nil {
			scoped[tenant] = set[tenant]
		}
		limit := agentRetryPageSize
		if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				writeError(w, http.StatusBadRequest, fmt.Errorf("limit must be a positive number"))
				return
			}
			limit = min(n, agentRetryMaxPageSize)
		}
		after := agentRetryCursor{Tenant: r.URL.Query().Get("after_tenant"), Device: r.URL.Query().Get("after_device")}
		page, next := agentRetryPage(scoped, after, limit, time.Now().UTC())
		writeJSON(w, http.StatusOK, map[string]any{"schema_version": "admin_agent_update_retries.v1", "retries": page, "next": next})
	}))
	mux.HandleFunc("POST /admin/agent/device-updates/retry", adminEndpoint("admin.agents.write", func(w http.ResponseWriter, r *http.Request) {
		if !rolloutTenantContextMatches(w, r) {
			return
		}
		// Authored on the control plane, like every other fleet write: an Edge that pulls its config, or its
		// rollout state, from a control plane would keep a request here that no device is ever sent.
		if configWriteRejectedWhenSourced(w, configSourceURL, "an agent update retry") {
			return
		}
		if pulling {
			writeError(w, http.StatusConflict, fmt.Errorf("this edge takes its rollout state from the control plane; "+
				"ask for the retry there"))
			return
		}
		tenantID := strings.TrimSpace(adminTenantIDFromRequest(r))
		if tenantID == "" {
			writeError(w, http.StatusForbidden, fmt.Errorf("a retry is asked for a device of an organization; operate as one"))
			return
		}
		var req struct {
			DeviceID string `json:"device_id"`
			Version  string `json:"version"`
		}
		if err := decodeLimitedJSONBody(w, r, &req, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("decode the retry: %w", err))
			return
		}
		device := enrolledinventory.NormalizeIdentity(req.DeviceID)
		version := strings.TrimSpace(req.Version)
		if device == "" || version == "" {
			writeError(w, http.StatusBadRequest, fmt.Errorf("a retry names a device and a version"))
			return
		}
		if len(device) > agentRetryMaxDeviceBytes {
			writeError(w, http.StatusBadRequest, fmt.Errorf("a device name of more than %d bytes is not one a retry is asked for", agentRetryMaxDeviceBytes))
			return
		}
		// A device of another organization is not found, rather than retried: the same guard every mutation of an
		// enrolled identity has (enrolledinventory.Ledger.EntryFor).
		if entry, ok := enrolled.EntryFor(device); !ok || strings.TrimSpace(entry.TenantID) != tenantID {
			writeError(w, http.StatusNotFound, fmt.Errorf("no enrolled device %q in this organization", req.DeviceID))
			return
		}
		now := time.Now().UTC()
		// ★ THE RELEASE OFFERED TO THIS DEVICE, NOT TO THE ORGANIZATION (fifteenth review, R14-3). This took the first
		// release of any platform of the organization that compared equal to the one asked for. The comparison ignores
		// build identifiers, which differ per platform, so a Windows device's retry was stored in the macOS build's
		// words as often as not, and the device kept refusing its own build.
		var offer agentDeviceOffer
		if offeredTo != nil {
			var err error
			if offer, err = offeredTo(r.Context(), tenantID, device, now); err != nil {
				writeError(w, http.StatusServiceUnavailable, fmt.Errorf("the release offered to this device cannot be read now: %w", err))
				return
			}
		}
		// ★ NOT FOR A CPU TYPE THIS NODE GUESSED (2026-12-19). A device that never reported its CPU type is placed
		// on agentDeviceArch's guess (arm64 for a Mac, amd64 for Windows), which is wrong for an Intel Mac or a
		// Windows-on-Arm device: the retry was bound to another machine's build and the administrator told it was
		// asked for. Refused instead, with a code the Console words.
		if offeredTo != nil && !offer.CPUReported {
			writeJSON(w, http.StatusConflict, map[string]string{"code": agentRetryCPUTypeNotReportedCode,
				"error": fmt.Sprintf("%q has not reported its CPU type, so the release offered to it is not known "+
					"here; ask again once it has reported an update", req.DeviceID)})
			return
		}
		release := strings.TrimSpace(offer.Version)
		if release == "" {
			writeError(w, http.StatusConflict, fmt.Errorf("this deployment offers %q no release it can name: its platform and "+
				"architecture are not known here, or nothing is published for them", req.DeviceID))
			return
		}
		if !agentupdate.SameVersion(release, version) {
			writeError(w, http.StatusConflict, fmt.Errorf("%q is not the release this deployment offers this device; "+
				"a retry is asked for the release being offered", req.Version))
			return
		}
		version = release
		// Two events, one request: each has its own id — the shared audit queue keeps one record per id, so a result
		// that reused the attempt's id was dropped there and the central log said only "attempted" (fourteenth
		// review, R14-5) — and the request id that ties them together.
		requestID := randomEdgeID("retry_", now)
		record := agentUpdateRetryAuditLog(tenantID, device, version, evaluator, sourceIPFromRequest(r), now)
		record.ActorUserID = auditActorPrincipal(r)
		record.Metadata["request_id"] = requestID
		attempted := record
		attempted.ID = randomEdgeID("audit_", now)
		attempted.Metadata = map[string]any{"version": version, "request_id": requestID}
		attempted.EventType = "agent_update_retry_attempted"
		attemptedResult := "attempted"
		attempted.Result = &attemptedResult
		if err := appendAdminAudit(r.Context(), writer, outbox, attempted, now); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		retry, err := store.Request(r.Context(), tenantID, device, version, offer.Target, now)
		if err != nil {
			failed, why := "failure", err.Error()
			record.Result, record.Reason = &failed, &why
			_ = appendAdminAudit(r.Context(), writer, outbox, record, now)
			writeError(w, http.StatusServiceUnavailable, err)
			return
		}
		if err := appendAdminAudit(r.Context(), writer, outbox, record, now); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"schema_version": "admin_agent_update_retry.v1",
			"tenant_id": tenantID, "device_id": device, "retry": retry})
	}))
}

// agentRetryCPUTypeNotReportedCode is the refusal of a retry for a device that has not reported its CPU type.
const agentRetryCPUTypeNotReportedCode = "cpu_type_not_reported"

func agentUpdateRetryAuditLog(tenantID, device, version string, evaluator decision.Evaluator, sourceIP string, now time.Time) model.AuditLog {
	action, result, targetType := "agent_update_retry", "success", "device"
	reason := fmt.Sprintf("An administrator asked %s to try %s again.", device, version)
	return model.AuditLog{
		ID:             randomEdgeID("audit_", now),
		TenantID:       tenantID,
		EventType:      "agent_update_retry_requested",
		TargetType:     &targetType,
		TargetID:       &device,
		Action:         &action,
		Result:         &result,
		Reason:         &reason,
		PolicyBundleID: &evaluator.PolicyBundle.ID,
		EdgeRegionID:   &evaluator.EdgeRegionID,
		EdgeClusterID:  &evaluator.EdgeClusterID,
		SourceIP:       &sourceIP,
		Timestamp:      now.Format(time.RFC3339),
		Metadata:       map[string]any{"version": version},
	}
}
