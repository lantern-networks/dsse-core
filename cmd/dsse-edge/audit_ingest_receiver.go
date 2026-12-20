package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"sync"

	agenttelemetry "github.com/lantern-networks/dsse-core/agenttelemetry"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// Audit-ingest receiver (control plane side): receives audit/event records SHIPPED by enforcement Edges
// (the best-effort shipper in audit_ship.go) and appends them to the control plane's own log streams — which
// the postgres hot-store mirror persists to Postgres. This closes the decoupling loop: Edge emits + ships →
// control plane receives + persists (Postgres) → Console queries it. Bearer-authenticated; only the known
// audit/access streams are accepted. Registered only when a receiver token is configured (control plane).
// warnAuditIngestUnverifiedOnce says, exactly once, that the tenant binding cannot be enforced here. Once
// because this is a per-record path and a line per record would be its own outage.
var auditIngestUnverifiedWarned sync.Once

func warnAuditIngestUnverifiedOnce() {
	auditIngestUnverifiedWarned.Do(func() {
		log.Printf("★ audit-ingest: shipments arrive with NO verified client certificate, so the tenant on each " +
			"record cannot be checked against the edge that sent it. The shared bearer is then the only control: " +
			"anything holding it can write any tenant's audit history and fleet numbers. Terminate this endpoint " +
			"with client certificates (the operator-TLS anchors) to close it")
	})
}

func registerAuditIngestReceiver(mux *http.ServeMux, writer *logs.Writer, token string,
	agentTelemetry agenttelemetry.RuntimeStore, observedExclusions observedExclusionStoreAPI,
	tenantCARegistry *tenantca.TenantCARegistry, devMode bool, reports observationReportSink) {
	token = strings.TrimSpace(token)
	if token == "" || writer == nil {
		return
	}
	allowed := auditIngestAllowedStreams()
	// ingest files one shipped record: the checks, then the stores. It answers with the status the record
	// earns, so the single-record route and the batch route refuse and accept on the same terms.
	// heard is told the OS a device reported to the Edge that shipped its state, where that Edge may say it.
	ingest := func(ctx context.Context, shipper auditIngestShipper, verified bool, stream string, body []byte,
		heard func(enrolledinventory.OSReport)) (int, error) {
		if !allowed[stream] {
			return http.StatusBadRequest, fmt.Errorf("audit-ingest: unknown stream %q", stream)
		}
		var probe any
		if json.Unmarshal(body, &probe) != nil {
			return http.StatusBadRequest, fmt.Errorf("audit-ingest: body is not valid JSON")
		}
		if verified {
			// ★ AN EMPTY TENANT WAS A WAY PAST THE CHECK (2026-08-12, twelfth review). The comparison was
			// skipped when the record claimed no tenant, and nothing required the body to be an object at all —
			// so an Edge holding a valid certificate could write arbitrary tenant-less JSON into the `_system`
			// partition, which is the one place a record belongs to nobody and everybody reads.
			//
			// A verified shipment must name a tenant, and it must be the one its certificate proves.
			want, err := auditIngestCanonicalTenant(body)
			if err != nil {
				return http.StatusBadRequest, fmt.Errorf("audit-ingest: a shipped record must be a JSON "+
					"object with one unambiguous tenant_id: %w", err)
			}
			if want == "" {
				return http.StatusForbidden, fmt.Errorf("audit-ingest: this record names no tenant, and a " +
					"shipment from an identified edge cannot be filed under none")
			}
			if !edgeMayShipForTenant(shipper, want) {
				return http.StatusForbidden, fmt.Errorf("audit-ingest: %s is not authorised to ship "+
					"records for tenant %q. A control plane serving several tenants needs an edge→tenants map "+
					"(-audit-ingest-authority); with none, an edge may ship only for the tenant its certificate "+
					"was issued by", shipper, want)
			}
		}
		// An Edge's observations are held here, not by the Edge (observation_report.go). The store is the
		// durable copy, so a report is acknowledged only once it has committed, and it is not also written to
		// this node's logs.
		if isObservationReportStream(stream) {
			status, rerr := applyObservationReport(captureCPWriteLease(ctx), reports, stream, shipper.Identity, body)
			if rerr != nil {
				return status, rerr
			}
			return status, nil
		}
		// Append the original record verbatim (RawMessage re-encodes as-is) -> local jsonl + postgres mirror.
		if err := writer.Append(stream, json.RawMessage(body)); err != nil {
			return http.StatusInternalServerError, fmt.Errorf("audit-ingest: persist: %w", err)
		}
		// ★ THE FLEET'S UPDATE PICTURE IS BUILT HERE, ONE EVENT AT A TIME (2026-08-12, and this is the SECOND
		// attempt — the first one read it back out of the hot store on every Console load).
		//
		// A device reports to its EDGE, so the Edge's in-process telemetry knows and the control plane's does
		// not: `GET /admin/agent-rollout` answered total=1 on the Edge and total=0 on the CP, which is the
		// number an operator actually sees. The records themselves DO arrive here — that is what this handler
		// is — so the fix belongs at arrival.
		//
		// The first fix queried the hot store when the summary was asked for. Measured in the lab: an
		// unwindowed scan with a JSON filter took ClickHouse from idle to 340% CPU, made its own INGEST time
		// out, and then the control plane would not start because its hot-store health check timed out. Asking
		// what the fleet had installed took down the store the answer comes from. Recording on arrival is O(1)
		// per event and leaves the summary the cheap in-memory read it already was.
		recordShippedAgentUpdate(ctx, agentTelemetry, stream, body)
		// A device's own report of what it is applying, folded into THIS node's observed-exclusion store — on
		// the control plane, that is the deployment's durable copy. See observed_exclusion_ship.go.
		if err := recordShippedObservedExclusion(observedExclusions, stream, body); err != nil {
			log.Printf("audit-ingest: observed report not committed: %v", err)
			return http.StatusServiceUnavailable, fmt.Errorf("observed report persistence unavailable")
		}
		// Which certificate a device is presenting, as an Edge saw it. The device-CA withdrawal gate reads this,
		// and a control plane observes no handshakes of its own — see device_certificate_fact_ship.go.
		recordShippedDeviceCertificateFact(stream, body)
		recordShippedRefusedDevice(stream, body)
		// ★ AND THE FLEET'S DEVICE PICTURE, for the same reason one comment up (2026-08-14). The fleet view used
		// to replay 48 hours of these rows per Console load; a steering device now re-ships once a minute, which
		// took that query to 10.7 seconds and pushed quiet devices out of a 2000-row cap. Folding here is O(1)
		// per event and bounded by the number of devices rather than by how much they steer.
		if row, ok := recordShippedDeviceState(fleetDeviceProjectionStore, stream, body); ok && heard != nil {
			// What an Edge heard a device report is the OS its groups are chosen by
			// (an_os_a_device_reports_reaches_its_groups.go) — when the Edge is one the operator named for the
			// device's organization. The record itself is filed above as before, whoever of those that may ship
			// sent it.
			//
			// ★ AN EDGE WAS ANY CERTIFICATE OF THE ORGANIZATION (review R8-5 of 0.5.2). Without the map, a record is
			// accepted from any certificate an organization's CA issued and the shared bearer — a device's own among
			// them, which then set the OS of any other device of its organization, and so the deny or the allow it
			// was in. Which Edges speak for an organization is the map's to say (anEdgeOfTheOperatorFrom).
			if report, ok := osReportShipped(row); ok && verified && auditIngestAuthorityMap != nil &&
				edgeMayShipForTenant(shipper, report.TenantID) {
				heard(report)
			}
		}
		return http.StatusAccepted, nil
	}
	// admit is who may ship at all: the shared bearer, and an Edge this deployment can identify.
	admit := func(w http.ResponseWriter, r *http.Request) (auditIngestShipper, bool, bool) {
		if !auditIngestBearerValid(r, token) {
			writeError(w, http.StatusUnauthorized, fmt.Errorf("audit-ingest: unauthorized"))
			return auditIngestShipper{}, false, false
		}
		// ★ WHICH EDGE IS THIS, AND MAY IT SPEAK FOR THAT TENANT (2026-08-12, ninth review). The bearer is
		// shared by every Edge in the deployment and nothing checked the tenant on the record — so one
		// compromised Edge, or the token alone, could forge audit history, ClickHouse rows and (since the fleet
		// view is now fed from here) the numbers an operator makes rollout decisions from.
		//
		// The shipper reaches this over the operator-TLS anchors, so the sending Edge presents a certificate:
		// its tenant is derived from WHICH registered Tenant CA that certificate chains to, exactly as the data
		// plane does it, and a record naming a different tenant is refused. Where no certificate is presented
		// (the lab's plaintext listener) the check cannot run and says so once, rather than pretending.
		// ★ FAIL CLOSED, NOT WARN (2026-08-12, tenth review). Continuing on "cannot verify" meant the binding
		// never engaged on the real path — the shipper presented no certificate at all — so the shared bearer
		// was the only control while the code read as if it were not. A check that always takes its lenient
		// branch is worse than no check.
		//
		// devMode still passes, because the lab's plaintext listener presents nothing and requiring a
		// certificate there would mean the lab cannot exercise this path. Everywhere else a shipment that
		// cannot be attributed to an Edge is refused, and the refusal names what to configure.
		shipper, verified := auditIngestShipperFrom(r, tenantCARegistry)
		if !verified && !devMode {
			warnAuditIngestUnverifiedOnce()
			writeError(w, http.StatusUnauthorized, fmt.Errorf("audit-ingest: this shipment carries no verified "+
				"client certificate, so the tenant on its records cannot be bound to the edge that sent them. "+
				"Configure -audit-ingest-client-cert/-key on the edge and terminate this endpoint with the "+
				"operator-TLS anchors"))
			return auditIngestShipper{}, false, false
		}
		return shipper, verified, true
	}
	mux.HandleFunc("POST /audit-ingest", func(w http.ResponseWriter, r *http.Request) {
		shipper, verified, ok := admit(w, r)
		if !ok {
			return
		}
		stream := strings.TrimSpace(r.Header.Get("x-audit-stream"))
		body, err := io.ReadAll(io.LimitReader(r.Body, maxEdgeRuntimeJSONBodyBytes))
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("audit-ingest: read body: %w", err))
			return
		}
		var heard []enrolledinventory.OSReport
		status, err := ingest(r.Context(), shipper, verified, stream, body, func(o enrolledinventory.OSReport) { heard = append(heard, o) })
		if err != nil {
			writeError(w, status, err)
			return
		}
		reports.devices.osReported(heard...)
		w.WriteHeader(status)
	})
	// The same records, many to a request. An Edge that produces records faster than one request per record
	// can carry them — a few hundred a second — fell behind for as long as the load lasted; the limit was the
	// round trip, not the stores. Each record is checked and filed exactly as the route above does it and is
	// answered on its own, so one refused record neither hides behind nor condemns its neighbours.
	mux.HandleFunc("POST /audit-ingest/batch", func(w http.ResponseWriter, r *http.Request) {
		shipper, verified, ok := admit(w, r)
		if !ok {
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxAuditIngestBatchBytes+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("audit-ingest: read body: %w", err))
			return
		}
		if len(raw) > maxAuditIngestBatchBytes {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("audit-ingest: a batch may be at most %d bytes", maxAuditIngestBatchBytes))
			return
		}
		var batch auditIngestBatch
		if err := json.Unmarshal(raw, &batch); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("audit-ingest: the batch is not valid JSON: %w", err))
			return
		}
		answer := auditIngestBatchAnswer{Results: make([]auditIngestBatchResult, len(batch.Records))}
		// The OS the devices of the batch reported is kept once for all of them, and each organization's rules are
		// compiled once, before the batch is answered (review R8-6 of 0.5.2).
		var heard []enrolledinventory.OSReport
		hear := func(o enrolledinventory.OSReport) { heard = append(heard, o) }
		for i, record := range batch.Records {
			status, ierr := http.StatusBadRequest, fmt.Errorf("audit-ingest: a record may be at most %d bytes", maxEdgeRuntimeJSONBodyBytes)
			if len(record.Record) <= maxEdgeRuntimeJSONBodyBytes {
				status, ierr = ingest(r.Context(), shipper, verified, strings.TrimSpace(record.Stream), record.Record, hear)
			}
			answer.Results[i].Status = status
			if ierr != nil {
				answer.Results[i].Error = ierr.Error()
			}
		}
		reports.devices.osReported(heard...)
		writeJSON(w, http.StatusOK, answer)
	})
}

// auditIngestBatchPath is the many-records route beside /audit-ingest, as registered above.
const auditIngestBatchPath = "/audit-ingest/batch"

// maxAuditIngestBatchBytes bounds what the receiver holds in memory for one request. It is a property of the
// message, not a quota on throughput: a sender with more to ship sends another batch.
const maxAuditIngestBatchBytes = 4 << 20

type auditIngestBatchRecord struct {
	Stream string          `json:"stream"`
	Record json.RawMessage `json:"record"`
}

type auditIngestBatch struct {
	Records []auditIngestBatchRecord `json:"records"`
}

// auditIngestBatchResult is one record's answer: the status the single-record route would have given it.
type auditIngestBatchResult struct {
	Status int    `json:"status"`
	Error  string `json:"error,omitempty"`
}

type auditIngestBatchAnswer struct {
	Results []auditIngestBatchResult `json:"results"`
}

// auditIngestCanonicalTenant checks the bytes that will be persisted, not a
// differently decoded copy. Go's struct JSON decoder accepts case-insensitive
// field aliases while a map lookup does not: tenant_id=Acme followed by
// TENANT_ID=other previously passed the map-based certificate check but was
// filed under other by logs.Writer's struct decoder. Duplicate top-level keys
// are rejected as well so downstream readers cannot disagree about a record.
func auditIngestCanonicalTenant(body []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return "", fmt.Errorf("record is not an object")
	}
	seen := make(map[string]struct{})
	var tenantID string
	for decoder.More() {
		keyValue, err := decoder.Token()
		if err != nil {
			return "", err
		}
		key, ok := keyValue.(string)
		if !ok {
			return "", fmt.Errorf("record field name is invalid")
		}
		if _, duplicate := seen[key]; duplicate {
			return "", fmt.Errorf("duplicate record field")
		}
		seen[key] = struct{}{}
		if strings.EqualFold(key, "tenant_id") && key != "tenant_id" {
			return "", fmt.Errorf("ambiguous tenant_id field")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return "", err
		}
		if key == "tenant_id" && json.Unmarshal(raw, &tenantID) != nil {
			return "", fmt.Errorf("tenant_id must be a string")
		}
	}
	if _, err := decoder.Token(); err != nil {
		return "", err
	}
	return strings.TrimSpace(tenantID), nil
}

// recordShippedAgentUpdate folds an update outcome shipped by an Edge into THIS process's fleet view.
//
// Best-effort and silent on anything that is not one: the ingest path carries every audit record in the
// deployment, and a control plane that refused a shipment because one record did not parse would lose the
// whole batch to protect a summary.
func recordShippedAgentUpdate(ctx context.Context, agentTelemetry agenttelemetry.RuntimeStore, stream string,
	body []byte) {
	if agentTelemetry == nil || stream != "audit.log.jsonl" {
		return
	}
	// ★ THE FIELD NAMES ARE THE BUILDER'S, NOT THE ONES I ASSUMED (2026-08-12, ninth review). This read
	// metadata.event_id and metadata.device_id; agentUpdateAuditLog writes metadata.agent_update_event_id and
	// puts the device in the TOP-LEVEL target_id. So in production every shipped outcome arrived with no id and
	// no device: Postgres rejected the row for a missing device while the receiver answered 202, and the memory
	// backend stored it with no id, so every re-ship counted again.
	//
	// It passed its test because the test hand-wrote the JSON it then asserted on — the same mistake the Swift
	// tests were corrected for this morning, repeated here in Go a few hours later. The test now builds the
	// record with agentUpdateAuditLog itself, so a change to the builder breaks the reader.
	var record struct {
		EventType string         `json:"event_type"`
		TenantID  string         `json:"tenant_id"`
		TargetID  string         `json:"target_id"`
		Timestamp string         `json:"timestamp"`
		Metadata  map[string]any `json:"metadata"`
	}
	if json.Unmarshal(body, &record) != nil || record.EventType != "agent_update_event_recorded" {
		return
	}
	// THE shared decoder — the same one startup hydration uses, so a record replayed after a restart decodes
	// identically to the live copy. Two decoders for one format is how the two disagreed.
	event := agentUpdateEventFromAuditMetadata(stringValue(record.Metadata["agent_update_event_id"]),
		record.TenantID, record.TargetID, record.Metadata)
	if event.Timestamp == "" {
		event.Timestamp = record.Timestamp
	}
	if event.ID == "" || event.DeviceID == "" {
		// Without both, the store cannot de-duplicate a replay and Postgres will not accept the row at all.
		// Refusing here is honest: the audit record IS stored, and the summary under-counts by one rather than
		// silently double-counting on every re-ship.
		log.Printf("audit-ingest: a shipped agent update carried no %s — it is stored as audit and NOT counted "+
			"in the fleet view", map[bool]string{true: "event id", false: "device"}[event.ID == ""])
		return
	}
	if err := agentTelemetry.RecordUpdate(ctx, event); err != nil {
		log.Printf("audit-ingest: an update outcome shipped for device %s could not be recorded in the fleet "+
			"view (%v) — the audit record IS stored; the summary will under-count", event.DeviceID, err)
	}
}

func auditIngestBearerValid(r *http.Request, token string) bool {
	auth := strings.TrimSpace(r.Header.Get("authorization"))
	if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return false
	}
	presented := strings.TrimSpace(auth[len("Bearer "):])
	return presented != "" && subtle.ConstantTimeCompare([]byte(presented), []byte(token)) == 1
}

// recordShippedDeviceState folds a shipped device_state row into this process's fleet projection.
//
// Best-effort and silent on anything that is not one, exactly like recordShippedAgentUpdate above: this path
// carries every audit record in the deployment, and a control plane that refused a shipment because one record
// did not parse would lose the whole batch to protect a summary.
func recordShippedDeviceState(p *fleetDeviceProjection, stream string, body []byte) (map[string]any, bool) {
	if p == nil || stream != "device_state.log.jsonl" {
		return nil, false
	}
	var row map[string]any
	if json.Unmarshal(body, &row) != nil {
		return nil, false
	}
	p.Fold(row)
	return row, true
}

// auditIngestAllowedStreams is what the receiver accepts: everything the shipper sends by default, and the
// observation reports. Derived from the shipper's own list so the two cannot drift apart.
func auditIngestAllowedStreams() map[string]bool {
	allowed := map[string]bool{}
	for _, s := range defaultAuditShipStreams {
		allowed[s] = true
	}
	for _, s := range observationReportStreams {
		allowed[s] = true
	}
	return allowed
}
