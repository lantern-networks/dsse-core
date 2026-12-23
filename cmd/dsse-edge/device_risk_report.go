package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/revocation"
	"github.com/lantern-networks/dsse-core/tenantca"
)

// A device risk an Edge raises from DLP detections is told to the control plane, which holds it, shows it, sends it
// to every Edge, and is where an administrator clears it. This Edge keeps enforcing what it raised until a set it
// asked for AFTERWARDS says what the control plane holds: a set asked for earlier, or the one held here, cannot say
// anything about a later detection. What this Edge knew of the control plane's set never decides that a detection
// needs no report, only that the next set may show it needs none.

const deviceRiskReportPath = "/device-risk-reports"

// deviceRiskReportGivesUpAfter bounds the retries for a device the control plane says it does not have. A device
// that has just enrolled may be reported before its enrolment is; one that was deleted never will be known.
const deviceRiskReportGivesUpAfter = 24 * time.Hour

// deviceRiskReport names the detection, not only the device: ReportID so that a repeat is not a new detection, and
// the organization and registration it was made under, since a device's name can come to be another device's.
type deviceRiskReport struct {
	ReportID     string `json:"report_id"`
	TenantID     string `json:"tenant_id"`
	Registration string `json:"registration,omitempty"`
	DeviceID     string `json:"device_id"`
	Severity     string `json:"severity"`
}

// detectedDeviceRisk is what one report tells. Detections made before it is sent are told together; once sent, it
// says the same thing under the same identifier until it is answered.
type detectedDeviceRisk struct {
	ReportID     string    `json:"report_id"`
	TenantID     string    `json:"tenant_id"`
	Registration string    `json:"registration,omitempty"`
	Severity     string    `json:"severity"`
	RaisedAt     time.Time `json:"raised_at"`

	// The last set asked for when the first and the last of its detections were made. A set asked for after the
	// first that lacks the risk calls for the report; only one asked for after the last can make it needless.
	first, last uint64
}

// raisedDeviceRisk is what this Edge enforces on one device beyond the control plane's set.
type raisedDeviceRisk struct {
	Sent *detectedDeviceRisk `json:"sent,omitempty"` // sent, its answer not known: the control plane may have it
	Next *detectedDeviceRisk `json:"next,omitempty"` // not sent yet

	due        bool   // Next is to be sent, not only to be compared with the next set
	taken      string // a severity the control plane took, enforced until a set asked for after takenSince
	takenSince uint64
}

// held is the severity enforced here whatever the control plane's set says.
func (r *raisedDeviceRisk) held() string {
	held := r.taken
	for _, d := range []*detectedDeviceRisk{r.Sent, r.Next} {
		if d != nil {
			held = moreSevereRisk(d.Severity, held)
		}
	}
	return held
}

// deviceRiskReporter holds what this Edge raised until the control plane is seen to have it.
//
// restart-durability: edge_durable — the pending reports are saved to device_risk_cp_outbox.json beside the other
// report outboxes and restored at startup; once taken, the control plane holds the risk.
// populated-by: side_effect — a DLP policy's device-risk condition met on this Edge; empty when none has been.
type deviceRiskReporter struct {
	url      string
	client   *http.Client
	overlay  *revocation.HighRiskOverlay
	outbox   blobstore.Persister // nil keeps the reports in memory only
	enrolled func(device string) (enrolledinventory.Entry, bool)
	logf     func(string, ...interface{})
	wake     chan struct{}

	mu        sync.Mutex
	pending   map[string]*raisedDeviceRisk
	authority map[string]string // the control plane's set as last applied here
	asks      uint64            // sets asked for so far
	changed   bool              // a hold was let go since the marks were last put together
}

// newDeviceRiskReporter restores what was raised and not yet taken before a restart, and enforces it again.
func newDeviceRiskReporter(url string, client *http.Client, overlay *revocation.HighRiskOverlay, outbox blobstore.Persister,
	enrolled func(string) (enrolledinventory.Entry, bool), logf func(string, ...interface{})) (*deviceRiskReporter, error) {
	p := &deviceRiskReporter{url: url, client: client, overlay: overlay, outbox: outbox, enrolled: enrolled, logf: logf,
		wake: make(chan struct{}, 1), pending: map[string]*raisedDeviceRisk{}}
	if outbox == nil {
		return p, nil
	}
	raw, err := outbox.Load()
	if err != nil {
		return nil, err
	}
	if raw != nil {
		if err := json.Unmarshal(raw, &p.pending); err != nil {
			return nil, err
		}
		if p.pending == nil {
			p.pending = map[string]*raisedDeviceRisk{}
		}
	}
	for id, raised := range p.pending {
		if raised == nil || (raised.Sent == nil && raised.Next == nil) {
			return nil, fmt.Errorf("the saved report for device %q is empty", id)
		}
		for _, d := range []*detectedDeviceRisk{raised.Sent, raised.Next} {
			if d != nil && (d.ReportID == "" || d.TenantID == "") {
				return nil, fmt.Errorf("the saved report for device %q does not say whose it is", id)
			}
		}
		if result, err := overlay.RaiseDeviceRisk(id, raised.held()); !result.Applied {
			return nil, err
		}
	}
	return p, nil
}

// saveLocked saves what a restart would have to report. What was taken is the control plane's.
func (p *deviceRiskReporter) saveLocked() {
	if p.outbox == nil {
		return
	}
	untaken := map[string]*raisedDeviceRisk{}
	for id, raised := range p.pending {
		if raised.Sent != nil || raised.Next != nil {
			untaken[id] = raised
		}
	}
	raw, err := json.Marshal(untaken)
	if err == nil {
		err = p.outbox.Save(raw)
	}
	if err != nil {
		p.logf("device_risk_report_outbox_unsaved: %v — kept in memory", err)
	}
}

func (p *deviceRiskReporter) wakeUp() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func moreSevereRisk(a, b string) string {
	if revocation.CoversRisk(a, b) {
		return a
	}
	return b
}

// sameDeviceRegistration is false only when both are named and differ: an Edge learns the name of a registration
// it made itself from the control plane, a moment later.
func sameDeviceRegistration(a, b string) bool { return a == "" || b == "" || a == b }

// RaiseDetectedRisk records the report before the mark is made, so that no pulled set can fall between the two.
func (p *deviceRiskReporter) RaiseDetectedRisk(owner dlpRiskOwner, registration, severity string) (revocation.AutomaticRiskResult, error) {
	id := revocation.NormalizeDeviceID(owner.device)
	severity = strings.ToLower(strings.TrimSpace(severity))
	p.mu.Lock()
	defer p.mu.Unlock()
	if id != "" && revocation.CoversRisk(severity, "medium") {
		p.recordLocked(id, owner.tenant, registration, severity)
	}
	return p.overlay.RaiseDeviceRisk(id, severity)
}

func (p *deviceRiskReporter) recordLocked(id, tenant, registration, severity string) {
	cur := p.pending[id]
	if cur != nil && cur.isAnothers(tenant, registration) {
		cur = nil // another device's, which had this name
	}
	if cur == nil {
		cur = &raisedDeviceRisk{}
		p.pending[id] = cur
	}
	changed := false
	if cur.Next == nil {
		now := time.Now().UTC()
		cur.Next = &detectedDeviceRisk{ReportID: randomEdgeID("device_risk_report_", now), TenantID: tenant, Severity: severity, RaisedAt: now, first: p.asks}
		cur.due, changed = false, true
	}
	next := cur.Next
	next.last = p.asks
	if !revocation.CoversRisk(next.Severity, severity) {
		next.Severity, changed = severity, true
	}
	if next.Registration == "" && registration != "" {
		next.Registration, changed = registration, true
	}
	if changed {
		p.saveLocked()
	}
	// What the control plane is known to hold may have been cleared meanwhile; the next set says.
	if !cur.due && !revocation.CoversRisk(moreSevereRisk(p.authority[id], cur.taken), next.Severity) {
		cur.due = true
		p.wakeUp()
	}
}

// Unreported is what the control plane has not been seen to hold, by device.
func (p *deviceRiskReporter) Unreported() map[string]string {
	out := map[string]string{}
	if p == nil {
		return out
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, raised := range p.pending {
		untaken := raisedDeviceRisk{Sent: raised.Sent, Next: raised.Next}
		if severity := untaken.held(); severity != "" {
			out[id] = severity
		}
	}
	return out
}

// asking numbers a set about to be asked for. The answer is given back with the number.
func (p *deviceRiskReporter) asking() uint64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asks++
	return p.asks
}

// applyAuthority puts the control plane's set, asked for as the ask-th, in force with what it cannot speak for.
func (p *deviceRiskReporter) applyAuthority(overlay *revocation.HighRiskOverlay, devices map[string]string, ask uint64) {
	if p == nil {
		overlay.ReplaceSyncedKeeping(devices, nil)
		return
	}
	// Under the same lock as a raise: one made while the set is applied is either in the set below or marked after it.
	p.mu.Lock()
	defer p.mu.Unlock()
	p.authority = make(map[string]string, len(devices))
	for id, severity := range devices {
		id = revocation.NormalizeDeviceID(id)
		p.authority[id] = moreSevereRisk(p.authority[id], severity)
	}
	p.confirmLocked(ask)
	p.enforceLocked(overlay)
}

// authorityUnchanged is applyAuthority for an answer that is the set already in force.
func (p *deviceRiskReporter) authorityUnchanged(overlay *revocation.HighRiskOverlay, ask uint64) {
	if p == nil || overlay == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.confirmLocked(ask)
	if p.changed {
		p.enforceLocked(overlay)
	}
}

func (p *deviceRiskReporter) enforceLocked(overlay *revocation.HighRiskOverlay) {
	keep := make(map[string]string, len(p.pending))
	for id, raised := range p.pending {
		keep[id] = raised.held()
	}
	overlay.ReplaceSyncedKeeping(p.authority, keep)
	p.changed = false
}

// confirmLocked settles what p.authority, asked for as the ask-th, answers.
func (p *deviceRiskReporter) confirmLocked(ask uint64) {
	save := false
	for id, raised := range p.pending {
		before, held := *raised, p.authority[id]
		if p.isAnothersLocked(id, raised) {
			p.logf("device_risk_report_dropped device=%q: the device it was raised on is no longer enrolled", id)
			*raised = raisedDeviceRisk{}
		}
		if raised.taken != "" && ask > raised.takenSince {
			raised.taken = ""
		}
		if raised.Sent != nil && ask > raised.Sent.last && revocation.CoversRisk(held, raised.Sent.Severity) {
			raised.Sent = nil
		}
		if next := raised.Next; next != nil && ask > next.first {
			if !revocation.CoversRisk(held, next.Severity) {
				raised.due = true
				p.wakeUp()
			} else if ask > next.last {
				raised.Next, raised.due = nil, false
			}
		}
		save = save || raised.Sent != before.Sent || raised.Next != before.Next
		p.changed = p.changed || raised.held() != before.held()
		if raised.held() == "" {
			delete(p.pending, id)
		}
	}
	if save {
		p.saveLocked()
	}
}

func (r *raisedDeviceRisk) isAnothers(tenant, registration string) bool {
	for _, d := range []*detectedDeviceRisk{r.Sent, r.Next} {
		if d != nil && (d.TenantID != tenant || !sameDeviceRegistration(d.Registration, registration)) {
			return true
		}
	}
	return false
}

// isAnothersLocked reports whether the name is now another registration's, or nobody's. A device this Edge has not
// been told of is neither.
func (p *deviceRiskReporter) isAnothersLocked(id string, raised *raisedDeviceRisk) bool {
	if p.enrolled == nil {
		return false
	}
	entry, ok := p.enrolled(id)
	return ok && (strings.TrimSpace(entry.RemovedAt) != "" || raised.isAnothers(strings.TrimSpace(entry.TenantID), entry.Registration))
}

func (p *deviceRiskReporter) reportOnce(ctx context.Context) {
	p.mu.Lock()
	ids := make([]string, 0, len(p.pending))
	for id := range p.pending {
		ids = append(ids, id)
	}
	p.mu.Unlock()
	for _, id := range ids {
		// What was sent is answered first; then what was detected since is sent as its own report.
		for {
			report, ok := p.toSend(id)
			if !ok {
				break
			}
			known, err := p.send(ctx, id, report)
			if err != nil {
				p.logf("device_risk_report_unconfirmed device=%q: %v", id, err)
				break
			}
			if known {
				p.logf("device_risk_reported device=%q severity=%s", id, report.Severity)
			} else if time.Since(report.RaisedAt) > deviceRiskReportGivesUpAfter {
				p.logf("device_risk_report_dropped device=%q: the control plane has no such device", id)
			} else {
				break
			}
			p.settle(id, report.ReportID, known)
		}
	}
}

// toSend gives the report to send for a device now. It is saved as sent before it is: after a restart the same
// report has to go under the same identifier.
func (p *deviceRiskReporter) toSend(id string) (detectedDeviceRisk, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	raised := p.pending[id]
	if raised == nil || p.isAnothersLocked(id, raised) { // the next set drops another's
		return detectedDeviceRisk{}, false
	}
	if raised.Sent == nil {
		if raised.Next == nil || !raised.due {
			return detectedDeviceRisk{}, false
		}
		raised.Sent, raised.Next, raised.due = raised.Next, nil, false
		p.saveLocked()
	}
	if raised.Sent.Registration == "" && p.enrolled != nil {
		if entry, ok := p.enrolled(id); ok && entry.Registration != "" {
			raised.Sent.Registration = entry.Registration
			p.saveLocked()
		}
	}
	return *raised.Sent, true
}

// settle ends one report. What the control plane took stays in force until a set asked for from now on is applied:
// an answer already on its way was made before.
func (p *deviceRiskReporter) settle(id, reportID string, taken bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	raised := p.pending[id]
	if raised == nil || raised.Sent == nil || raised.Sent.ReportID != reportID {
		return
	}
	if taken {
		raised.taken, raised.takenSince = moreSevereRisk(raised.Sent.Severity, raised.taken), p.asks
	} else {
		p.changed = true
	}
	raised.Sent = nil
	if raised.held() == "" {
		delete(p.pending, id)
	}
	p.saveLocked()
}

// send reports one device's risk. known is false when the control plane has no such device.
func (p *deviceRiskReporter) send(ctx context.Context, id string, raised detectedDeviceRisk) (known bool, err error) {
	target, err := machineDoorTarget(p.url) // the leading region's door, as every machine report
	if err != nil {
		return false, err
	}
	body, _ := json.Marshal(deviceRiskReport{ReportID: raised.ReportID, TenantID: raised.TenantID,
		Registration: raised.Registration, DeviceID: id, Severity: raised.Severity})
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnprocessableEntity {
		return false, nil
	}
	// The severity in the answer is what is held now: a risk cleared since the report was first taken is not held.
	var ack deviceRiskReport
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&ack) != nil ||
		ack.DeviceID != id || ack.ReportID != raised.ReportID {
		return false, errors.New("the control plane did not confirm the device risk")
	}
	return true, nil
}

func (p *deviceRiskReporter) run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		p.reportOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-p.wake:
		}
	}
}

const takenDeviceRiskReportsKey = "taken_device_risk_reports"

// besideDeviceRisks puts what is kept about the marks where the marks are: the same database, or a file beside
// theirs. There is no import for it: it starts empty.
func besideDeviceRisks(highRiskStore, key string) string {
	switch v := storeBackend(highRiskStore); v {
	case "", "postgres":
		return v
	default:
		return filepath.Join(filepath.Dir(v), key+".json")
	}
}

// registerDeviceRiskReport is the control plane's side. It can only raise a risk, once for each report, of the
// device the detection was made on, in an organization the reporting Edge serves.
func registerDeviceRiskReport(mux *http.ServeMux, config serverConfig, registry *tenantca.TenantCARegistry, devMode bool, audit func(context.Context, model.AuditLog, time.Time)) {
	if config.HighRiskOverlay == nil || strings.TrimSpace(config.ConfigSourceURL) != "" {
		return
	}
	takenReports := config.TakenDeviceRiskReports
	if takenReports == nil {
		takenReports, _ = revocation.NewTakenReports(nil)
	}
	mux.HandleFunc("POST "+deviceRiskReportPath, func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(captureCPWriteLease(r.Context()))
		shipper, verified := anEdgeOfTheOperatorFrom(r, registry)
		if !verified && !devMode {
			writeError(w, http.StatusForbidden, errors.New("device risks are taken from an Edge the "+
				"-audit-ingest-authority map names, with a certificate the operator's Edge CA issued"))
			return
		}
		var body deviceRiskReport
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		if dec.Decode(&body) != nil || dec.Decode(&struct{}{}) != io.EOF || strings.TrimSpace(body.DeviceID) == "" ||
			body.TenantID == "" || body.ReportID == "" || len(body.ReportID) > 128 ||
			!revocation.CoversRisk(body.Severity, "medium") {
			writeError(w, http.StatusBadRequest, errors.New("invalid device risk report"))
			return
		}
		if (verified || !devMode) && !edgeMayShipForTenant(shipper, body.TenantID) {
			writeError(w, http.StatusForbidden, errors.New("Edge is not authorized to report for this tenant"))
			return
		}
		// The name may have been given to another device since: only the registration it was raised on is meant, and
		// it stands until the mark is saved.
		release := sync.OnceFunc(config.HighRiskOverlay.HoldDeviceRegistrations())
		defer release()
		entry, enrolled := config.EnrolledLedger.EntryFor(body.DeviceID)
		if !enrolled || strings.TrimSpace(entry.RemovedAt) != "" || strings.TrimSpace(entry.TenantID) != body.TenantID ||
			entry.Registration != body.Registration {
			writeError(w, http.StatusUnprocessableEntity, errors.New("no such enrolled device"))
			return
		}
		unavailable := func() {
			writeError(w, http.StatusServiceUnavailable, errors.New("the device risk could not be saved"))
		}
		answer := body
		if taken, err := takenReports.Has(body.ReportID); err != nil {
			unavailable()
			return
		} else if taken {
			answer.Severity, _ = config.HighRiskOverlay.IsHighRisk(body.DeviceID)
			writeJSON(w, http.StatusOK, answer)
			return
		}
		held, changed, err := config.HighRiskOverlay.AcceptReportedDeviceRisk(r.Context(), body.DeviceID, body.Severity)
		release()
		if err != nil {
			unavailable()
			return
		}
		if changed && audit != nil {
			now := time.Now().UTC()
			audit(r.Context(), reportedDeviceRiskAuditLog(entry, shipper.Identity, held, config, now), now)
		}
		if err := takenReports.Add(r.Context(), body.ReportID, time.Now()); err != nil {
			unavailable() // the Edge sends it again, which changes nothing while the risk is held
			return
		}
		answer.Severity = held
		writeJSON(w, http.StatusOK, answer)
	})
}

func reportedDeviceRiskAuditLog(entry enrolledinventory.Entry, edge, severity string, config serverConfig, now time.Time) model.AuditLog {
	identity := enrolledinventory.NormalizeIdentity(entry.Identity)
	return model.AuditLog{
		ID: randomEdgeID("audit_device_risk_", now), TenantID: strings.TrimSpace(entry.TenantID), ActorUserID: stringPtr("system:dlp"),
		EventType: "device_risk_changed", TargetType: stringPtr("device"), TargetID: stringPtr(identity),
		Action: stringPtr("raise_device_risk"), Result: stringPtr("success"),
		PolicyBundleID: &config.Evaluator.PolicyBundle.ID, EdgeRegionID: &config.Evaluator.EdgeRegionID,
		EdgeClusterID: &config.Evaluator.EdgeClusterID, Timestamp: now.Format(time.RFC3339),
		Metadata: map[string]any{"identity": identity, "severity": severity, "applied": true,
			"high_risk": severity == "high" || severity == "critical", "reported_by": edge, "source": "dlp"},
	}
}
