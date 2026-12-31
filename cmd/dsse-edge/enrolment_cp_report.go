package main

// enrolment_cp_report.go — an enrolment that happens on an Edge is told to the control plane.
//
// ★ WHY THIS EXISTS (2026-08-15). POST /enroll wrote to the Edge's own ledger and nowhere else, and the
// config bundle rebuilds that ledger from the control plane's copy. So on any Edge that follows a control
// plane — which is now every deployed Edge, since one without a control plane refuses to start — a device
// that enrolled here was named by nobody in the CP's inventory and was DROPPED from admission on the next
// bundle. It kept a valid certificate and was refused at the transport handshake, which reads as a PKI or
// transport fault and sends the investigation to the wrong place entirely.
//
// The ledger already said so out loud (enrolledinventory.MergeAuthoritative logs the drop by name), and this
// is the other half of that sentence: the report that stops it being true. It was observed live on
// 2026-08-15, on the Windows transport lab Edge the moment it was given a control plane — conn-lab-1 had
// enrolled there, the CP had never heard of it, and it was dropped.
//
// ★ IT IS DURABLE, NOT BEST-EFFORT, AND THAT IS THE WHOLE DESIGN. The neighbouring Edge→CP reporter
// (fleetConfigReporter) is deliberately best-effort: losing a status report costs visibility until the next
// one. Losing THIS report costs the device its admission at the next bundle, silently and permanently — the
// retry would have to come from the device enrolling again, which it cannot do, because enrolment is
// one-time by construction. So a report that cannot be delivered now is written to a durable outbox and
// retried until the control plane takes it.
//
// ★ IT DOES NOT FAIL THE ENROLMENT. A control plane that is briefly unreachable must not strand a machine an
// operator has already approved — fifty laptops being kitted while the CP restarts is an ordinary morning,
// not an incident. The device gets its certificate; the outbox carries the obligation.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// enrolmentReport is one enrolment this Edge completed, as it is queued until the control plane has it.
type enrolmentReport struct {
	Identity string `json:"identity"`
	Group    string `json:"group,omitempty"`
	// GroupID is the id of that group in this Edge's copy of the registry. The control plane records the device
	// under the name the group with this id has there: a group renamed while this Edge's copy was older keeps its
	// device.
	GroupID string `json:"group_id,omitempty"`
	Note    string `json:"note,omitempty"`
	// TenantID is the organization the device enrolled into, sent in the body at either door, so that a queued
	// report cannot be replayed into whatever tenant happens to be current at drain time.
	TenantID string `json:"tenant_id"`
	// MachineRef is what the agent said about the machine, carried so the AUTHORITY holds it. Without this the
	// value lives only on the Edge that issued the certificate, and the next config bundle — which replaces
	// the ledger from the control plane's copy — erases it. See enrolledinventory.Entry.MachineRef.
	MachineRef string `json:"machine_ref,omitempty"`
	// Registration and Grant are what the enrolment was made under: the registration of the name this Edge held
	// (or the control plane named in the claim), and the re-enrolment permission the claim was taken under. The
	// control plane records the report on that registration and permission and on no other (tenth review of
	// 2026-11-19: a report queued past a permission to enrol again, or past the name being registered again,
	// marked the new registration enrolled, with the old machine).
	Registration string `json:"registration,omitempty"`
	Grant        *int   `json:"grant,omitempty"`
	// DeviceKeySHA256 is the public key of the certificate the enrolment issued, so the authority can tell this
	// device's certificates from another's under the same name (enrolledinventory.Entry.DeviceKeySHA256).
	DeviceKeySHA256 string `json:"device_key_sha256,omitempty"`
	// ConnectorSite is the Site the enrolment was a Connector's of, "" for a device's
	// (enrolledinventory.Entry.ConnectorSite).
	ConnectorSite string `json:"connector_site,omitempty"`
	// QueuedAt exists for the operator reading the outbox, not for the CP: "how long has this been stuck".
	QueuedAt string `json:"queued_at"`
}

// enrolmentCPReporter tells the control plane about enrolments completed on this Edge.
type enrolmentCPReporter struct {
	// url is the control plane this Edge follows; a report is made only by an Edge that follows one.
	url        string
	outboxPath string
	logf       func(string, ...interface{})
	// machineURL and machineClient are the MACHINE door, where this Edge proves which node it is with the
	// same certificate the material fetch presents.
	//
	// ★★★ THE ADMIN DOOR CANNOT CARRY A CROSS-ORGANIZATION REPORT (2026-08-21, measured on the first one).
	// Reporting through /admin/enrolled-devices with an operator bearer and X-Operate-Tenant answered 403:
	// crossing into another organization needs a time-boxed elevation and a machine holds none. The outbox
	// queued it, correctly, and it would have queued forever. See registerEnrolmentReportRoute — an Edge
	// recording where a device enrolled is not an operator acting on a customer.
	machineURL    string
	machineClient *http.Client
	// followsTheLeader is whether this Edge knows each region's data address (-config-source-data-endpoints): the
	// machine door is then the leading region's.
	followsTheLeader bool

	mu sync.Mutex // serialises outbox read-modify-write against concurrent enrolments and the drain loop
}

// Report ships one enrolment. It never returns an error to the enrolment path: the caller has already issued
// a certificate, and there is no useful way for a device to react to "the control plane did not answer".
// What it guarantees instead is that the obligation is not lost.
func (e *enrolmentCPReporter) Report(rep enrolmentReport) {
	if e == nil || strings.TrimSpace(e.url) == "" {
		return
	}
	if strings.TrimSpace(rep.QueuedAt) == "" {
		rep.QueuedAt = time.Now().UTC().Format(time.RFC3339)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.post(ctx, rep); err != nil {
		e.queue(rep, err)
		return
	}
	if e.logf != nil {
		e.logf("enrolment_reported_to_control_plane identity=%q tenant=%q — the CP's inventory now names it, "+
			"so the next config bundle will not drop it from admission", rep.Identity, rep.TenantID)
	}
}

// post makes the one call, at the machine door.
//
// ★★ THE MACHINE DOOR ONLY (thirteenth review of 2026-11-20). An Edge with no certificate of its own for the control
// plane reported with the fleet's token, and the control plane could not tell which Edge it was, so not which
// organizations it serves: a report for any organization was recorded. At the machine door the Edge is named by its
// certificate, and the control plane records a report only for an organization that Edge serves
// (registerEnrolmentReportRoute). An Edge with no machine door does not enrol (main.go), and what an earlier build
// of it queued stays queued until it has one.
func (e *enrolmentCPReporter) post(ctx context.Context, rep enrolmentReport) error {
	if !e.hasMachineDoor() {
		return errNoMachineDoor
	}
	body, err := enrolmentReportBody(rep)
	if err != nil {
		return err
	}
	// ★ AND IT FOLLOWS LEADERSHIP, like the pull and the fleet report (2026-08-25): the write door of whichever
	// region leads, falling back to the configured one. See controlChannelCurrentDataURL: against a fixed address
	// the outbox meant nothing was lost and nothing arrived either.
	path := machineDoorPath(e.machineURL)
	if path == "" {
		path = "/enrolment-report"
	}
	url := strings.TrimRight(e.machineURL, "/")
	if current := controlChannelCurrentDataURL(); current != "" {
		url = strings.TrimRight(current, "/") + path
	}
	if url == "" {
		// No fixed address, and no leading region known yet: kept until there is.
		return errNoMachineDoor
	}
	if !anHTTPSAddress(url) {
		// The Edge proves itself with its certificate here, and the report says which device is whose.
		return fmt.Errorf("the machine door %q is not https, and nothing is sent to it", url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	client := e.machineClient
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// ★ SETTLED ONLY BY AN ANSWER ABOUT THE REPORT (thirteenth review of 2026-11-20). 409 is the control plane's
	// decision on this report — not of the registration or permission in force, a disabled or another
	// organization's device — and 400 is a report it cannot read, which sending again will not change. Anything
	// else is the door, not the report: 404 from a control plane whose door is not up yet, 403 from one not yet
	// told this Edge serves the organization, 5xx. A 404 used to settle the report, and a door coming up during a
	// deployment never learned the device.
	if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusBadRequest {
		return errNotRetryable{status: resp.StatusCode}
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("control plane refused the enrolment report: HTTP %d", resp.StatusCode)
	}
	return nil
}

// enrolmentReportMaxBytes is the most a report of an enrolment may be: what the machine door reads of one. It bounds
// what one request holds in memory; it is not a quota on enrolments. The Edge holds its enrolments to it before the
// one-time token is spent (fourteenth review of 2026-11-20: the Edge took a request of up to 1 MiB and issued, the
// control plane read 8 KiB of the report and answered 400, which settles a report, and the device was never
// learned).
const enrolmentReportMaxBytes = 8 << 10

// enrolmentReportBody is what a report says at the machine door.
func enrolmentReportBody(rep enrolmentReport) ([]byte, error) {
	return json.Marshal(struct {
		Identity     string `json:"identity"`
		TenantID     string `json:"tenant_id"`
		Group        string `json:"group,omitempty"`
		GroupID      string `json:"group_id,omitempty"`
		Note         string `json:"note,omitempty"`
		MachineRef   string `json:"machine_ref,omitempty"`
		Registration string `json:"registration,omitempty"`
		Grant        *int   `json:"grant,omitempty"`
		DeviceKey    string `json:"device_key_sha256,omitempty"`
		Connector    string `json:"connector_site,omitempty"`
	}{Identity: rep.Identity, TenantID: rep.TenantID, Group: rep.Group, GroupID: rep.GroupID, Note: rep.Note,
		MachineRef: rep.MachineRef, Registration: rep.Registration, Grant: rep.Grant, DeviceKey: rep.DeviceKeySHA256,
		Connector: rep.ConnectorSite})
}

// enrolmentReportFits reports whether the report of an enrolment would be read by the machine door, before the
// enrolment is made: the registration and the permission it will name are counted at the longest they can be.
func enrolmentReportFits(rep enrolmentReport) error {
	most := math.MaxInt
	rep.Registration, rep.Grant, rep.DeviceKeySHA256 = strings.Repeat("f", 16), &most, strings.Repeat("f", 64)
	body, err := enrolmentReportBody(rep)
	if err != nil {
		return err
	}
	if len(body) > enrolmentReportMaxBytes {
		return fmt.Errorf("the report of this enrolment would be %d bytes, longer than the control plane records "+
			"(%d): the device's name or its machine reference is too long", len(body), enrolmentReportMaxBytes)
	}
	return nil
}

// errNoMachineDoor is why a report is kept until this Edge has a machine door.
var errNoMachineDoor = errors.New("this Edge has no machine door at the control plane — its own certificate " +
	"(-audit-ingest-client-cert/-key) and an https -audit-ingest-url or -config-source-data-endpoints — and a report " +
	"is made only where the control plane can tell which Edge made it")

// anHTTPSAddress reports whether s is an https address with a host: what a door is, read the same way where it is
// configured, where an enrolment is let through, and where a report is sent (seventeenth review of 2026-11-20 — a
// prefix of "https://" with no host was taken for a door, and the report it let through had nowhere to go).
func anHTTPSAddress(s string) bool {
	u, err := neturl.Parse(strings.TrimSpace(s))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Hostname() == "" {
		return false
	}
	// A port that cannot be dialled is no address (eighteenth review of 2026-11-20: 65536 passed, and the token was
	// spent before the report found it could not be sent). The same range the control-plane list is held to.
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return false
	}
	return true
}

// machineDoorTarget is where a report for the machine door at fixed — a full address, or only its path where no
// address is fixed — is sent now: the leading region's data address where this Edge follows leadership, and fixed
// otherwise; over https or not at all (seventeenth review of 2026-11-20: the grants and the delegated revocations
// went on to a fixed address after leadership moved, which the enrolment and connector reports did not).
func machineDoorTarget(fixed string) (string, error) {
	target := strings.TrimRight(strings.TrimSpace(fixed), "/")
	if current := controlChannelCurrentDataURL(); current != "" {
		target = strings.TrimRight(current, "/") + machineDoorPath(fixed)
	}
	if !anHTTPSAddress(target) {
		return "", fmt.Errorf("no https machine door is known for %s yet", machineDoorPath(fixed))
	}
	return target, nil
}

// theMachineDoorIsHTTPS refuses a fixed machine door that is not https: everything an Edge sends through it — its
// records, its reports, the grants — proves which Edge it is, and goes over TLS or not at all.
func theMachineDoorIsHTTPS(fixed string) error {
	fixed = strings.TrimSpace(fixed)
	if fixed == "" || anHTTPSAddress(fixed) {
		return nil
	}
	return fmt.Errorf("-audit-ingest-url %q is not https: an Edge's records, reports and grants are sent over TLS "+
		"or not at all — give the control plane's https address", fixed)
}

// machineDoorClient is the client an Edge reports at the machine door with. A redirect is not followed: the report
// is the door's to take, at the address it was sent to, and a POST followed to another address arrives as a GET
// whose success settled a report nobody took (fifteenth review of 2026-11-20).
func machineDoorClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// hasMachineDoor reports whether this Edge reports at the machine door: it has a certificate of its own for it.
func (e *enrolmentCPReporter) hasMachineDoor() bool {
	if e == nil || e.machineClient == nil {
		return false
	}
	return anHTTPSAddress(e.machineURL) || e.followsTheLeader
}

// errNotRetryable marks a refusal that retrying cannot fix.
type errNotRetryable struct{ status int }

func (e errNotRetryable) Error() string {
	return fmt.Sprintf("control plane refused the enrolment report and retrying will not help: HTTP %d", e.status)
}

// queue writes the report to the durable outbox so a later drain can deliver it.
func (e *enrolmentCPReporter) queue(rep enrolmentReport, cause error) {
	if nr, ok := cause.(errNotRetryable); ok {
		// Loud, and NOT queued: the CP is answering, and its answer is that this identity is not this Edge's
		// to claim. Queuing would turn one refusal into a permanent retry loop against a settled decision.
		if e.logf != nil {
			e.logf("★ enrolment_report_refused identity=%q tenant=%q status=%d — this device holds a valid "+
				"certificate issued HERE but the control plane will not name it, so the next config bundle "+
				"WILL drop it from admission. An administrator has to resolve the ownership on the control "+
				"plane; the device cannot enrol again", rep.Identity, rep.TenantID, nr.status)
		}
		return
	}
	if strings.TrimSpace(e.outboxPath) == "" {
		if e.logf != nil {
			e.logf("★ enrolment_report_lost identity=%q tenant=%q error=%q — no outbox is configured, so this "+
				"enrolment is not recorded anywhere the control plane will see. The device will be dropped "+
				"from admission at the next config bundle", rep.Identity, rep.TenantID, cause.Error())
		}
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	line, err := json.Marshal(rep)
	if err != nil {
		return
	}
	if err := appendCPReportOutbox(e.outboxPath, line); err != nil {
		if e.logf != nil {
			e.logf("★ enrolment_report_lost identity=%q tenant=%q error=%q outbox_error=%q — the report could "+
				"not be delivered NOR queued; this device will be dropped from admission at the next bundle",
				rep.Identity, rep.TenantID, cause.Error(), err.Error())
		}
		return
	}
	if e.logf != nil {
		e.logf("enrolment_report_queued identity=%q tenant=%q error=%q — queued for retry; until it is "+
			"delivered the control plane does not know this device exists", rep.Identity, rep.TenantID, cause.Error())
	}
}

// drain retries the outbox until it is empty. Runs for the life of the process.
func (e *enrolmentCPReporter) drain(ctx context.Context, every time.Duration) {
	if e == nil || strings.TrimSpace(e.outboxPath) == "" {
		return
	}
	if every <= 0 {
		every = 30 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.drainOnce(ctx)
		}
	}
}

// drainOnce delivers what it can and rewrites the outbox with what is left. Rewriting (rather than deleting
// per line) keeps the file consistent if the process dies mid-drain: either the old file or the new one.
func (e *enrolmentCPReporter) drainOnce(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()

	f, err := os.Open(e.outboxPath)
	if err != nil {
		if !os.IsNotExist(err) && e.logf != nil {
			e.logf("enrolment_report_outbox_read_failed: %v — replay stopped; original outbox preserved", err)
		}
		return
	}
	type queued struct {
		line []byte
		rep  enrolmentReport
	}
	var pending []queued
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rep enrolmentReport
		if err := decodeCPReportObject([]byte(line), &rep); err != nil {
			f.Close()
			if e.logf != nil {
				e.logf("enrolment_report_outbox_unreadable: %v — replay stopped; original outbox preserved", err)
			}
			return
		}
		pending = append(pending, queued{line: []byte(line), rep: rep})
	}
	scanErr := scanner.Err()
	f.Close()
	if scanErr != nil {
		if e.logf != nil {
			e.logf("enrolment_report_outbox_unreadable: %v — replay stopped; original outbox preserved", scanErr)
		}
		return
	}
	if len(pending) == 0 {
		if err := replaceCPReportOutbox(e.outboxPath, nil); err != nil && e.logf != nil {
			e.logf("enrolment_report_outbox_rewrite_failed: %v", err)
		}
		return
	}

	var stillPending [][]byte
	delivered := 0
	for _, item := range pending {
		rep := item.rep
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := e.post(cctx, rep)
		cancel()
		switch {
		case err == nil:
			delivered++
		case isNotRetryable(err):
			// Dropped from the outbox for the same reason it is not queued in the first place, and said once
			// more here because this is the last time anything will mention this device.
			if e.logf != nil {
				e.logf("★ enrolment_report_refused identity=%q tenant=%q error=%q — giving up; an "+
					"administrator must resolve this on the control plane", rep.Identity, rep.TenantID, err.Error())
			}
		default:
			stillPending = append(stillPending, item.line)
		}
	}

	var remaining []byte
	if len(stillPending) > 0 {
		remaining = append(bytes.Join(stillPending, []byte("\n")), '\n')
	}
	if err := replaceCPReportOutbox(e.outboxPath, remaining); err != nil {
		if e.logf != nil {
			e.logf("enrolment_report_outbox_rewrite_failed: %v — original outbox retained or durability unconfirmed", err)
		}
		return
	}
	if e.logf != nil && (delivered > 0 || len(stillPending) > 0) {
		e.logf("enrolment_report_outbox: delivered=%d still_pending=%d", delivered, len(stillPending))
	}
}

func isNotRetryable(err error) bool {
	_, ok := err.(errNotRetryable)
	return ok
}

// enrolmentOutboxPath answers "where does a report wait" with something that is never empty.
//
// durableStorePath returns "" when no -state-dir is configured, which is the ordinary case for an Edge
// launched from a script rather than from compose — and an empty path here does not degrade the feature, it
// deletes it: every report that cannot be delivered immediately is discarded, and the device it names is
// dropped at the next config bundle with nothing left to say why. The log directory is always configured
// (it has a default) and is on the same durable storage the audit records use, so it is the floor.
func enrolmentOutboxPath(stateDir, logDir string) string {
	if p := strings.TrimSpace(durableStorePath(stateDir, "", "enrolment_cp_outbox")); p != "" {
		return p
	}
	if d := strings.TrimSpace(logDir); d != "" {
		return filepath.Join(d, "enrolment_cp_outbox.jsonl")
	}
	return ""
}

// machineDoorPath keeps the PATH of the configured machine door when only its host should move. The door is
// configured as a full URL ending in a path, and substituting the host alone would otherwise post the body to
// the root — which answers 404 and reads as "the authority does not know this route".
func machineDoorPath(configured string) string {
	u, err := neturl.Parse(strings.TrimSpace(configured))
	if err != nil || u.Path == "" || u.Path == "/" {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}
