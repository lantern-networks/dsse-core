package enroll

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/deviceca"
)

// enroll_server.go — the Control Plane side of enrollment. The Issuer verifies eligibility + assigns
// tenant/group (Assign), signs the device CSR with the device CA (deviceca.Signer), records the admission
// (Record), and returns the issued cert + CA + AUTHORITATIVE assignment. The device NEVER dictates its
// tenant/group — Assign (CP policy) does. Refused enrollments return Response.Error.

// Assigner is the CP's eligibility check + tenant/group assignment. It returns ok=false to REFUSE (reason is
// surfaced to the client). A weak eligibility (token, no user) should map to a restricted group here.
type Assigner func(req Request) (tenant, group, reason string, ok bool)

// RecordFunc records a successful enrollment (e.g. enrolledinventory.Ledger.Enroll). Optional.
//
// ★ IT RETURNS AN ERROR, AND THE ISSUE IS REFUSED WHEN IT DOES (2026-08-12, nineteenth review). It used to
// return nothing, so the ledger's own refusals — a disabled identity, or one belonging to another tenant —
// could be logged and nothing else: the endpoint had already decided to answer 200 and hand over a
// certificate. A record that cannot say no is not a check, it is a note, and every guard added inside it was
// decoration until this signature changed.
type RecordFunc func(deviceID, tenant, group string) error

// RecordWithMachineFunc is RecordFunc plus what the agent said about the machine. When set it is used instead
// of Record — a separate hook rather than a changed signature, so every existing caller keeps compiling and
// keeps behaving identically.
type RecordWithMachineFunc func(deviceID, tenant, group, machineRef string) error

// RecordWithMachineContextFunc is RecordWithMachineFunc given the context AssignContext was given: one request's
// own, holding what that request's assignment noted (RequestNote) and nobody else's (fourteenth and fifteenth
// reviews of 2026-11-20: a note kept by device name was overwritten by another request for the same name).
type RecordWithMachineContextFunc func(ctx context.Context, deviceID, tenant, group, machineRef string) error

// requestState is what one enrolment request carries from its assignment to its record.
type requestState struct {
	note string
	// connectorSite is the Site whose bootstrap secret the request proved, when it is a Connector's.
	connectorSite string
	// issuedKey is the SHA-256 (hex) of the public key of the certificate this request was issued, set between
	// signing and the record.
	issuedKey string
	// consume is what ConsumeOnceSigned registered: it spends the one-time credential the assignment verified.
	consume func(context.Context) error
}

type requestStateKey struct{}

// generationFor is GenerationFor, or "names none" where the issuer was given no way to ask.
func (i Issuer) generationFor(ctx context.Context, deviceID, tenantID string) (int, bool) {
	if i.GenerationFor == nil {
		return 0, false
	}
	return i.GenerationFor(ctx, deviceID, tenantID)
}

// ConsumeOnceSigned registers, for the request whose context ctx is, what spends the one-time credential its
// assignment verified. The issuer calls it after the certificate has been signed and before anything is recorded
// or handed over; an error refuses the enrolment, and the caller is told the error's reason when it is a Refusal
// and "not eligible" otherwise. A context of no enrolment request keeps nothing.
//
// ★ A REFUSAL THE ISSUER COULD STILL MAKE USED TO COME AFTER THE SPEND. An assignment that spent its token
// itself spent it before the issuer had asked whether it could issue at all: no authority for that organization
// yet, an authority that could not sign, a request that could not be signed. Each refused the device with the
// administrator's approval already gone, and the next attempt with the same token was refused as "invalid or
// missing eligibility token", naming the wrong problem. Spent here instead, the token goes only with a
// certificate in hand, and the spend is still the single atomic step that decides between two requests carrying
// the same token: the one that loses it is refused and its certificate is never sent.
func ConsumeOnceSigned(ctx context.Context, consume func(context.Context) error) {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		s.consume = consume
	}
}

// SetRequestNote records, for the request whose context ctx is, what its record is to say of it — who allowed the
// enrolment. A context of no enrolment request keeps nothing.
func SetRequestNote(ctx context.Context, note string) {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		s.note = note
	}
}

// RequestNote is what SetRequestNote recorded for this request, or "".
func RequestNote(ctx context.Context) string {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		return s.note
	}
	return ""
}

// SetRequestConnectorSite records, for the request whose context ctx is, that it is a Connector's enrolment into
// site: its assignment proved that Site's bootstrap secret. A context of no enrolment request keeps nothing.
func SetRequestConnectorSite(ctx context.Context, site string) {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		s.connectorSite = site
	}
}

// RequestConnectorSite is what SetRequestConnectorSite recorded for this request, or "": a device's enrolment.
func RequestConnectorSite(ctx context.Context) string {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		return s.connectorSite
	}
	return ""
}

// IssuedDeviceKeySHA256 is the SHA-256, lowercase hex, of the SubjectPublicKeyInfo of the certificate this
// enrolment request was issued — what a record keeps so the deployment can tell this device's certificates from
// another's under the same name (enrolledinventory.Entry.DeviceKeySHA256). "" outside an enrolment request.
func IssuedDeviceKeySHA256(ctx context.Context) string {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		return s.issuedKey
	}
	return ""
}

// DeviceKeySHA256 is the fingerprint IssuedDeviceKeySHA256 gives for a certificate: SHA-256 of its
// SubjectPublicKeyInfo, lowercase hex.
func DeviceKeySHA256(cert *x509.Certificate) string {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// Refusal is a refusal whose REASON is meant to reach whoever is setting the machine up.
//
// ★★ EVERY REFUSAL USED TO READ "not eligible", AND THAT IS RIGHT FOR ALMOST ALL OF THEM. Why a device was
// turned away is generally the deployment's business, not the caller's: "this identity belongs to another
// organization" tells a caller something about an organization that is not theirs.
//
// ★ BUT SOME REFUSALS EXIST TO BE ACTED ON, and by exactly the person holding the machine. "A different machine
// is already enrolled under this computer name — rename it" is useless in a log the installer will never read,
// and it discloses nothing beyond "that name is taken" to a caller who already holds a one-time credential an
// administrator issued for this organization. Those refusals say so by being this type; every other one keeps
// the flat answer.
type Refusal struct{ Reason string }

func (r Refusal) Error() string { return r.Reason }

// refusalForCaller returns what the device is told: the reason when the refusal was written to be acted on,
// and the flat answer otherwise.
func refusalForCaller(err error) string {
	var r Refusal
	if errors.As(err, &r) && strings.TrimSpace(r.Reason) != "" {
		return r.Reason
	}
	return "not eligible"
}

// recordFunc is whichever recorder was configured, adapted to one shape.
func (i Issuer) recordFunc() RecordWithMachineFunc {
	if i.RecordWithMachine != nil {
		return i.RecordWithMachine
	}
	if i.Record != nil {
		return func(deviceID, tenant, group, _ string) error { return i.Record(deviceID, tenant, group) }
	}
	return nil
}

// Issuer is the server-side enrollment issuer.
type Issuer struct {
	Signer *deviceca.Signer
	// SignerFor picks the authority a particular organization's devices are issued under, when the deployment
	// holds one per organization.
	//
	// ★★★ ONE SIGNER MEANT ONE ORGANIZATION COULD ENROL (2026-08-21, measured). The endpoint verified the
	// eligibility token against the NODE's organization, because a certificate signed by the node's device CA
	// identifies its devices as the node's organization — the tenant CA registry resolves a device by the CA
	// that issued it. So an administrator of any other organization could mint an enrolment token (201) that
	// no device could ever use (403), and the reason appeared only in the operator's log.
	//
	// Returning nil means this node has no authority for that organization, and the caller refuses rather than
	// issuing under the wrong one — a certificate that identifies a customer's laptop as somebody else's is
	// worse than a refusal.
	SignerFor func(tenantID string) *deviceca.Signer
	// GenerationFor, when set, says which enrolment of deviceID's name the certificate about to be signed is of:
	// the count of permissions to enrol again the name has been given. The certificate names it
	// (deviceca.Signer.SignForEnrolment), so that the doors can tell it from one of an enrolment a later
	// permission ended. ok false signs a certificate that names none.
	GenerationFor func(ctx context.Context, deviceID, tenantID string) (generation int, ok bool)
	Assign        Assigner
	// AssignContext takes precedence when a request must carry cancellation or authority fencing.
	AssignContext func(context.Context, Request) (tenant, group, reason string, ok bool)
	CertTTL       time.Duration
	Record        RecordFunc // optional
	// RecordWithMachine takes precedence over Record when set. See RecordWithMachineFunc.
	RecordWithMachine RecordWithMachineFunc
	// RecordWithMachineContext takes precedence over both when set.
	RecordWithMachineContext RecordWithMachineContextFunc
	Logf                     func(string, ...interface{}) // optional
	NowPolicyVersion         int                          // policy version stamped into the response (optional)
}

func (i Issuer) logf(format string, args ...interface{}) {
	if i.Logf != nil {
		i.Logf(format, args...)
	}
}

// Handler returns the HTTP handler for POST <enroll endpoint>. Wire it in cmd/edge (M4c). It is self-contained
// and unit-tested via httptest against the client (Run) for a full keygen→CSR→issue→validate E2E.
func (i Issuer) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, Response{Error: "method not allowed"})
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var req Request
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, Response{Error: "bad request"})
			return
		}
		if req.DeviceID == "" || req.CSRPEM == "" {
			writeJSON(w, http.StatusBadRequest, Response{Error: "device_id and csr required"})
			return
		}
		var tenant, group, reason string
		var ok bool
		// One request's own state, from its assignment to its record.
		ctx := context.WithValue(r.Context(), requestStateKey{}, &requestState{})
		if i.AssignContext != nil {
			tenant, group, reason, ok = i.AssignContext(ctx, req)
		} else {
			tenant, group, reason, ok = i.Assign(req)
		}
		if !ok {
			if reason == "" {
				reason = "not eligible"
			}
			i.logf("enroll_refused device=%q reason=%q", req.DeviceID, reason)
			writeJSON(w, http.StatusForbidden, Response{Error: reason})
			return
		}
		// Mint the cert with the CP-AUTHORITATIVE identity (device id + assigned tenant/group), NOT the
		// device-controlled CSR subject — the CSR only proves possession of the key. This binds the actual
		// certificate (what is presented downstream) to the CP's assignment, so a device cannot impersonate
		// another device/tenant via its CSR subject.
		subject := pkix.Name{CommonName: req.DeviceID, Organization: []string{tenant}}
		if group != "" {
			subject.OrganizationalUnit = []string{group}
		}
		signer := i.Signer
		if i.SignerFor != nil {
			if per := i.SignerFor(tenant); per != nil {
				signer = per
			} else {
				writeJSON(w, http.StatusForbidden, Response{Error: "this node cannot issue an identity for that organization"})
				return
			}
		}
		if signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, Response{Error: "device identity issuer is unavailable"})
			return
		}
		var certPEM []byte
		var err error
		if generation, named := i.generationFor(ctx, req.DeviceID, tenant); named {
			certPEM, err = signer.SignForEnrolment([]byte(req.CSRPEM), subject, i.CertTTL, generation)
		} else {
			certPEM, err = signer.Sign([]byte(req.CSRPEM), subject, i.CertTTL)
		}
		if err != nil {
			i.logf("enroll_sign_error device=%q err=%v", req.DeviceID, err)
			writeJSON(w, http.StatusBadRequest, Response{Error: "invalid csr"})
			return
		}
		// The key of what was just issued, for the record below (IssuedDeviceKeySHA256).
		if block, _ := pem.Decode(certPEM); block != nil {
			if issued, perr := x509.ParseCertificate(block.Bytes); perr == nil {
				if st, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
					st.issuedKey = DeviceKeySHA256(issued)
				}
			}
		}
		// The one-time credential is spent now that there is a certificate to hand over, and before it is
		// recorded or sent (ConsumeOnceSigned). Every refusal above left it unspent.
		if st, ok := ctx.Value(requestStateKey{}).(*requestState); ok && st.consume != nil {
			if err := st.consume(ctx); err != nil {
				i.logf("enroll_refused device=%q tenant=%q reason=%q", req.DeviceID, tenant, err.Error())
				writeJSON(w, http.StatusForbidden, Response{Error: refusalForCaller(err)})
				return
			}
		}
		// ★ RECORDED BEFORE THE CERTIFICATE IS HANDED OVER. The record is where the ledger decides whether this
		// enrolment may happen at all, so a refusal has to reach the caller as a refusal — not as a 200 with a
		// usable identity and a line in a log nobody is reading. The signing above produces bytes and no side
		// effect; this is the write.
		record := i.recordFunc()
		if i.RecordWithMachineContext != nil {
			record = func(deviceID, tenant, group, machineRef string) error {
				return i.RecordWithMachineContext(ctx, deviceID, tenant, group, machineRef)
			}
		}
		if record != nil {
			if err := record(req.DeviceID, tenant, group, req.MachineRef); err != nil {
				i.logf("enroll_refused device=%q tenant=%q reason=%q", req.DeviceID, tenant, err.Error())
				writeJSON(w, http.StatusForbidden, Response{Error: refusalForCaller(err)})
				return
			}
		}
		// ★ AND FROM WHERE. An enrolment is the moment a machine becomes a member of this deployment, and
		// "which machine asked" is part of that record — a device enrolling from an address nobody expected is
		// the shape of a stolen token being spent. Behind an L4 front door this is the DEVICE's address only
		// because the front door states it and the Edge is configured to believe that front door and no other;
		// without both, every enrolment in the region reads as coming from the same place.
		i.logf("enroll_issued device=%q tenant=%q group=%q source=%q", req.DeviceID, tenant, group, peerAddress(r))
		writeJSON(w, http.StatusOK, Response{
			CertPEM:       string(certPEM),
			CAPEM:         string(signer.CAPEM()),
			Tenant:        tenant,
			Group:         group,
			PolicyVersion: i.NowPolicyVersion,
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// peerAddress is the address the request arrived from, taken from the connection and never from a header the
// caller could write.
func peerAddress(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
