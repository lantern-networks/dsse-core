package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
)

// Fourteenth review of 2026-11-20, P1: an Edge named in the map of which Edge serves which organization is one the
// operator's Edge CA issued. The listener trusts more CAs than that one, and a certificate another CA issued under
// an Edge's name was given that Edge's organizations at the report of an enrolment, as it was not at the
// directory's report.
func TestAnEdgeNamedInTheMapIsOneTheOperatorsCAIssued(t *testing.T) {
	oldSelector := controlChannelSelector.Load()
	controlChannelSelector.Store(nil)
	t.Cleanup(func() { controlChannelSelector.Store(oldSelector) })
	oldAuthority := auditIngestAuthorityMap
	auditIngestAuthorityMap = &auditIngestAuthority{byEdge: map[string][]string{"edge-a": {"Acme"}}}
	t.Cleanup(func() { auditIngestAuthorityMap = oldAuthority })
	ledger := enrolledinventory.NewLedger()
	mux := http.NewServeMux()
	registerEnrolmentReportRoute(mux, ledger, nil, "", false, nil)

	ca, caKey, caPEM := testAdmissionCA(t)
	oldRoots := auditIngestOperatorRoots.Load()
	if !setAuditIngestOperatorCAPEM([]byte(caPEM)) {
		t.Fatal("the operator's Edge CA was not loaded")
	}
	t.Cleanup(func() { auditIngestOperatorRoots.Store(oldRoots) })
	foreignCA, foreignKey, _ := testAdmissionCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	pool.AddCert(foreignCA)
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	clientFor := func(cn string, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey) *http.Client {
		cfg := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &key.PublicKey, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der, issuer.Raw}, PrivateKey: key}}
		return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	}
	// A report is of a registration: the name is registered by the claim before the enrolment (fifteenth review).
	made, err := ledger.EnrollGroupForTenant("laptop", "Acme", "Acme", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	report := func(client *http.Client, identity string) int {
		t.Helper()
		resp, err := client.Post(server.URL+"/enrolment-report", "application/json",
			strings.NewReader(`{"identity":"`+identity+`","tenant_id":"Acme","registration":"`+made.Registration+`","grant":0}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := report(clientFor("edge-a", foreignCA, foreignKey), "impersonated"); code != http.StatusForbidden {
		t.Fatalf("a certificate another CA issued under an Edge's name reported for its organization: %d", code)
	}
	if _, ok := ledger.EntryFor("impersonated"); ok {
		t.Fatal("the impersonated report was recorded")
	}
	if code := report(clientFor("edge-a", foreignCA, foreignKey), "laptop"); code != http.StatusForbidden {
		t.Fatalf("a certificate another CA issued under an Edge's name reported a registered device: %d", code)
	}
	if code := report(clientFor("edge-a", ca, caKey), "laptop"); code != http.StatusNoContent {
		t.Fatalf("the Edge the operator's CA issued was answered %d", code)
	}
}

// Fourteenth review, P2: a report the ledger refused because the organization is being retired, not yet seen through
// here, is answered as one to send again; a report of a registration that ended is settled.
func TestAReportDuringARetirementIsSentAgain(t *testing.T) {
	for err, want := range map[error]int{
		enrolledinventory.ErrOrganizationBeingRetired:                                       http.StatusServiceUnavailable,
		fmt.Errorf("wrapped: %w", enrolledinventory.ErrOrganizationBeingRetired):            http.StatusServiceUnavailable,
		enrolledinventory.ErrInventorySave:                                                  http.StatusServiceUnavailable,
		enrolledinventory.ErrRegistrationEnded:                                              http.StatusConflict,
		enrolledinventory.ErrIdentityDisabled:                                               http.StatusConflict,
		errors.Join(errors.New("other"), enrolledinventory.ErrIdentityOwnedByAnotherTenant): http.StatusConflict,
	} {
		if got := enrolmentReportRefusalStatus(err); got != want {
			t.Errorf("a report refused with %v is answered %d, want %d", err, got, want)
		}
	}
}

// Fourteenth review, P2: the Edge took an enrolment of up to 1 MiB and issued; the control plane read 8 KiB of its
// report and answered 400, which settles a report, and the device was never learned. The size the machine door
// reads is the size the Edge holds an enrolment to, before the one-time token is spent.
func TestAReportTheControlPlaneCannotReadIsRefusedBeforeTheSpend(t *testing.T) {
	fits := enrolmentReport{Identity: "laptop", TenantID: "org", Note: "enrolled via POST /enroll", MachineRef: "machine-1"}
	if err := enrolmentReportFits(fits); err != nil {
		t.Fatalf("an ordinary enrolment: %v", err)
	}
	long := fits
	long.MachineRef = strings.Repeat("m", enrolmentReportMaxBytes)
	if err := enrolmentReportFits(long); err == nil {
		t.Fatal("an enrolment whose report the control plane cannot read was let through")
	}
	// What the Edge lets through, the door reads.
	ledger := enrolledinventory.NewLedger()
	mux := http.NewServeMux()
	registerEnrolmentReportRoute(mux, ledger, nil, "", true, nil)
	made, err := ledger.EnrollGroupForTenant("laptop", "org", "org", "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	rep := fits
	rep.Registration, rep.Grant = made.Registration, &zero
	rep.MachineRef = strings.Repeat("m", enrolmentReportMaxBytes-400)
	if err := enrolmentReportFits(rep); err != nil {
		t.Fatalf("the premise: %v", err)
	}
	body, err := enrolmentReportBody(rep)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/enrolment-report", bytes.NewReader(body)))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a report the Edge let through was answered %d", rec.Code)
	}
}

// Fourteenth review, P2: an Edge that could not report what it enrols spent the one-time token before its claim was
// refused. It refuses before anything is spent.
func TestAnEdgeWithNoMachineDoorRefusesBeforeTheSpend(t *testing.T) {
	l := enrolledinventory.NewLedger()
	l.SetIdentityClaimer(claimsRefusedWithoutAMachineDoor{claimsAlwaysTaken{}})
	if err := l.WouldRefuseEnrolment("laptop", "org", "machine-1"); !errors.Is(err, errNoMachineDoor) {
		t.Fatalf("asked before the spend: %v", err)
	}
}

// Fourteenth review, P2: with the control planes given as a list and no fixed address, the Edge holding the right
// certificate had no door. The certificate makes the door; where it is, is the control plane that leads — and with
// none known yet, the report waits.
func TestTheMachineDoorIsTheLeadersWithoutAFixedAddress(t *testing.T) {
	oldSelector := controlChannelSelector.Load()
	controlChannelSelector.Store(nil)
	t.Cleanup(func() { controlChannelSelector.Store(oldSelector) })
	rep := &enrolmentCPReporter{url: "https://cp.invalid", machineClient: http.DefaultClient, followsTheLeader: true,
		outboxPath: filepath.Join(t.TempDir(), "outbox.jsonl")}
	if !rep.hasMachineDoor() {
		t.Fatal("an Edge with its certificate and a list of control planes has no door")
	}
	if (&enrolmentCPReporter{machineClient: http.DefaultClient}).hasMachineDoor() {
		t.Fatal("an Edge with a certificate and nowhere to report has a door")
	}
	rep.Report(enrolmentReport{Identity: "laptop", TenantID: "org"})
	if raw, err := os.ReadFile(rep.outboxPath); err != nil || !strings.Contains(string(raw), "laptop") {
		t.Fatalf("a report with no leader known yet was not kept: %v", err)
	}
}

// Fourteenth review, P2: the claim another organization's issuer took on a device is the deployment's, not what an
// administrator is shown.
func TestTheAdministratorsViewLeavesTheClaimOut(t *testing.T) {
	ledger := enrolledinventory.NewLedger()
	tenant := testEvaluator().PolicyBundle.TenantID
	made, err := ledger.EnrollGroupForTenant("printer", tenant, tenant, "", "", "t", false)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _, err := ledger.ClaimForAnIssuer(context.Background(), tenant, "printer", made.Registration, 0, "t"); !ok || err != nil {
		t.Fatalf("the premise: a claim: %v", err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := newServerWithConfig(serverConfig{Evaluator: testEvaluator(), EnrolledLedger: ledger, Writer: writer,
		Registry: connector.NewRegistry(), AdminAuth: newAdminAuthStore()})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/enrolled-devices", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "printer") {
		t.Fatalf("the list: %d %s", rec.Code, rec.Body.String())
	}
	for _, field := range []string{"claimed_at", "claimed_nonce", "claimed_for"} {
		if strings.Contains(rec.Body.String(), field) {
			t.Fatalf("an administrator was shown %s: %s", field, rec.Body.String())
		}
	}
}

// Fourteenth review, P1: the erasure of an organization's rows across the database took the issuers' claims by
// organization alone, the claims the ledger's erasure had kept as taken since it began among them. It counts them
// and leaves them to the ledger's erasure.
func TestThePurgeLeavesTheClaimsToTheLedgersErasure(t *testing.T) {
	// And the record of which incarnations were erased, which refuses a claim in one that arrives late (eighteenth
	// review of 2026-11-20).
	for _, table := range []string{"enrolled_identity_claims", "enrolled_identity_claim_incarnations"} {
		if !tenantPurgeLeavesItToTheLedger(table) || !slices.Contains(adminTenantFootprintPostgresTables, table) {
			t.Errorf("%s is erased by organization alone, or not counted", table)
		}
	}
	if tenantPurgeLeavesItToTheLedger("enrolment_tokens") {
		t.Fatal("a table the purge erases is left to the ledger")
	}
}

// The rules above are where the program asks them: the size before the token is spent, the leading control plane as
// the door, and the purge leaving the claims to the ledger.
func TestTheDoorsAreAskedWhereTheyStand(t *testing.T) {
	for file, wants := range map[string][]string{
		// The note is the request's own, set where its permission is checked, and read before the spend and at the
		// record (fifteenth review of 2026-11-20).
		"enroll_endpoint.go": {"enroll.SetRequestNote(ctx, enrolmentAttribution(identity))",
			"\t\t\tif cpReporter != nil {\n\t\t\t\tnote := enrolmentNoteOf(ctx)", "enrolmentReportFits(enrolmentReport{",
			"spendEnrolmentToken(", "spent (fifteenth review of 2026-11-20).\n\t\t\t\tnote := enrolmentNoteOf(ctx)"},
		// The door's CA is the audit-ingest CA, its client follows no redirect, and the leader's door is a data
		// address (fifteenth review).
		"main.go": {"auditShipTLSConfig(strings.TrimSpace(*auditIngestCA),", "machineClient = machineDoorClient(edgeTransport(cfg))",
			// The authentication results are asked at the admin listener with its trust (sixteenth review).
			"auditShipTLSConfig(caFile, strings.TrimSpace(*auditIngestIdentity.cert),", "authResultMachineClient = machineDoorClient(edgeTransport(cfg))",
			"followsTheLeader: theDataAddressesFollowTheLeader(cpEndpointSel),"},
		"admin_tenant_purge.go": {"if tenantPurgeLeavesItToTheLedger(table) {"},
		// Every purge is bounded by the organization's recorded deletion, read first, and an unreadable record is no
		// answer (sixteenth review of 2026-11-20).
		"admin_tenant_routes.go": {"deletions, derr := reader.DeletedTenantsChecked(r.Context())", "\t\tif derr != nil {",
			"purgeAdminTenantData(erasingTheRecordedDeletion(r.Context(), deletions, tenantID),"},
		// A node's erasure is of the lifetime the order names (final review of 2026-11-20).
		"config_bundle_sync.go": {"eraseWhatThisNodeHolds(enrolledinventory.ErasingTheIncarnation(ctx, ordered), t, node, tenantID, now)"},
	} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		at := -1
		for _, want := range wants {
			i := strings.Index(string(src), want)
			if i < 0 || i < at {
				t.Fatalf("%s does not ask %q where it should", file, want)
			}
			at = i
		}
	}
}
