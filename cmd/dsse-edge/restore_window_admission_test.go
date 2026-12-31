package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/enroll"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/tenantca"
)

func withRestoreWindows(t *testing.T, windows []restoreWindow) {
	t.Helper()
	previous := restoreWindowsHeld.Load()
	holdRestoreWindows(windows)
	t.Cleanup(func() { restoreWindowsHeld.Store(previous) })
}

func withRefusalsRecordedFresh(t *testing.T) {
	t.Helper()
	saved := refusedAtTheDoor
	refusedAtTheDoor = &refusedDevices{by: map[string]refusedDevice{}}
	t.Cleanup(func() { refusedAtTheDoor = saved })
}

// deviceLeafFrom issues a device certificate for cn under ca, dated notBefore, with key (a new one when nil), and
// the chain a handshake would have verified.
func deviceLeafFrom(t *testing.T, ca testCA, cn string, notBefore time.Time, key *ecdsa.PrivateKey) (*x509.Certificate, [][]*x509.Certificate) {
	t.Helper()
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, [][]*x509.Certificate{{leaf, ca.cert}}
}

func newDeviceKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// 2026-12-05: a device enrolled after the backup was admitted on its name once the name was permitted to enrol
// again. In the window a restore does not remember, only the key the enrolment recorded is admitted.
func TestACertificateIssuedInARestoreWindowIsAdmittedOnlyWithTheRecordedKey(t *testing.T) {
	ca := makeTestCA(t, t.TempDir(), "device-ca", 41)
	backup := time.Now().Add(-3 * time.Hour).UTC()
	restored := time.Now().Add(-1 * time.Hour).UTC()
	withRestoreWindows(t, []restoreWindow{{From: backup.Add(-restoreWindowBefore), Until: restored}})
	ledger := enrolledinventory.NewLedger()
	now := time.Now().UTC().Format(time.RFC3339)
	inWindow := backup.Add(30 * time.Minute)

	kept := newDeviceKey(t)
	renewed, _ := deviceLeafFrom(t, ca, "renewed-laptop", inWindow, kept)
	enrolledBefore, _ := deviceLeafFrom(t, ca, "renewed-laptop", backup.Add(-48*time.Hour), kept)
	if _, _, err := ledger.EnrollDeviceForTenantWithMachineAndKey("renewed-laptop", "tenant_a", "", "", now, "",
		enroll.DeviceKeySHA256(enrolledBefore)); err != nil {
		t.Fatal(err)
	}
	if why := refusedForARestoreWindow(renewed, "renewed-laptop", ledger); why != "" {
		t.Fatalf("a renewal in the window keeps its key and was refused: %s", why)
	}

	old, _ := deviceLeafFrom(t, ca, "re-enrolled", backup.Add(-48*time.Hour), nil)
	if _, _, err := ledger.EnrollDeviceForTenantWithMachineAndKey("re-enrolled", "tenant_a", "", "", now, "",
		enroll.DeviceKeySHA256(old)); err != nil {
		t.Fatal(err)
	}
	fresh, _ := deviceLeafFrom(t, ca, "re-enrolled", inWindow, nil)
	if why := refusedForARestoreWindow(fresh, "re-enrolled", ledger); !strings.Contains(why, "not the one its enrolment recorded") {
		t.Fatalf("a certificate issued in the window with another key was not refused: %q", why)
	}
	if why := refusedForARestoreWindow(old, "re-enrolled", ledger); why != "" {
		t.Fatalf("the certificate from before the backup was refused: %s", why)
	}

	if _, err := ledger.Enroll("enrolled-before-keys", "tenant_a", "", now); err != nil {
		t.Fatal(err)
	}
	unrecorded, _ := deviceLeafFrom(t, ca, "enrolled-before-keys", inWindow, nil)
	if why := refusedForARestoreWindow(unrecorded, "enrolled-before-keys", ledger); !strings.Contains(why, "no key was recorded") {
		t.Fatalf("a certificate in the window with no recorded key was not refused: %q", why)
	}

	after, _ := deviceLeafFrom(t, ca, "re-enrolled", restored.Add(time.Minute), nil)
	if why := refusedForARestoreWindow(after, "re-enrolled", ledger); why != "" {
		t.Fatalf("a certificate issued after the restore was refused — the window must end there: %s", why)
	}
	withRestoreWindows(t, nil)
	if why := refusedForARestoreWindow(fresh, "re-enrolled", ledger); why != "" {
		t.Fatalf("with no restore, a key not heard of yet was refused (a fresh enrolment a poll early): %s", why)
	}
}

func TestTheWindowsAreTheCompletedRestores(t *testing.T) {
	taken := time.Date(2026, 12, 5, 9, 4, 32, 0, time.UTC)
	done := time.Date(2026, 12, 5, 9, 21, 28, 0, time.UTC)
	got := restoreWindowsFor([]deploymentRestoreRecord{
		{RestoreID: "r1", BackupTakenAt: taken, RecordedAt: done.Add(-5 * time.Second), CompletedAt: &done},
		{RestoreID: "r2", BackupTakenAt: taken.Add(time.Hour), RecordedAt: done.Add(time.Hour)},
	})
	if len(got) != 1 || !got[0].From.Equal(taken.Add(-restoreWindowBefore)) || !got[0].Until.Equal(done) {
		t.Fatalf("windows %+v", got)
	}
}

// Both doors run it, and record the refusal for the administrator; the agent door also records a device refused
// for a removal (E15 of 2026-12-05: it was in no list).
func TestBothDoorsRefuseACertificateTheRestoredDeploymentCannotVouchFor(t *testing.T) {
	dir := t.TempDir()
	ca := makeTestCA(t, dir, "tenant-a-device-ca", 42)
	reg, err := tenantca.LoadTenantCARegistry(writeRegistry(t, dir, map[string]string{"tenant_a": ca.pemPath}))
	if err != nil {
		t.Fatal(err)
	}
	backup := time.Now().Add(-3 * time.Hour).UTC()
	withRestoreWindows(t, []restoreWindow{{From: backup.Add(-restoreWindowBefore), Until: time.Now().Add(-time.Hour)}})
	ledger := enrolledinventory.NewLedger()
	now := time.Now().UTC().Format(time.RFC3339)
	old, _ := deviceLeafFrom(t, ca, "windows-box", backup.Add(-48*time.Hour), nil)
	if _, _, err := ledger.EnrollDeviceForTenantWithMachineAndKey("windows-box", "tenant_a", "", "", now, "",
		enroll.DeviceKeySHA256(old)); err != nil {
		t.Fatal(err)
	}
	leaf, chains := deviceLeafFrom(t, ca, "windows-box", backup.Add(10*time.Minute), nil)
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}

	withRefusalsRecordedFresh(t)
	previous := agentDoorAdmission
	t.Cleanup(func() { agentDoorAdmission = previous })
	setAgentDoorAdmission(reg, ledger, nil)
	if err := agentDoorAdmission(cs); err == nil || !strings.Contains(err.Error(), "cannot vouch") {
		t.Fatalf("the agent door admitted it: %v", err)
	}
	if got := refusedAtTheDoor.snapshot(); len(got) != 1 || got[0].Identity != "windows-box" {
		t.Fatalf("the agent door's refusal was recorded as %+v", got)
	}

	withRefusalsRecordedFresh(t)
	cfg, err := buildSecureTransportTLSConfig(secureTransportConfig{ListenAddr: "127.0.0.1:0", LabAutoCert: true,
		LabMode: true, RequireEnrolledIdentity: true, EnrolledLedger: ledger, TenantCARegistry: reg})
	if err != nil || cfg.VerifyConnection == nil {
		t.Fatalf("build: %v", err)
	}
	if err := cfg.VerifyConnection(cs); err == nil || !strings.Contains(err.Error(), "cannot vouch") {
		t.Fatalf("the transport door admitted it: %v", err)
	}
	if got := refusedAtTheDoor.snapshot(); len(got) != 1 || got[0].Identity != "windows-box" {
		t.Fatalf("the transport door's refusal was recorded as %+v", got)
	}
	// The certificate the deployment recorded passes both.
	oldCS := tls.ConnectionState{PeerCertificates: []*x509.Certificate{old}, VerifiedChains: [][]*x509.Certificate{{old, ca.cert}}}
	if err := agentDoorAdmission(oldCS); err != nil {
		t.Fatalf("the agent door refused the recorded certificate: %v", err)
	}
	if err := cfg.VerifyConnection(oldCS); err != nil {
		t.Fatalf("the transport door refused the recorded certificate: %v", err)
	}

	// A device removed is refused as blocked at the agent door, and that refusal is recorded too.
	withRefusalsRecordedFresh(t)
	if _, err := ledger.RemoveChecked("windows-box", now); err != nil {
		t.Fatal(err)
	}
	if err := agentDoorAdmission(oldCS); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("a removed device was not refused as blocked: %v", err)
	}
	if got := refusedAtTheDoor.snapshot(); len(got) != 1 || got[0].Identity != "windows-box" {
		t.Fatalf("a device refused as blocked was recorded as %+v", got)
	}
}

// The control plane hands every Edge its completed restores with the material, and an Edge holds what a full
// answer says and keeps it through an unchanged one.
func TestTheRestoreWindowsTravelWithTheMaterial(t *testing.T) {
	done := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	windows := []restoreWindow{{From: done.Add(-30 * time.Minute), Until: done}}
	previousCP := completedRestoreWindows.Load()
	completedRestoreWindows.Store(&windows)
	t.Cleanup(func() { completedRestoreWindows.Store(previousCP) })
	mux := http.NewServeMux()
	registerTenantTransportMaterialRoute(mux, newTenantTransportAuthority(nil, nil, time.Now), nil, nil, "test-token",
		time.Hour, tenantca.NewTenantCARegistry(), true)
	req := httptest.NewRequest("POST", "/tenant-edge-material", strings.NewReader(`{"known_generation":0}`))
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var answer struct {
		RestoreWindows []restoreWindow `json:"restore_windows"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || len(answer.RestoreWindows) != 1 ||
		!answer.RestoreWindows[0].Until.Equal(done) {
		t.Fatalf("the material answer carried %+v (%v) — %s", answer.RestoreWindows, err, rec.Body.String())
	}

	previousEdge := restoreWindowsHeld.Load()
	t.Cleanup(func() { restoreWindowsHeld.Store(previousEdge) })
	restoreWindowsHeld.Store(nil)
	unchanged := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unchanged {
			_ = json.NewEncoder(w).Encode(map[string]any{"unchanged": true, "generation": 7})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"generation": 7, "materials": []any{}, "restore_windows": windows})
	}))
	t.Cleanup(srv.Close)
	f := &tenantTransportMaterialFetcher{endpoint: srv.URL, client: srv.Client(), tenants: func() []string { return nil },
		log: func(string, ...any) {}}
	if _, err := f.FetchOnce(); err != nil {
		t.Fatal(err)
	}
	if held := restoreWindowsHeld.Load(); held == nil || len(*held) != 1 || !(*held)[0].Until.Equal(done) {
		t.Fatalf("the Edge holds %+v after a full answer", held)
	}
	unchanged = true
	if _, err := f.FetchOnce(); err != nil {
		t.Fatal(err)
	}
	if held := restoreWindowsHeld.Load(); held == nil || len(*held) != 1 {
		t.Fatal("an unchanged answer took the restore windows away")
	}
}

// The control plane records the key an Edge's report of an enrolment names: it is the copy every Edge is handed.
func TestTheControlPlaneRecordsTheKeyAReportNames(t *testing.T) {
	cp := enrolledinventory.NewLedger()
	made, err := cp.Enroll("laptop", "org", "", "t0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerEnrolmentReportRoute(mux, cp, nil, "", true, nil)
	key := strings.Repeat("c", 64)
	body, _ := json.Marshal(map[string]any{"identity": "laptop", "tenant_id": "org", "registration": made.Registration,
		"grant": made.ReenrolmentNonce, "device_key_sha256": key})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/enrolment-report", strings.NewReader(string(body))))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("the report was answered %d %s", rec.Code, rec.Body.String())
	}
	if got, _ := cp.DeviceKeyOf("laptop"); got != key {
		t.Fatalf("the control plane recorded %q", got)
	}
}

// ★ AND THE REPORT NAMES IT (2026-12-23). The Edge kept the key and the control plane read it, and the body the
// Edge sent between them did not carry it: no control plane had recorded one since the field was made, so after a
// restore a device that had only renewed its certificate was refused. The test above sent a body of its own.
func TestTheReportAnEdgeSendsCarriesEverythingItWasGiven(t *testing.T) {
	grant := 3
	rep := enrolmentReport{Identity: "laptop", TenantID: "org", Group: "g", GroupID: "gid", Note: "n", MachineRef: "m",
		Registration: "r", Grant: &grant, DeviceKeySHA256: strings.Repeat("c", 64), ConnectorSite: "s", QueuedAt: "t"}
	kept, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	body, err := enrolmentReportBody(rep)
	if err != nil {
		t.Fatal(err)
	}
	var want, sent map[string]any
	if json.Unmarshal(kept, &want) != nil || json.Unmarshal(body, &sent) != nil {
		t.Fatal("neither reads as an object")
	}
	delete(want, "queued_at") // the outbox's own
	if n := reflect.TypeOf(rep).NumField(); len(want) != n-1 {
		t.Fatalf("this test fills %d of %d fields", len(want), n-1)
	}
	if !reflect.DeepEqual(want, sent) {
		t.Fatalf("the Edge keeps %v and sends %v", want, sent)
	}
}

// The Edge's own enrolment records the key of the certificate it hands out (the call site, not only the ledger).
func TestTheEdgesEnrolmentRecordsTheKeyItIssued(t *testing.T) {
	mux, ledger := newEnrolTestMux(t, "tok-1")
	code, resp := enrolPost(t, mux, "laptop-key", "tok-1")
	if code != http.StatusOK || resp.CertPEM == "" {
		t.Fatalf("enrolment answered %d %+v", code, resp)
	}
	cert, err := parseFirstCertificatePEM([]byte(resp.CertPEM))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := ledger.DeviceKeyOf("laptop-key"); got == "" || got != enroll.DeviceKeySHA256(cert) {
		t.Fatalf("the Edge recorded %q for a certificate with key %q", got, enroll.DeviceKeySHA256(cert))
	}
}
