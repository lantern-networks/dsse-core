package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
)

// A flow a device opens is judged by the rules and written to the access log, and CONNECT /steer-mux is the entrance
// that does both. Three earlier entrances under /network-extension/runtime-copy/ took a destination from an enrolled
// device and opened it without asking a rule and without an access-log line. No released agent uses them (macOS and
// Windows 0.5.0 to 0.5.5 open /steer-mux), so they are gone: an enrolled device that asks for one is answered 404,
// and nothing is opened for it.
func TestADeviceFlowEntersOnlyWhereItIsJudged(t *testing.T) {
	tenant, device := "judged-entrance-test", "judged-entrance-device"
	bundle := model.PolicyBundle{TenantID: tenant}
	devices := devicestore.NewStore()
	if _, err := devices.Register(model.Device{ID: device, TenantID: tenant, DeviceTrustLevel: "managed"}, bundle, time.Now()); err != nil {
		t.Fatal(err)
	}
	ledger := enrolledinventory.NewLedger()
	if _, err := ledger.Enroll(device, tenant, "", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// No rule allows anything: whatever is opened for this device was opened without a decision.
	server := newServerWithConfig(serverConfig{Writer: writer, PolicyStore: policy.NewStore(nil), DeviceStore: devices, EnrolledLedger: ledger,
		Evaluator: decision.Evaluator{PolicyBundle: bundle}})
	cert := leafWithCN(t, device)
	asTheDevice := func(req *http.Request) *http.Request {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		return req
	}
	body := `{"schema_version":"network_extension_runtime_copy_round_trip_request.v1","tenant_id":"` + tenant +
		`","request_id":"r1","application_id":"a","destination_host":"192.0.2.10","destination_port":22,"upstream_payload_b64":"aGk="}`
	session := strings.Replace(strings.Replace(body, "round_trip_request", "session_request", 1), `"request_id"`, `"operation":"open","request_id"`, 1)
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, "/network-extension/runtime-copy/tunnel", ""},
		{http.MethodConnect, "/network-extension/runtime-copy/tunnel", ""},
		{http.MethodPost, "/network-extension/runtime-copy/tunnel", ""},
		{http.MethodPost, "/network-extension/runtime-copy/session", session},
		{http.MethodPost, "/network-extension/runtime-copy/round-trip", body},
	} {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			req := asTheDevice(httptest.NewRequest(c.method, c.path, strings.NewReader(c.body)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-DSSE-NE-Tunnel-Tenant", tenant)
			req.Header.Set("X-DSSE-NE-Tunnel-Host", "192.0.2.10")
			req.Header.Set("X-DSSE-NE-Tunnel-Port", "22")
			w := newHijackableCONNECTResponseWriter()
			t.Cleanup(w.close)
			done := make(chan struct{})
			go func() { defer close(done); server.ServeHTTP(w, req) }()
			established := make(chan string, 1)
			go func() {
				line, _ := bufio.NewReader(w.clientConn).ReadString('\n')
				established <- line
			}()
			select {
			case line := <-established:
				t.Fatalf("the entrance took the connection over and answered %q before any rule was asked", strings.TrimSpace(line))
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the request was neither answered nor refused")
			}
			if w.hijacked {
				t.Fatal("the entrance took the connection over")
			}
			if w.statusCode != http.StatusNotFound {
				t.Fatalf("status %d, body %q: an enrolled device's request for this entrance must find nothing there", w.statusCode, w.body.String())
			}
		})
	}
	// Nothing in the product hands one of these paths to a mux again.
	for _, dir := range []string{".", "../../edgeplane"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no source read in %s: %v", dir, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{`"/network-extension/runtime-copy/tunnel"`, `"/network-extension/runtime-copy/session"`, `"/network-extension/runtime-copy/round-trip"`} {
				if strings.Contains(string(src), name) && !strings.Contains(f, "network_extension_snapshot_publisher.go") {
					t.Errorf("%s names %s", f, name)
				}
			}
		}
	}
}
