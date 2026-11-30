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
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ★★★ 2026-11-27: with every certificate of a deployment ended, the machine that signs could not hand its renewals
// to a control plane presenting an ended certificate, and no machine could ask for its own; the deployment stayed
// stopped. The renewal exchange goes on with a control plane whose certificate has ended — and only ended.

type testAuthority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestAuthority(t *testing.T, name string) testAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-48 * time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testAuthority{cert, key}
}

// serverLeaf is a server certificate of the authority for 127.0.0.1 (or for names, when given), valid from..until.
func serverLeaf(t *testing.T, signer *x509.Certificate, signerKey *ecdsa.PrivateKey, from, until time.Time, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "control plane"}, NotBefore: from, NotAfter: until,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if len(names) == 0 {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.DNSNames = names
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func controlPlanePresenting(t *testing.T, leaf tls.Certificate, handler http.Handler) *httptest.Server {
	t.Helper()
	if handler == nil {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func dirTrusting(t *testing.T, authority *x509.Certificate) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "deployment-anchor.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestTheRenewalExchangeGoesOnWithAControlPlaneWhoseCertificateEnded(t *testing.T) {
	ours, theirs := newTestAuthority(t, "this deployment"), newTestAuthority(t, "another deployment")
	dir := dirTrusting(t, ours.cert)
	now := time.Now()
	get := func(client *http.Client, url string) error {
		resp, err := client.Get(url)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	for _, tc := range []struct {
		name    string
		leaf    tls.Certificate
		reached bool
		says    bool
	}{
		{"a certificate that is valid", serverLeaf(t, ours.cert, ours.key, now.Add(-time.Hour), now.Add(time.Hour)), true, false},
		{"this deployment's certificate, ended", serverLeaf(t, ours.cert, ours.key, now.Add(-24*time.Hour), now.Add(-time.Hour)), true, true},
		{"another deployment's certificate, ended", serverLeaf(t, theirs.cert, theirs.key, now.Add(-24*time.Hour), now.Add(-time.Hour)), false, false},
		{"another deployment's certificate, valid", serverLeaf(t, theirs.cert, theirs.key, now.Add(-time.Hour), now.Add(time.Hour)), false, false},
		{"this deployment's certificate for another name, ended", serverLeaf(t, ours.cert, ours.key, now.Add(-24*time.Hour), now.Add(-time.Hour), "elsewhere.example.test"), false, false},
		{"this deployment's certificate for another name, valid", serverLeaf(t, ours.cert, ours.key, now.Add(-time.Hour), now.Add(time.Hour), "elsewhere.example.test"), false, false},
		{"this deployment's certificate, not yet valid", serverLeaf(t, ours.cert, ours.key, now.Add(time.Hour), now.Add(24*time.Hour)), false, false},
	} {
		srv := controlPlanePresenting(t, tc.leaf, nil)
		var out bytes.Buffer
		client, err := renewalExchangeClient(dir, &out)
		if err != nil {
			t.Fatal(err)
		}
		err = get(client, srv.URL)
		if tc.reached != (err == nil) {
			t.Fatalf("%s: reached=%v, want %v (%v)", tc.name, err == nil, tc.reached, err)
		}
		if said := strings.Contains(out.String(), "certificate ended"); said != tc.says {
			t.Fatalf("%s: said %q", tc.name, out.String())
		}
		// Said once for a look, however many connections it makes.
		if tc.says {
			client.CloseIdleConnections()
			_ = get(client, srv.URL)
			if n := strings.Count(out.String(), "certificate ended"); n != 1 {
				t.Fatalf("%s: said %d times", tc.name, n)
			}
		}
	}
	// An authority that had itself ended when the certificate did is not "only ended".
	gone := newTestAuthority(t, "an authority that ended")
	gone.cert.NotAfter = now.Add(-12 * time.Hour)
	tmpl := *gone.cert
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &gone.key.PublicKey, gone.key)
	if err != nil {
		t.Fatal(err)
	}
	goneCert, _ := x509.ParseCertificate(der)
	srv := controlPlanePresenting(t, serverLeaf(t, goneCert, gone.key, now.Add(-24*time.Hour), now.Add(-time.Hour)), nil)
	client, err := renewalExchangeClient(dirTrusting(t, goneCert), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := get(client, srv.URL); err == nil {
		t.Fatal("a certificate whose authority had ended before it did was accepted")
	}
}

// Only the renewal exchange: the client everything else uses refuses an ended certificate as it always has.
func TestNoOtherClientAcceptsAnEndedCertificate(t *testing.T) {
	ours := newTestAuthority(t, "this deployment")
	dir := dirTrusting(t, ours.cert)
	srv := controlPlanePresenting(t, serverLeaf(t, ours.cert, ours.key, time.Now().Add(-24*time.Hour), time.Now().Add(-time.Hour)), nil)
	client, err := deploymentClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := client.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("the deployment's ordinary client accepted an ended certificate")
	}
	// And the exchange's client is built in one place and used by the look alone.
	for _, file := range mustGoFilesOfThisPackage(t) {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		n := strings.Count(string(raw), "renewalExchangeClient(")
		switch file {
		case "renewals_reach_a_control_plane_whose_certificate_ended.go", "certificate_renewal.go":
			if n != 1 {
				t.Fatalf("%s mentions the exchange's client %d times", file, n)
			}
		default:
			if n != 0 {
				t.Fatalf("%s uses the client that accepts an ended certificate", file)
			}
		}
	}
}

func mustGoFilesOfThisPackage(t *testing.T) []string {
	t.Helper()
	all, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range all {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	return out
}

// The whole look, against a control plane whose certificate has ended: the machine that signs hands its renewals in,
// and says what it met.
func TestALateDeploymentStillHandsItsRenewalsIn(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	installFromPlan(t, "../../docs/plans/three-regions.json", source)
	signer := mustHandInSigner(t, source)
	var mu sync.Mutex
	handed := 0
	// Ended a moment ago, and issued within its authority's own life (the deployment was made just now).
	if !signer.root.NotBefore.Before(time.Now().Add(-10 * time.Minute)) {
		t.Fatalf("the deployment's root begins %s, too late to have issued a certificate that has ended", signer.root.NotBefore)
	}
	cp := controlPlanePresenting(t, serverLeaf(t, signer.root, signer.key.(*ecdsa.PrivateKey), signer.root.NotBefore, time.Now().Add(-time.Minute)),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Renewals []string `json:"renewals"`
			}
			if readSignedHandIn(signer.root, r, &body) {
				mu.Lock()
				handed += len(body.Renewals)
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
				return
			}
			http.NotFound(w, r)
		}))
	var out bytes.Buffer
	if err := renewAndTakeUp(context.Background(), source, cp.URL, "", "", time.Now().UTC().Add(time.Minute), true, &out); err != nil {
		t.Fatalf("the look against a control plane whose certificate ended: %v\n%s", err, out.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if handed == 0 || !strings.Contains(out.String(), "the control plane's certificate ended") || !strings.Contains(out.String(), "handed ") {
		t.Fatalf("handed %d certificate(s); the look said:\n%s", handed, out.String())
	}
}

// ClickHouse and its Keeper read a copy of the member certificate made when they start. The entrypoint looks again:
// a renewal is written over the copy in place and the configuration is touched, which is what makes both read it.
func TestTheLogStoreReadsARenewedMemberCertificateWhileRunning(t *testing.T) {
	raw, err := os.ReadFile(clickhouseEntrypointFile)
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	start := strings.Index(script, "watch_member_certificate() {")
	if start < 0 {
		t.Fatal("the entrypoint does not look at the member certificate again")
	}
	end := strings.Index(script[start:], "\n}\n")
	fn := script[start : start+end+3]
	// Both processes are started with the look running, each on the configuration file it reads.
	for _, order := range [][2]string{
		{"watch_member_certificate \"$keeper_conf\" &", "exec clickhouse su clickhouse:clickhouse clickhouse-keeper"},
		{"watch_member_certificate \"$conf\" &", "exec /entrypoint.sh \"$@\""},
	} {
		a, b := strings.LastIndex(script, order[0]), strings.LastIndex(script, order[1])
		if a < 0 || b < 0 || a > b {
			t.Fatalf("%q is not started before %q", order[0], order[1])
		}
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh to run the entrypoint's look with")
	}
	deployment, tlsDir := t.TempDir(), t.TempDir()
	conf := filepath.Join(tlsDir, "config.xml")
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(deployment, "store-member.pem"), "the certificate at start\n", 0o644)
	write(filepath.Join(tlsDir, "member.pem"), "the certificate at start\n", 0o640)
	write(conf, "<clickhouse/>\n", 0o644)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(conf, old, old); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(filepath.Join(tlsDir, "member.pem"))
	run := func(wait string) string {
		t.Helper()
		body := strings.ReplaceAll(fn, "/deployment/", deployment+"/") + "\nwatch_member_certificate \"$1\" &\nw=$!\nsleep " + wait + "\nkill $w\n"
		cmd := exec.Command("sh", "-c", body, "sh", conf)
		cmd.Env = append(os.Environ(), "tls="+tlsDir, "DSSE_LOG_STORE_CERTIFICATE_LOOK_SECONDS=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("the look: %v\n%s", err, out)
		}
		return string(out)
	}
	// Nothing renewed: nothing is written and the configuration is left alone.
	if out := run("2.5"); strings.Contains(out, "renewed") {
		t.Fatalf("a certificate that did not change was taken for a renewal: %s", out)
	}
	if info, _ := os.Stat(conf); !info.ModTime().Equal(old) {
		t.Fatal("the configuration was touched with nothing renewed")
	}
	write(filepath.Join(deployment, "store-member.pem"), "the renewed certificate\n", 0o644)
	if out := run("2.5"); !strings.Contains(out, "the member certificate was renewed") {
		t.Fatalf("the renewal was not noticed: %s", out)
	}
	got, _ := os.ReadFile(filepath.Join(tlsDir, "member.pem"))
	after, _ := os.Stat(filepath.Join(tlsDir, "member.pem"))
	if string(got) != "the renewed certificate\n" || !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Fatalf("the copy: %q, same file %v, mode %v (was %v)", got, os.SameFile(before, after), after.Mode(), before.Mode())
	}
	if info, _ := os.Stat(conf); !info.ModTime().After(old) {
		t.Fatal("the configuration was not touched, so neither process would read the renewed certificate")
	}
}
