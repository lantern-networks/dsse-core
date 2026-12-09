package main

import (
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
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegionalTargetsAreNamedAndDialledApart(t *testing.T) {
	got, err := parseRegionalTargets(" https://region-a-control-plane-a.admin.example.test@10.0.1.5:443 ,https://region-a-node-b-control-plane-a.admin.example.test@10.0.1.6:443")
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if got[0].base != "https://region-a-control-plane-a.admin.example.test:443" || got[0].dial != "10.0.1.5:443" {
		t.Fatalf("first target %+v", got[0])
	}
	for _, bad := range []string{"region-a.admin.example.test@10.0.1.5:443", "https://@10.0.1.5:443", "https://name@10.0.1.5", "https://a/b@10.0.1.5:443"} {
		if _, err := parseRegionalTargets(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if got, err := parseRegionalTargets(""); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
}

// The first target that answers is used; one that fails is passed over, and is preferred again once it answers.
func TestARegionsControlPlaneIsPreferredAndPassedOverWhileItFails(t *testing.T) {
	var aFails atomic.Bool
	aFails.Store(true)
	var aHits, bHits atomic.Int64
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aHits.Add(1)
		if aFails.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bHits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer b.Close()
	_, aPort, _ := net.SplitHostPort(strings.TrimPrefix(a.URL, "http://"))
	_, bPort, _ := net.SplitHostPort(strings.TrimPrefix(b.URL, "http://"))
	targets := []regionalTarget{
		{base: "http://cp-a.admin.example.test:" + aPort, host: "cp-a.admin.example.test:" + aPort, dial: "127.0.0.1:" + aPort},
		{base: "http://cp-b.admin.example.test:" + bPort, host: "cp-b.admin.example.test:" + bPort, dial: "127.0.0.1:" + bPort},
	}
	now := time.Now()
	r := newRegionalRouter(targets, &http.Transport{})
	r.now = func() time.Time { return now }
	client := &http.Client{Transport: r}
	post := func() {
		resp, err := client.Post(r.current()+"/audit-ingest", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if r.current() != targets[0].base {
		t.Fatalf("first choice %q", r.current())
	}
	post() // a answers 503
	if r.current() != targets[1].base {
		t.Fatalf("after a failed: %q, want b", r.current())
	}
	post()
	if aHits.Load() != 1 || bHits.Load() != 1 {
		t.Fatalf("hits a=%d b=%d", aHits.Load(), bHits.Load())
	}
	aFails.Store(false)
	now = now.Add(regionalTargetBackoff)
	if r.current() != targets[0].base {
		t.Fatalf("a was not tried again after its backoff: %q", r.current())
	}
	post()
	if aHits.Load() != 2 || r.current() != targets[0].base {
		t.Fatalf("a answered and is not preferred: hits %d, current %q", aHits.Load(), r.current())
	}
	// Every target failing leaves no regional choice: the records take the leader's path.
	b.Close()
	aFails.Store(true)
	post()
	resp, err := client.Post(targets[1].base+"/audit-ingest", "application/json", strings.NewReader("{}"))
	if err == nil {
		resp.Body.Close()
	}
	if got := r.current(); got != "" {
		t.Fatalf("all targets failing, current %q", got)
	}
}

// The regional shipper takes only the streams that are stored, and delivers them to its region's control plane.
func TestOnlyStoredRecordsShipToTheRegionsControlPlane(t *testing.T) {
	var got atomic.Int64
	var paths atomic.Value
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths.Store(r.URL.Path)
		got.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer cp.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(cp.URL, "http://"))
	targets := []regionalTarget{{base: "http://region-a-control-plane-a.admin.example.test:" + port,
		host: "region-a-control-plane-a.admin.example.test:" + port, dial: "127.0.0.1:" + port}}
	s, err := newRegionalAuditShipper(targets, "", "", "", filepath.Join(t.TempDir(), "regional.ndjson"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	hook := s.hook()
	if err := hook("audit.log.jsonl", []byte(`{"tenant_id":"t","event_id":"a1"}`)); err != nil {
		t.Fatal(err)
	}
	if err := hook("access.log.jsonl", []byte(`{"tenant_id":"t","event_id":"x1"}`)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for got.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if got.Load() != 1 {
		t.Fatalf("the region's control plane received %d request(s), want the access record only", got.Load())
	}
	if p, _ := paths.Load().(string); !strings.HasPrefix(p, "/audit-ingest") {
		t.Fatalf("posted to %q", p)
	}
	if leader := withoutStreams(defaultAuditShipStreams, regionalShipStreams); strings.Contains(strings.Join(leader, ","), "access.log.jsonl") ||
		!strings.Contains(strings.Join(leader, ","), "audit.log.jsonl") || !strings.Contains(strings.Join(leader, ","), "device_state.log.jsonl") {
		t.Fatalf("the leader's streams are %v", leader)
	}
}

// The records reach the region's control plane over HTTPS, the way the installer writes the target
// (https://<name>@<address>:<port>) and the way the shipper really dials (auditShipClient, which ends each
// connection with the certificate it presented): dialled at the address, asked for by name. The per-node name
// resolves nowhere — only the machine's door knows it — so a shipper that looked it up would never deliver.
// 2026-12-05 lab (E3): it did look it up, over HTTPS only, and every record took the leader's path.
func TestStoredRecordsReachTheRegionsControlPlaneOverHTTPSAtItsAddress(t *testing.T) {
	const name = "region-a-control-plane-a.admin.example.test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(51), Subject: pkix.Name{CommonName: "*.admin.example.test"}, DNSNames: []string{"*.admin.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	var got atomic.Int64
	var askedFor atomic.Value
	cp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		askedFor.Store(r.TLS.ServerName)
		got.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	cp.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	cp.StartTLS()
	defer cp.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(cp.URL, "https://"))
	if addrs, err := net.LookupHost(name); err == nil {
		t.Skipf("%s resolves here (%v); this test needs a name only the door knows", name, addrs)
	}

	targets, err := parseRegionalTargets("https://" + name + "@127.0.0.1:" + port)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newRegionalAuditShipper(targets, "", "", caFile, filepath.Join(t.TempDir(), "regional.ndjson"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	if err := s.hook()("access.log.jsonl", []byte(`{"tenant_id":"t","event_id":"x1"}`)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for got.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got.Load() != 1 {
		t.Fatalf("the region's control plane received %d request(s) over HTTPS; the record was not delivered at the target's address", got.Load())
	}
	if sni, _ := askedFor.Load().(string); sni != name {
		t.Fatalf("the door was asked for %q, want the per-node name %q (it routes by that name)", sni, name)
	}
	if cur := s.regional.current(); cur != "https://"+net.JoinHostPort(name, port) {
		t.Fatalf("after delivering, the shipper passes over its region's control plane (current %q)", cur)
	}
}
