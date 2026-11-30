package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// clientCertificateWitness is a TLS server that asks for a client certificate, notes the serial each connection
// presents, and closes every connection so the next request makes a new one.
type clientCertificateWitness struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []int64
}

func newClientCertificateWitness(t *testing.T, reply string) *clientCertificateWitness {
	t.Helper()
	w := &clientCertificateWitness{}
	w.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			w.mu.Lock()
			w.got = append(w.got, r.TLS.PeerCertificates[0].SerialNumber.Int64())
			w.mu.Unlock()
		}
		rw.Header().Set("Connection", "close")
		_, _ = rw.Write([]byte(reply))
	}))
	w.srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	w.srv.StartTLS()
	t.Cleanup(w.srv.Close)
	return w
}

func (w *clientCertificateWitness) last() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.got) == 0 {
		return 0
	}
	return w.got[len(w.got)-1]
}

// renewableClientPairForTest writes a client pair and answers a function that renews its certificate in place.
func renewableClientPairForTest(t *testing.T, dir, name string, serial int64) (string, string, func(int64)) {
	t.Helper()
	_, keyPEM := rotationRecoveryPair(t, serial)
	certPath, keyPath := filepath.Join(dir, name+".pem"), filepath.Join(dir, name+"-key.pem")
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, []byte(renewalForTest(t, keyPEM, serial)), 0o644); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, func(next int64) {
		writeInPlaceForTest(t, certPath, renewalForTest(t, keyPEM, next))
		later := time.Now().Add(time.Duration(next) * time.Second)
		_ = os.Chtimes(certPath, later, later)
	}
}

func witnessAuthorityFileForTest(t *testing.T, dir string, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(dir, "witness-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// B4 (2026-11-21): the certificate an Edge ships its audit records with is renewed in place; the next connection
// presents the renewal, with no restart.
func TestTheAuditShipperPresentsARenewalAtTheNextConnection(t *testing.T) {
	dir := t.TempDir()
	witness := newClientCertificateWitness(t, "")
	certPath, keyPath, renew := renewableClientPairForTest(t, dir, "edge-identity", 40)
	s, err := newRemoteAuditShipper(witness.srv.URL, "tok", witnessAuthorityFileForTest(t, dir, witness.srv),
		[]string{"audit.log.jsonl"}, 64, "", certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	ship := func(want int64) {
		t.Helper()
		if err := s.hook()("audit.log.jsonl", []byte(`{"event":"x"}`)); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for witness.last() != want {
			if time.Now().After(deadline) {
				t.Fatalf("the shipper presented serial %d, want %d", witness.last(), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	ship(40)
	renew(41)
	ship(41)
}

// B4 (2026-11-21): the certificate a control plane asks the store for its quorum with is renewed in place; the next
// connection presents the renewal, with no restart.
func TestTheQuorumCheckPresentsARenewalAtTheNextConnection(t *testing.T) {
	dir := t.TempDir()
	reply, _ := json.Marshal(map[string]any{"members": []any{}})
	witnesses := []*clientCertificateWitness{newClientCertificateWitness(t, string(reply)), newClientCertificateWitness(t, string(reply)), newClientCertificateWitness(t, string(reply))}
	endpoints, _ := json.Marshal([]string{witnesses[0].srv.URL, witnesses[1].srv.URL, witnesses[2].srv.URL})
	certPath, keyPath, renew := renewableClientPairForTest(t, dir, "cp-quorum", 50)
	check, err := newCPQuorumCheck(string(endpoints), witnessAuthorityFileForTest(t, dir, witnesses[0].srv), certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = check(context.Background())
	if witnesses[0].last() != 50 {
		t.Fatalf("the quorum check presented serial %d, want 50", witnesses[0].last())
	}
	renew(51)
	_ = check(context.Background())
	for i, w := range witnesses {
		if w.last() != 51 {
			t.Fatalf("store member %d was presented serial %d after the renewal, want 51", i, w.last())
		}
	}
}
