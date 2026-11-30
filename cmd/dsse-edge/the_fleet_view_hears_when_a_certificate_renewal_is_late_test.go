package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/certreload"
)

func certificateFileForTest(t *testing.T, dir, name string, notBefore, notAfter time.Time) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// B4 (2026-11-21): a node tells the fleet view when the first of the certificates it presents ends, and whether one
// of them is late for renewal — and the report it sends carries both.
func TestTheFleetViewHearsWhenACertificateRenewalIsLate(t *testing.T) {
	dir, now := t.TempDir(), time.Now().UTC()
	onTime := certificateFileForTest(t, dir, "on-time", now.Add(-24*time.Hour), now.Add(364*24*time.Hour))
	late := certificateFileForTest(t, dir, "late", now.Add(-300*24*time.Hour), now.Add(65*24*time.Hour))
	ends, overdue := presentedCertificatesState([]string{onTime, filepath.Join(dir, "gone.crt")}, now)
	if ends == nil || overdue || ends.Sub(now) < 363*24*time.Hour {
		t.Fatalf("a node whose certificates are on time: ends=%v overdue=%v", ends, overdue)
	}
	ends, overdue = presentedCertificatesState([]string{onTime, late}, now)
	if ends == nil || !overdue || ends.Sub(now) > 66*24*time.Hour {
		t.Fatalf("a node with a late renewal: ends=%v overdue=%v", ends, overdue)
	}

	certreload.NotePresented(late)
	var got fleetConfigReport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	reporter := &fleetConfigReporter{url: srv.URL, token: "t", client: srv.Client(), regionID: "region-a", nodeID: "n"}
	if err := reporter.report(context.Background(), fleetConfigReport{}); err != nil {
		t.Fatal(err)
	}
	if !got.CertificateRenewalOverdue || got.CertificateEndsAt == nil {
		t.Fatalf("the report did not carry the late renewal: %+v", got)
	}
}
