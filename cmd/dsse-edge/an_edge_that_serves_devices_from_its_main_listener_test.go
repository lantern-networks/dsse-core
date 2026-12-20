package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// On an installer-built Edge the device-facing certificate is the main listener's. The map shows it as the Edge's
// own certificate, once, and not as a management certificate.
func TestAnEdgeThatServesDevicesFromItsMainListenerShowsItsOwnCertificate(t *testing.T) {
	dir := t.TempDir()
	transportPEM := testCertPEM(t, "agents.region-a.example.test")
	file := filepath.Join(dir, "transport.crt")
	if err := os.WriteFile(file, transportPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	leaf := parseAllCerts(transportPEM)[0]
	sum := sha256.Sum256(leaf.Raw)
	entries := []certInventoryEntry{{Name: "transport", CertFile: file, Subject: "CN=agents.region-a.example.test",
		FingerprintSHA256: hex.EncodeToString(sum[:])}}

	name, pemBytes, ok := mainListenerTransportCertificate(entries, certFingerprint(leaf))
	if !ok || name != "transport" || len(parseAllCerts(pemBytes)) != 1 {
		t.Fatalf("the main listener's certificate was not found: ok=%v name=%q", ok, name)
	}
	if _, _, ok := mainListenerTransportCertificate(entries, "00"); ok {
		t.Fatal("a fingerprint no listener presents was answered")
	}

	inv := buildPKICertificateInventory(pkiCertInventoryInput{
		Now:               time.Now(),
		ComponentCerts:    entries,
		MainListen:        "0.0.0.0:8443",
		TransportCertPEM:  pemBytes,
		TransportCertName: name,
		TransportListen:   "0.0.0.0:8443",
	})
	server := findItem(t, inv, "transport_server")
	if server.CertName != "transport" || len(server.PresentedAt) != 1 || server.PresentedAt[0] != "0.0.0.0:8443" {
		t.Fatalf("the Edge's certificate should name its file and the main listener: %+v", server)
	}
	for _, it := range inv.Items {
		if it.Role == "component_server" {
			t.Fatalf("the device-facing certificate is also listed as a management certificate: %+v", it)
		}
	}
}

// The region link is listed one peer per address, and wss:// says it is encrypted.
func TestTheRegionLinkIsListedPeerByPeer(t *testing.T) {
	addrs, enc := meshPeerAddresses("region-b=wss://agents.region-b.example.test/mesh/ingress/tunnel;region-c=wss://agents.region-c.example.test/mesh/ingress/tunnel")
	if len(addrs) != 2 || addrs[0] != "wss://agents.region-b.example.test/mesh/ingress/tunnel" || enc != "yes" {
		t.Fatalf("got %v encrypted=%q", addrs, enc)
	}
	if _, enc := meshPeerAddresses("region-b=ws://agents.region-b.example.test/mesh/ingress/tunnel"); enc != "no" {
		t.Fatalf("a ws:// peer must read as not encrypted, got %q", enc)
	}
	if addrs, _ := meshPeerAddresses("not a peer list"); len(addrs) != 1 || addrs[0] != "not a peer list" {
		t.Fatalf("a value the parser refuses should be shown as it was, got %v", addrs)
	}
}
