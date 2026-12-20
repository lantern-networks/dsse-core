package main

import (
	"os"
	"strings"
)

// an_edge_that_serves_devices_from_its_main_listener.go — which certificate devices see, on an Edge that has no
// separate transport listener.
//
// ★★ THE EDGE'S OWN CERTIFICATE WAS FILED AS A MANAGEMENT CERTIFICATE (2026-12-14, the help walk on an
// installer-built deployment). The installer starts an Edge with -tls-cert=transport.crt and no
// -transport-tls-cert: devices reach it through the front door on the main listener, and the certificate they
// verify is the one that listener presents. The certificate map read only the -transport-tls-cert file, so on
// every installer deployment the Edge's device-facing certificate appeared as a second "management server
// certificate", and the card the help describes first — the certificate every device verifies — was on no
// screen. Other readers of the same question (servedTransportChain, the trust-refusal report) already fall back
// to the listener registry; the map now does too.

// mainListenerTransportCertificate finds, among the certificates this node's listeners present, the one that
// leafSHA256 names, and returns its registry name and the PEM of the file it is served from. ok is false when
// none matches or the file cannot be read — the map then simply has no such card, as before.
func mainListenerTransportCertificate(entries []certInventoryEntry, leafSHA256 string) (name string, pemBytes []byte, ok bool) {
	want := strings.ToLower(strings.TrimSpace(leafSHA256))
	if want == "" {
		return "", nil, false
	}
	for _, e := range entries {
		if strings.ToLower(strings.TrimSpace(e.FingerprintSHA256)) != want {
			continue
		}
		raw, err := os.ReadFile(e.CertFile)
		if err != nil || len(parseAllCerts(raw)) == 0 {
			return "", nil, false
		}
		return e.Name, raw, true
	}
	return "", nil, false
}
