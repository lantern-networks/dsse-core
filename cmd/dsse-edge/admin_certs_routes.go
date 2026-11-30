package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lantern-networks/dsse-core/certreload"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/logs"
)

// Management-plane served-certificate admin routes (list, guarded hot rotation, S7
// versions/rollback). // Moved verbatim out of newServerWithConfig (Phase 2 route-registration split,
//
// Takes serverConfig whole: the rotation guard judges against the node's full
// served-material configuration.
func registerCertsAdminRoutes(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, config serverConfig, evaluator decision.Evaluator, writer *logs.Writer) {
	mux.HandleFunc("GET /admin/certs", adminEndpoint("admin.certs.read", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"certs": certInventory()})
	}))
	mux.HandleFunc("PUT /admin/certs/{name}", adminEndpoint("admin.certs.write", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CertPEM string `json:"cert_pem"`
			KeyPEM  string `json:"key_pem"`
		}
		if err := decodeLimitedJSONBody(w, r, &req, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
			return
		}
		// Would a DEVICE accept this? Checked BEFORE anything is written, through the same guard the
		// rollback path uses. Validity and key-match — all this path used to check — accepted the
		// certificate that stranded the fleet for 47 minutes on 2026-07-31.
		if verr := guardServedCertificateChange(config, r.PathValue("name"), req.CertPEM); verr != nil {
			writeError(w, http.StatusBadRequest, verr)
			return
		}
		// ★ AND THE PAIR ITSELF, BEFORE THE ONE SERVED IS KEPT (eighteenth review of 2026-11-20). The certificate in
		// force was kept to roll back to, and only then was the candidate's key matched to it: every refused attempt
		// added a version, a copy of the same key.
		if verr := aServablePair(req.CertPEM, req.KeyPEM, time.Now()); verr != nil {
			writeError(w, http.StatusBadRequest, verr)
			return
		}
		certRotationMu.Lock()
		defer certRotationMu.Unlock()
		if _, err := retainTheServedCertificate(r, r.PathValue("name"), "retained before it was replaced"); err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("the certificate being served could not be kept to roll back to; no replacement applied: %w", err))
			return
		}
		entry, err := rotateNamedCertLocked(r.PathValue("name"), req.CertPEM, req.KeyPEM, time.Now())
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// The versions record WHAT this node now serves; they do not record who put it there. For the
		// certificate a component presents, both questions get asked, and only one had an answer.
		recordPKIMaterialChange(writer, r, evaluator, adminTenantIDFromRequest(r),
			"certificate_replaced", "certificate", r.PathValue("name"),
			"The certificate this node serves was replaced. The previous version is kept on this node and can be rolled back.",
			map[string]any{
				"subject":            entry.Subject,
				"not_after":          entry.NotAfter,
				"fingerprint_sha256": entry.FingerprintSHA256,
				"dns_names":          entry.DNSNames,
				"ip_addresses":       entry.IPAddresses,
			})
		writeJSON(w, http.StatusOK, entry)
	}))
	// S7: certificate history + rollback (a bad rotation that locks out peers can be reverted), kept on this node
	// (a_certificates_history_stays_on_its_node.go): listed without key or PEM, rolled back to here.
	mux.HandleFunc("GET /admin/certs/{name}/versions", adminEndpoint("admin.certs.read", func(w http.ResponseWriter, r *http.Request) {
		certFile, _, err := servedCertificateFiles(r.PathValue("name"))
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		versions, err := listRetainedCertificates(certFile, r.PathValue("name"))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// The node that answered: a version is this node's, and is rolled back to here only (servingNodeName); and the
		// certificate served as the list was read, which a rollback names back (nineteenth review of 2026-11-20).
		writeJSON(w, http.StatusOK, map[string]any{"versions": versions, "node": servingNodeName(),
			"current_fingerprint_sha256": servedFingerprint(r.PathValue("name"))})
	}))
	mux.HandleFunc("POST /admin/certs/{name}/rollback", adminEndpoint("admin.certs.write", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			VersionNo         int64  `json:"version_no"`
			Node              string `json:"node"`
			FingerprintSHA256 string `json:"fingerprint_sha256"`
			// CurrentFingerprintSHA256 is the certificate served when the versions were listed.
			CurrentFingerprintSHA256 string `json:"current_fingerprint_sha256"`
		}
		if err := decodeLimitedJSONBody(w, r, &body, maxEdgeRuntimeJSONBodyBytes); err != nil || body.VersionNo <= 0 {
			writeError(w, http.StatusBadRequest, fmt.Errorf("a positive version_no is required"))
			return
		}
		// ★ THE VERSION IS NAMED BY THE NODE THAT LISTED IT AND ITS FINGERPRINT (eighteenth review of 2026-11-20). Versions
		// are numbered on each node, and the door a Console asks through serves whichever node leads: a number read
		// from one node and sent after leadership moved rolled another node back to its own version of that number.
		if strings.TrimSpace(body.Node) == "" || strings.TrimSpace(body.FingerprintSHA256) == "" || strings.TrimSpace(body.CurrentFingerprintSHA256) == "" {
			writeError(w, http.StatusBadRequest, fmt.Errorf("a rollback names the node that listed the version, its "+
				"fingerprint_sha256, and the current_fingerprint_sha256 served as it was listed"))
			return
		}
		if strings.TrimSpace(body.Node) != servingNodeName() {
			writeError(w, http.StatusConflict, fmt.Errorf("the versions were listed by another node; list them again and roll back from that list"))
			return
		}
		name := r.PathValue("name")
		certFile, _, err := servedCertificateFiles(name)
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		snap, ok, err := retainedCertificateVersion(certFile, name, body.VersionNo)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, fmt.Errorf("version %d is not kept on this node", body.VersionNo))
			return
		}
		if !strings.EqualFold(snap.FingerprintSHA256, strings.TrimSpace(body.FingerprintSHA256)) {
			writeError(w, http.StatusConflict, fmt.Errorf("version %d on this node is another certificate than the one listed; list the versions again", body.VersionNo))
			return
		}
		// A stored version was acceptable when it was stored; acceptability is relative to the trust
		// distribution of the MOMENT. The certificate that caused the 2026-07-31 outage is itself a
		// version, and an anchor withdrawn since leaves an older one verifiable by nobody — so rollback
		// is admitted on today's terms, not on the terms it was saved under.
		if verr := guardServedCertificateChange(config, name, snap.CertPEM); verr != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("rollback refused: %w", verr))
			return
		}
		if verr := aServablePair(snap.CertPEM, snap.KeyPEM, time.Now()); verr != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("rollback refused: %w", verr))
			return
		}
		certRotationMu.Lock()
		defer certRotationMu.Unlock()
		// ★ FROM THE LIST AS IT STOOD (nineteenth review of 2026-11-20). An administrator who read the versions, while
		// another replaced the certificate, rolled back over that replacement. The rollback names the certificate served
		// when the list was read, and is refused, under the rotation's lock, when another is served now.
		if !strings.EqualFold(servedFingerprint(name), strings.TrimSpace(body.CurrentFingerprintSHA256)) {
			writeError(w, http.StatusConflict, fmt.Errorf("the certificate served has changed since the versions were listed; list them again"))
			return
		}
		if _, err := retainTheServedCertificate(r, name, fmt.Sprintf("retained before rolling back to version %d", body.VersionNo)); err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("the certificate being served could not be kept before the rollback; no replacement applied: %w", err))
			return
		}
		entry, err := rotateNamedCertLocked(name, snap.CertPEM, snap.KeyPEM, time.Now())
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// ★★ BACK TO THE DEPLOYMENT'S PAIR, THE DEPLOYMENT'S NEWER RENEWAL IS TAKEN AT ONCE (0.5.0 candidate re-review):
		// a renewal that arrived while a replacement was served waits for this. The rollback stands either way; what
		// was served last is answered.
		tookRenewal := false
		if origin, ok := servedPairOriginFor(certFile); ok {
			outcome, _, terr := takeTheDeploymentsRenewal(origin.stateDir, origin.issuedCert, origin.issuedKey, time.Now().UTC())
			if terr != nil {
				log.Printf("★ served certificate %s: rolled back, and the deployment's newer pair could not be taken now (%v) — tried again at the next look", name, terr)
			}
			tookRenewal = outcome == servedTookIssued && terr == nil
		}
		// A rollback changes what this node presents, exactly as a replacement does, and it is the operation
		// reached for DURING an incident — the moment it matters most who did it. It was the one certificate
		// change with no record of its author.
		recordPKIMaterialChange(config.Writer, r, evaluator, adminTenantIDFromRequest(r),
			"certificate_rolled_back", "certificate", name,
			"The certificate this node serves was rolled back to an earlier version kept on this node.",
			map[string]any{
				"version":            body.VersionNo,
				"subject":            entry.Subject,
				"not_after":          entry.NotAfter,
				"fingerprint_sha256": entry.FingerprintSHA256,
			})
		writeJSON(w, http.StatusOK, map[string]any{"rolled_back_to": body.VersionNo, "certificate": entry,
			"took_deployment_renewal": tookRenewal, "served_fingerprint_sha256": servedFingerprint(name)})
	}))

	// Admin-managed steer exclusions (per tenant / device-group / device). The control plane is the authority;
	// the resolved set is later signed and delivered to the agent so the endpoint user cannot change it.
}

// servedCertificateFiles is the one pair of files the certificate named name is served from.
func servedCertificateFiles(name string) (certFile, keyFile string, err error) {
	selected, err := servedCertificateNamed(name)
	if err != nil {
		return "", "", err
	}
	return selected.CertFile(), selected.KeyFile(), nil
}

func servedCertificateNamed(name string) (*certreload.ReloadableCert, error) {
	var selected *certreload.ReloadableCert
	for _, c := range certreload.Registered() {
		if deriveCertName(c.CertFile()) != name {
			continue
		}
		if selected != nil && (filepath.Clean(selected.CertFile()) != filepath.Clean(c.CertFile()) || filepath.Clean(selected.KeyFile()) != filepath.Clean(c.KeyFile())) {
			return nil, fmt.Errorf("certificate name is ambiguous across backing files")
		}
		selected = c
	}
	if selected == nil {
		return nil, fmt.Errorf("no registered certificate with this name")
	}
	return selected, nil
}

// retainTheServedCertificate keeps, on this node, the certificate it serves under name before it is changed: the
// files it is served from, checked to be what is being served. The caller serializes this with the change.
func retainTheServedCertificate(r *http.Request, name, note string) (int64, error) {
	selected, err := servedCertificateNamed(name)
	if err != nil {
		return 0, err
	}
	cert, err := os.ReadFile(selected.CertFile())
	if err != nil {
		return 0, err
	}
	key, err := os.ReadFile(selected.KeyFile())
	if err != nil {
		return 0, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return 0, fmt.Errorf("current certificate backing files do not form a valid pair")
	}
	current := selected.Current()
	if current == nil || len(current.Certificate) != len(pair.Certificate) {
		return 0, fmt.Errorf("backing certificate differs from the serving certificate")
	}
	for i, der := range current.Certificate {
		if !bytes.Equal(der, pair.Certificate[i]) {
			return 0, fmt.Errorf("backing certificate differs from the serving certificate")
		}
	}
	return retainCertificate(selected.CertFile(), name, cert, key, principalIDForAudit(r), note, time.Now())
}

// servingNodeName is the name a node gives itself when it lists its certificates' versions, and that a rollback must
// name: the process's host — its container, in a deployment of containers — so two nodes on one machine are two.
func servingNodeName() string {
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return "this-node"
}

// servedFingerprint is the fingerprint of the certificate this node serves under name, or "" where it serves none.
func servedFingerprint(name string) string {
	selected, err := servedCertificateNamed(name)
	if err != nil {
		return ""
	}
	entry, ok := certEntryFor(selected)
	if !ok {
		return ""
	}
	return entry.FingerprintSHA256
}
