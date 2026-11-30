package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/certrenewal"
)

// deployment_certificate_renewals.go — where the deployment's renewed certificates wait for the machines that use
// them (B4, option 1, decided 2026-11-21).
//
// The machine that minted the deployment signs the same public keys again before they expire
// (certrenewal.Resign) and hands the renewed certificates to the control plane. Every machine asks for the renewal
// of each certificate it holds, by its public key, and takes it up only where it is its own key under the same
// authority, valid now and lasting longer (certrenewal.Adoptable). A renewed certificate is not a secret — it is
// what a TLS handshake presents to anyone — so it is answered to whoever names its key; handing them in takes the
// deployment root's signature (or an operator). The minting machine hands every renewal in on each run, so a control
// plane that keeps them in memory only is filled again within a day.
//
// restart-durability: cp_durable — kept in the shared database where there is one; otherwise in this process, and
// handed in again by the minting machine's next run.
// populated-by: assertion
type deploymentCertificateRenewals struct {
	mu        sync.Mutex
	persister blobstore.Persister
	state     renewalState // with no persister
	// rootPath is the deployment's root a hand-in must be signed by; empty takes -deployment-certificate-hand-in-root.
	rootPath string
}

// deploymentCertificateHandInRootFlag is where a control plane reads the deployment's root, against which the minting
// machine's hand-in is checked. Every control plane's container carries the deployment's anchor at this path.
var deploymentCertificateHandInRootFlag = flag.String("deployment-certificate-hand-in-root", "/deployment/deployment-anchor.pem",
	"control plane: the deployment's root (its anchor). The renewed certificates the minting machine hands in are kept only when this root signed the hand-in (certrenewal.SignHandIn)")

// handInRoots reads the deployment's root afresh for each hand-in: a file this small costs nothing to read, and an
// anchor that changes is taken up without a restart.
func (s *deploymentCertificateRenewals) handInRoots() ([]*x509.Certificate, error) {
	path := s.rootPath
	if path == "" {
		path = *deploymentCertificateHandInRootFlag
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the deployment's root (%s): %w", path, err)
	}
	var roots []*x509.Certificate
	for rest := raw; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the deployment's root (%s) is unreadable: %w", path, err)
		}
		if c.IsCA {
			roots = append(roots, c)
		}
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("the deployment's root (%s) holds no authority", path)
	}
	return roots, nil
}

// renewalState is what the control plane keeps: the renewals by public key, and the keys the deployment withdrew.
//
// ★★ A WITHDRAWAL IS KEPT FOR GOOD, IN THE SAME RECORD AS THE RENEWALS (0.5.0 candidate re-review). It was applied
// to the request that carried it and forgotten: a hand-in that arrived later — delayed, or sent again — put the
// revoked key's renewal back, and the machines took it up. A withdrawn key's renewal is refused from then on, and
// never answered; a revoked key is never valid again, so nothing removes a withdrawal.
type renewalState struct {
	Renewals  map[string]string `json:"renewals"`
	Withdrawn map[string]bool   `json:"withdrawn,omitempty"`
}

func decodeRenewalState(raw []byte) (renewalState, error) {
	st := renewalState{Renewals: map[string]string{}, Withdrawn: map[string]bool{}}
	if t := strings.TrimSpace(string(raw)); t == "" || t == "{}" {
		return st, nil
	}
	var stored renewalState
	if err := json.Unmarshal(raw, &stored); err != nil {
		return renewalState{}, fmt.Errorf("the renewed certificates are unreadable: %w", err)
	}
	for k, v := range stored.Renewals {
		st.Renewals[k] = v
	}
	for k, v := range stored.Withdrawn {
		if v {
			st.Withdrawn[k] = true
		}
	}
	return st, nil
}

func (st renewalState) encode() ([]byte, error) {
	return json.Marshal(st)
}

// renewedCertificate is one renewal: the certificate and the authority that issued it, as PEM.
type renewedCertificate struct {
	PublicKeySHA256 string    `json:"public_key_sha256"`
	Subject         string    `json:"subject"`
	NotAfter        time.Time `json:"not_after"`
	ChainPEM        string    `json:"chain_pem"`
}

func newDeploymentCertificateRenewals(p blobstore.Persister) *deploymentCertificateRenewals {
	return &deploymentCertificateRenewals{persister: p, state: renewalState{Renewals: map[string]string{}, Withdrawn: map[string]bool{}}}
}

// parseRenewedChain reads a renewal: exactly a certificate that is no authority, followed by the authority that signed
// it — and answers it again as PEM made from those two certificates alone.
//
// ★★ NOTHING BUT THE TWO CERTIFICATES IS KEPT OR ANSWERED (0.5.0 candidate review). Blocks of any other kind
// were skipped while the chain was checked, and the text handed in was then kept and answered whole: a PEM that also
// held a private key — an operator's paste of the certificate and its key together — would have been handed to
// whoever named the public key. Any other block, or anything outside the blocks, is refused, and what is kept and
// answered is made from the verified certificates; a chain kept before this rule is answered the same way.
func parseRenewedChain(chainPEM string) (*x509.Certificate, *x509.Certificate, string, error) {
	return readRenewedChain(chainPEM, true)
}

// parseKeptChain reads a chain already kept: its certificates alone, whatever else a value kept before the rule held.
func parseKeptChain(chainPEM string) (*x509.Certificate, *x509.Certificate, string, error) {
	return readRenewedChain(chainPEM, false)
}

func readRenewedChain(chainPEM string, strict bool) (*x509.Certificate, *x509.Certificate, string, error) {
	var certs []*x509.Certificate
	rest := []byte(chainPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			if !strict {
				continue
			}
			return nil, nil, "", fmt.Errorf("a renewal holds certificates only, and this one holds a %q block", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, "", fmt.Errorf("a certificate in the chain is unreadable: %w", err)
		}
		certs = append(certs, c)
	}
	if strict && len(strings.TrimSpace(string(rest))) != 0 {
		return nil, nil, "", errors.New("a renewal holds certificates only, and this one holds text outside them")
	}
	if len(certs) != 2 {
		return nil, nil, "", errors.New("a renewal is the certificate followed by the authority that signed it, and nothing else")
	}
	leaf, issuer := certs[0], certs[1]
	if leaf.IsCA {
		return nil, nil, "", errors.New("an authority is not renewed this way")
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		return nil, nil, "", fmt.Errorf("the certificate is not signed by the authority that follows it: %w", err)
	}
	canonical := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw}))
	return leaf, issuer, canonical, nil
}

func (s *deploymentCertificateRenewals) loadLocked() (renewalState, error) {
	if s.persister == nil {
		return s.state, nil
	}
	raw, err := s.persister.Load()
	if err != nil {
		return renewalState{}, err
	}
	return decodeRenewalState(raw)
}

// Hand takes renewed certificates in. Each is kept for its public key where it lasts longer than the one kept. The keys
// in withdrawn — keys the deployment revoked (0.5.0 candidate review) — have their renewal removed and are kept as
// withdrawn: a renewal handed in for one of them, in the same call or any later one, is not kept.
func (s *deploymentCertificateRenewals) Hand(ctx context.Context, chains, withdrawn []string) (int, error) {
	gone := map[string]bool{}
	for _, k := range withdrawn {
		k = strings.ToLower(strings.TrimSpace(k))
		if len(k) != 64 || strings.Trim(k, "0123456789abcdef") != "" {
			return 0, errors.New("a withdrawn key is named by its SHA-256, in hex")
		}
		gone[k] = true
	}
	type accepted struct {
		key, chain string
		notAfter   time.Time
	}
	var in []accepted
	for i, chain := range chains {
		leaf, _, canonical, err := parseRenewedChain(chain)
		if err != nil {
			return 0, fmt.Errorf("renewal %d: %w", i+1, err)
		}
		in = append(in, accepted{certrenewal.PublicKeySHA256(leaf), canonical, leaf.NotAfter})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	merge := func(st renewalState) int {
		changed := 0
		for k := range gone {
			if !st.Withdrawn[k] {
				st.Withdrawn[k] = true
				changed++
			}
			if _, ok := st.Renewals[k]; ok {
				delete(st.Renewals, k)
				changed++
			}
		}
		for _, a := range in {
			if st.Withdrawn[a.key] {
				continue
			}
			if prev, ok := st.Renewals[a.key]; ok {
				if old, _, _, err := parseKeptChain(prev); err == nil && !a.notAfter.After(old.NotAfter) {
					continue
				}
			}
			st.Renewals[a.key] = a.chain
			changed++
		}
		return changed
	}
	if s.persister == nil {
		return merge(s.state), nil
	}
	changed := 0
	if shared, ok := s.persister.(interface {
		UpdateContext(context.Context, func([]byte) ([]byte, error)) error
	}); ok {
		err := shared.UpdateContext(ctx, func(raw []byte) ([]byte, error) {
			st, err := decodeRenewalState(raw)
			if err != nil {
				return nil, err
			}
			changed = merge(st)
			return st.encode()
		})
		return changed, err
	}
	st, err := s.loadLocked()
	if err != nil {
		return 0, err
	}
	changed = merge(st)
	raw, err := st.encode()
	if err != nil {
		return 0, err
	}
	return changed, s.persister.Save(raw)
}

// Renewal is the renewal kept for a public key; a withdrawn key has none.
func (s *deploymentCertificateRenewals) Renewal(publicKeySHA256 string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadLocked()
	if err != nil {
		return "", false, err
	}
	key := strings.ToLower(strings.TrimSpace(publicKeySHA256))
	chain, ok := st.Renewals[key]
	if !ok || st.Withdrawn[key] {
		return "", false, nil
	}
	_, _, canonical, perr := parseKeptChain(chain)
	if perr != nil {
		return "", false, nil // a value that is not exactly a renewal is not answered
	}
	return canonical, true, nil
}

// List is every renewal kept, soonest to expire first; a withdrawn key's is not listed.
func (s *deploymentCertificateRenewals) List() ([]renewedCertificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadLocked()
	if err != nil {
		return nil, err
	}
	out := make([]renewedCertificate, 0, len(st.Renewals))
	for key, chain := range st.Renewals {
		if st.Withdrawn[key] {
			continue
		}
		leaf, _, canonical, err := parseKeptChain(chain)
		if err != nil {
			continue
		}
		out = append(out, renewedCertificate{PublicKeySHA256: key, Subject: leaf.Subject.String(), NotAfter: leaf.NotAfter.UTC(), ChainPEM: canonical})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NotAfter.Before(out[j].NotAfter) })
	return out, nil
}

// registerDeploymentCertificateRenewalRoutes serves the renewals: handed in by the minting machine under the
// deployment root's signature (PUT /deployment-certificates) or by an operator (PUT /admin/deployment-certificates),
// and answered to whoever names a public key. An Edge that takes its configuration from a control plane refuses a
// hand-in: the renewals are the control plane's to keep, and one handed to an Edge would be answered by it alone.
func registerDeploymentCertificateRenewalRoutes(mux *http.ServeMux, adminEndpoint func(string, http.HandlerFunc) http.HandlerFunc, renewals *deploymentCertificateRenewals, configSourceURL string) {
	if renewals == nil {
		return
	}
	mux.HandleFunc("PUT /admin/deployment-certificates", adminEndpoint("admin.certs.write", func(w http.ResponseWriter, r *http.Request) {
		if configWriteRejectedWhenSourced(w, configSourceURL, "the deployment's renewed certificates") {
			return
		}
		if !adminOperatorOnlyOrganizationAct(w, r, "handing in the deployment's renewed certificates") {
			return
		}
		var body struct {
			Renewals  []string `json:"renewals"`
			Withdrawn []string `json:"withdrawn"`
		}
		if err := decodeLimitedJSONBody(w, r, &body, maxEdgeRuntimeJSONBodyBytes); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
			return
		}
		changed, err := renewals.Hand(r.Context(), body.Renewals, body.Withdrawn)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"handed_in": len(body.Renewals), "kept": changed})
	}))
	mux.HandleFunc("GET /admin/deployment-certificates", adminEndpoint("admin.certs.read", func(w http.ResponseWriter, r *http.Request) {
		list, err := renewals.List()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, errors.New("the renewed certificates could not be read"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"renewals": list})
	}))
	// ★★★ THE MINTING MACHINE'S HAND-IN, UNDER THE ROOT'S SIGNATURE (certrenewal/hand_in.go). Not an admin act and
	// not behind an API token: the token it rode on expired ninety days after the deployment was made, and the first
	// renewals are due some 243 days after. The signature is checked over the exact bytes before any of them is read
	// as JSON, so a request the root did not sign costs a read and a signature check, and changes nothing.
	mux.HandleFunc("PUT /deployment-certificates", func(w http.ResponseWriter, r *http.Request) {
		// ★ FROM THE FIRST LINE, NOT FROM WHERE THE BODY IS READ. A refusal written before the body has been
		// read is not sent at once: the server first reads what is left of the body, so that the connection
		// can be kept — and a sender who never finishes it holds the connection through the refusal. So until
		// this request has been read and found signed, its connection is not one to keep and its body is not
		// waited for beyond the bound. See doorsAnybodyCanReachAreNotWaitedOn for the refusal that comes before
		// this handler runs.
		reading := http.NewResponseController(w)
		_ = reading.SetReadDeadline(time.Now().Add(deploymentCertificateHandInReadTimeout))
		w.Header().Set("Connection", "close")
		if configWriteRejectedWhenSourced(w, configSourceURL, "the deployment's renewed certificates") {
			return
		}
		roots, err := renewals.handInRoots()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("this control plane cannot check who signed a hand-in: %w", err))
			return
		}
		// ★ BEFORE THE BODY. Anyone who reaches this door can open a request; what they have not got is the
		// root's signature. A request without one in its header is answered now, and the body of one that has
		// something there is given a bounded time to arrive — this listener sets no read timeout of its own,
		// because streams ride it, and an unsigned sender could otherwise hold a connection and its buffer open
		// for as long as it liked by never finishing.
		signature := r.Header.Get(certrenewal.HandInSignatureHeader)
		if err := certrenewal.HandInSignatureIsOne(signature); err != nil {
			writeError(w, http.StatusUnauthorized, err)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEdgeRuntimeJSONBodyBytes))
		if err != nil {
			// The deadline is left where it is, and the connection is not kept.
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
			return
		}
		// Read in full: nothing is left to wait for, and the connection may be kept.
		_ = reading.SetReadDeadline(time.Time{})
		w.Header().Del("Connection")
		if err := certrenewal.VerifyHandIn(roots, raw, signature); err != nil {
			writeError(w, http.StatusUnauthorized, err)
			return
		}
		var body struct {
			Renewals  []string `json:"renewals"`
			Withdrawn []string `json:"withdrawn"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
			return
		}
		changed, err := renewals.Hand(r.Context(), body.Renewals, body.Withdrawn)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"handed_in": len(body.Renewals), "kept": changed})
	})
	// A renewed certificate is what a TLS handshake presents to anyone: it is answered to whoever names its key.
	mux.HandleFunc("GET /deployment-certificates/{public_key_sha256}", func(w http.ResponseWriter, r *http.Request) {
		key := strings.ToLower(strings.TrimSpace(r.PathValue("public_key_sha256")))
		if len(key) != 64 || strings.Trim(key, "0123456789abcdef") != "" {
			writeError(w, http.StatusBadRequest, errors.New("name a public key by its SHA-256, in hex"))
			return
		}
		chain, ok, err := renewals.Renewal(key)
		switch {
		case err != nil:
			writeError(w, http.StatusServiceUnavailable, errors.New("the renewed certificates could not be read"))
		case !ok:
			writeError(w, http.StatusNotFound, errors.New("no renewal is kept for this key"))
		default:
			writeJSON(w, http.StatusOK, map[string]string{"chain_pem": chain})
		}
	})
}

// deploymentCertificateHandInReadTimeout is how long the body of a hand-in may take to arrive. It is a few
// certificates sent by a machine of the deployment over its own network; a sender that has not finished in this
// time is not one.
var deploymentCertificateHandInReadTimeout = 20 * time.Second
