package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"github.com/lantern-networks/dsse-core/blobstore"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/certrenewal"
)

// renewalChainForTest is a management certificate issued nine months ago, its renewal, and a certificate of another
// authority, each as the PEM chain a renewal is handed in as.
func renewalChainForTest(t *testing.T) (current, renewed, renewedLater, foreign string, key string) {
	t.Helper()
	authority := func(cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		c, _ := x509.ParseCertificate(der)
		return c, k
	}
	ca, caKey := authority("Management CA")
	other, otherKey := authority("Another CA")
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "management"}, NotBefore: time.Now().AddDate(0, -9, 0),
		NotAfter: time.Now().AddDate(0, 3, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"admin.lab.example"}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &leafKey.PublicKey, caKey)
	leaf, _ := x509.ParseCertificate(der)
	chain := func(c, issuer *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw}))
	}
	r1, err := certrenewal.Resign(leaf, ca, caKey, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r2, err := certrenewal.Resign(leaf, ca, caKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	foreignDER, _ := x509.CreateCertificate(rand.Reader, tmpl, other, &leafKey.PublicKey, otherKey)
	f, _ := x509.ParseCertificate(foreignDER)
	return chain(leaf, ca), chain(r1, ca), chain(r2, ca), chain(f, ca), certrenewal.PublicKeySHA256(leaf)
}

// B4 (2026-11-21): renewals are handed in by the operator and kept for their public key — the longest-lasting one —
// and answered to whoever names the key. A chain whose certificate the authority that follows did not sign, or an
// authority, is refused.
func TestRenewedCertificatesAreKeptForTheirKeys(t *testing.T) {
	_, renewed, renewedLater, foreign, key := renewalChainForTest(t)
	store := newDeploymentCertificateRenewals(nil)
	mux := http.NewServeMux()
	registerDeploymentCertificateRenewalRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	call := func(method, path string, body any, identity *adminIdentity) (int, []byte) {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		if identity != nil {
			r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{}, *identity))
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.Bytes()
	}
	declareOperatorTenantForTest(t, "operator")
	operator := &adminIdentity{PrincipalID: "op", TenantID: "operator", Roles: []string{"owner"}, AuthMethod: "admin_session"}
	customer := &adminIdentity{PrincipalID: "admin", TenantID: "acme", Roles: []string{"admin"}, AuthMethod: "admin_session"}

	if code, _ := call("PUT", "/admin/deployment-certificates", map[string]any{"renewals": []string{renewed}}, customer); code != http.StatusForbidden {
		t.Fatalf("a customer handed in a renewal: %d", code)
	}
	if code, body := call("PUT", "/admin/deployment-certificates", map[string]any{"renewals": []string{foreign}}, operator); code != http.StatusBadRequest {
		t.Fatalf("a certificate its following authority did not sign was taken: %d %s", code, body)
	}
	for _, chain := range []string{renewedLater, renewed} {
		if code, body := call("PUT", "/admin/deployment-certificates", map[string]any{"renewals": []string{chain}}, operator); code != http.StatusOK {
			t.Fatalf("hand in: %d %s", code, body)
		}
	}
	code, body := call("GET", "/deployment-certificates/"+key, nil, nil)
	var got struct {
		ChainPEM string `json:"chain_pem"`
	}
	if err := json.Unmarshal(body, &got); err != nil || code != http.StatusOK || got.ChainPEM != renewedLater {
		t.Fatalf("the renewal answered for the key is not the longest-lasting: %d %s", code, body)
	}
	if code, _ := call("GET", "/deployment-certificates/"+string(bytes.Repeat([]byte("0"), 64)), nil, nil); code != http.StatusNotFound {
		t.Fatalf("an unknown key: %d", code)
	}
	if code, _ := call("GET", "/deployment-certificates/not-a-key", nil, nil); code != http.StatusBadRequest {
		t.Fatalf("a malformed key: %d", code)
	}

	// An Edge that takes its configuration from a control plane refuses the hand-in: the renewals are the control
	// plane's to keep.
	edgeMux := http.NewServeMux()
	edgeStore := newDeploymentCertificateRenewals(nil)
	registerDeploymentCertificateRenewalRoutes(edgeMux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, edgeStore, "https://admin.example.test")
	raw, _ := json.Marshal(map[string]any{"renewals": []string{renewed}})
	r := httptest.NewRequest("PUT", "/admin/deployment-certificates", bytes.NewReader(raw))
	r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{}, *operator))
	w := httptest.NewRecorder()
	edgeMux.ServeHTTP(w, r)
	if w.Code < 400 {
		t.Fatalf("an Edge sourced from a control plane kept a hand-in: %d", w.Code)
	}
	if list, _ := edgeStore.List(); len(list) != 0 {
		t.Fatal("the Edge kept the renewal it refused")
	}
}

// 0.5.0 candidate review: a renewal handed in with a private key beside it (an operator's paste of the
// certificate and its key together), or with other text, is refused; and what is kept and answered is made from the
// two verified certificates alone — a value kept before the rule included.
func TestARenewalHoldsCertificatesAndNothingElse(t *testing.T) {
	_, renewed, _, _, key := renewalChainForTest(t)
	store := newDeploymentCertificateRenewals(nil)
	mux := http.NewServeMux()
	registerDeploymentCertificateRenewalRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	declareOperatorTenantForTest(t, "operator")
	operator := adminIdentity{PrincipalID: "op", TenantID: "operator", Roles: []string{"owner"}, AuthMethod: "admin_session"}
	hand := func(chain string) int {
		raw, _ := json.Marshal(map[string]any{"renewals": []string{chain}})
		r := httptest.NewRequest("PUT", "/admin/deployment-certificates", bytes.NewReader(raw))
		r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{}, operator))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	secret := "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n"
	for name, chain := range map[string]string{
		"a private key after it":  renewed + secret,
		"a private key before it": secret + renewed,
		"text outside the blocks": renewed + "not a certificate\n",
	} {
		if code := hand(chain); code != http.StatusBadRequest {
			t.Fatalf("a renewal with %s was answered %d, want 400", name, code)
		}
	}
	if list, _ := store.List(); len(list) != 0 {
		t.Fatal("a refused renewal was kept")
	}
	// A value kept before the rule, with a key beside the chain, is answered as the two certificates alone.
	store.state.Renewals[key] = renewed + secret
	r := httptest.NewRequest("GET", "/deployment-certificates/"+key, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Fatal("a kept value's private key was answered")
	}
	var got struct {
		ChainPEM string `json:"chain_pem"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || strings.Count(got.ChainPEM, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("the kept renewal was not answered as its two certificates: %d %s", w.Code, w.Body.String())
	}
	if list, _ := store.List(); len(list) != 1 || strings.Contains(list[0].ChainPEM, "PRIVATE KEY") {
		t.Fatal("the listing answered the kept value's private key")
	}
}

// 0.5.0 candidate review: a key the deployment revoked is withdrawn with a hand-in — its renewal is removed,
// one handed in for it in the same call is not kept, and a withdrawal not named by a key's SHA-256 is refused.
func TestAWithdrawnKeyHasNoRenewal(t *testing.T) {
	_, renewed, renewedLater, _, key := renewalChainForTest(t)
	store := newDeploymentCertificateRenewals(nil)
	mux := http.NewServeMux()
	registerDeploymentCertificateRenewalRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	declareOperatorTenantForTest(t, "operator")
	operator := adminIdentity{PrincipalID: "op", TenantID: "operator", Roles: []string{"owner"}, AuthMethod: "admin_session"}
	put := func(body map[string]any) int {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest("PUT", "/admin/deployment-certificates", bytes.NewReader(raw))
		r = r.WithContext(context.WithValue(r.Context(), adminIdentityContextKey{}, operator))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	if code := put(map[string]any{"renewals": []string{renewed}}); code != http.StatusOK {
		t.Fatalf("hand in: %d", code)
	}
	if code := put(map[string]any{"renewals": []string{renewedLater}, "withdrawn": []string{key}}); code != http.StatusOK {
		t.Fatalf("hand in with a withdrawal: %d", code)
	}
	if _, ok, _ := store.Renewal(key); ok {
		t.Fatal("a withdrawn key still has a renewal, or one handed in with its withdrawal was kept")
	}
	if code := put(map[string]any{"withdrawn": []string{"not-a-key"}}); code != http.StatusBadRequest {
		t.Fatalf("a withdrawal not named by a key's SHA-256 answered %d", code)
	}
}

// 0.5.0 candidate re-review, P1: a withdrawal is kept for good — a renewal of the withdrawn key handed in later (a
// delayed or repeated request) is not kept or answered — and it is kept where the renewals are, across a restart.
func TestAWithdrawalIsKeptForGood(t *testing.T) {
	_, renewed, renewedLater, _, key := renewalChainForTest(t)
	for _, persisted := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "renewals.json")
		open := func() *deploymentCertificateRenewals {
			if !persisted {
				return nil
			}
			return newDeploymentCertificateRenewals(&blobstore.FilePersister{Path: path})
		}
		store := newDeploymentCertificateRenewals(nil)
		if persisted {
			store = open()
		}
		ctx := context.Background()
		if _, err := store.Hand(ctx, []string{renewed}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Hand(ctx, nil, []string{key}); err != nil {
			t.Fatal(err)
		}
		if persisted {
			store = open() // a restart reads what was kept
		}
		if _, err := store.Hand(ctx, []string{renewedLater}, nil); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := store.Renewal(key); ok {
			t.Fatalf("persisted=%v: a renewal handed in after the key was withdrawn is answered", persisted)
		}
		if list, _ := store.List(); len(list) != 0 {
			t.Fatalf("persisted=%v: a withdrawn key's renewal is listed: %d", persisted, len(list))
		}
		if !persisted {
			if _, kept := store.state.Renewals[key]; kept {
				t.Fatal("a renewal handed in after the key was withdrawn was kept")
			}
			// A renewal of a withdrawn key that is somehow still kept is not answered either.
			store.state.Renewals[key] = renewedLater
			if _, ok, _ := store.Renewal(key); ok {
				t.Fatal("a kept renewal of a withdrawn key is answered")
			}
			if list, _ := store.List(); len(list) != 0 {
				t.Fatal("a kept renewal of a withdrawn key is listed")
			}
		}
	}
}
