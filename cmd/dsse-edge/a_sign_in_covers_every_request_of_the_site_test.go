package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/swg"
)

// After a sign-in the page opens, and so do the requests the page makes, whatever kind of answer they ask for. Before
// one, and from another device, none of them reaches the site: a page is sent to sign in, and the rest are refused with
// the place to do it.
func TestASignInCoversEveryRequestOfTheSite(t *testing.T) {
	arrived := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { arrived++ }))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	bundle := model.PolicyBundle{TenantID: "t1"}
	runtime, err := swg.LoadRuntimeConfig(swg.RuntimeConfigInput{PolicyBundle: bundle, RuntimeTLSDecryptionObserved: true, MacCATrustObserved: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writer, err := logs.NewWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	gate, _ := signInFor(t, "https://app.example:443")
	gate.brokerBaseURL, gate.signer = "https://portal.example", newDeviceBindingSignerFromSecret("a-signing-key-for-this-test-only")
	handler := newEdgeSWGHTTPEgressHandler(edgeSWGHTTPEgressHandlerConfig{
		Evaluator: decision.Evaluator{PolicyBundle: bundle, Policies: []model.Policy{{ID: "sign-in", TenantID: "t1", Status: "active", Priority: 1,
			Conditions: map[string]any{"destination_port": 443}, Action: model.PolicyAction{Decision: "require_reauthentication"}}}},
		Writer: writer, Registry: connector.NewRegistry(), SWGRuntime: runtime,
		ProxyClient:       &http.Client{Transport: redirectAllToServer{host: upstreamURL.Host, rt: http.DefaultTransport}},
		DecisionStore:     newAccessDecisionStore(),
		InspectionEvents:  newInspectionEventStore(),
		FederatedAuthGate: gate, DeviceAuthenticatedInProcess: true,
	})
	ask := func(device, method, accept string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, edgeplane.EdgeSWGHTTPEgressPath, strings.NewReader(""))
		req.Header.Set(edgeplane.EdgeSWGHTTPEgressTargetURLHeader, "https://app.example/api")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		ctx := edgeplane.WithAuthOwner(edgeplane.WithTransportDevice(req.Context(), device), edgeplane.AuthOwner{Principal: testAuthPrincipal, Session: testAuthSession})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec
	}
	// recorded is what the access log holds since the last look: how many rows, and their decisions.
	read := 0
	recorded := func() (out []string) {
		files, _ := filepath.Glob(filepath.Join(dir, "*access*"))
		var all []byte
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, b...)
		}
		for _, line := range bytes.Split(all[read:], []byte("\n")) {
			var row struct{ Decision string }
			if len(line) > 0 && json.Unmarshal(line, &row) == nil {
				out = append(out, row.Decision)
			}
		}
		read = len(all)
		return out
	}
	for _, accept := range []string{"text/html,*/*;q=0.8", "*/*", "application/json", "image/avif,image/webp", ""} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			arrived = 0
			if rec := ask("dev-A", method, accept); rec.Code != http.StatusOK || arrived != 1 {
				t.Errorf("signed in, %s asking for %q: %d %s, %d arrived", method, accept, rec.Code, rec.Body, arrived)
			}
			if got := recorded(); len(got) != 1 || got[0] != "allow" {
				t.Errorf("signed in, %s asking for %q is recorded as %v, want one allow", method, accept, got)
			}
			arrived = 0
			rec, page := ask("dev-B", method, accept), strings.Contains(accept, "text/html")
			if arrived != 0 {
				t.Errorf("not signed in, %s asking for %q reached the site", method, accept)
			}
			if page && (rec.Code != http.StatusFound || rec.Header().Get("Location") == "") || !page && (rec.Code != http.StatusUnauthorized || rec.Header().Get(stepUpChallengeHeader) == "") {
				t.Errorf("not signed in, %s asking for %q: %d %v", method, accept, rec.Code, rec.Header())
			}
			if got := recorded(); len(got) != 1 || got[0] != "require_reauthentication" {
				t.Errorf("not signed in, %s asking for %q is recorded as %v, want the refusal", method, accept, got)
			}
		}
	}
}
