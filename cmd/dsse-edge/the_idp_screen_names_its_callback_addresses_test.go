package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/logs"
)

// The IdP's application must list the redirect URI of every entrance a sign-in can come back through. The IdP
// integration screen reads them from the list route, so a tenant administrator can finish the IdP side alone.
func TestTheIdPListNamesEveryCallbackAddress(t *testing.T) {
	writer, err := logs.NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	adminAuth, rawTokensByRole := adminRBACMatrixAuthStore(t)
	list := func(config serverConfig) []string {
		t.Helper()
		config.Evaluator, config.Writer, config.Registry, config.AdminAuth = testEvaluator(), writer, connector.NewRegistry(), adminAuth
		req := httptest.NewRequest(http.MethodGet, "/admin/idp-connections", nil)
		req.Header.Set("authorization", "Bearer "+rawTokensByRole["admin"])
		rec := httptest.NewRecorder()
		newServerWithConfig(config).ServeHTTP(rec, req)
		var body struct {
			CallbackURLs []string `json:"callback_urls"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("GET /admin/idp-connections: %d %s", rec.Code, rec.Body.String())
		}
		return body.CallbackURLs
	}
	got := list(serverConfig{ClientlessBaseURL: "https://agents-a.example.test", StepUpPortalOrigins: "https://agents-a.example.test,https://agents-b.example.test:8443"})
	want := []string{"https://agents-a.example.test/clientless/auth/callback", "https://agents-b.example.test:8443/clientless/auth/callback"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("callback addresses = %v, want %v", got, want)
	}
	if got := list(serverConfig{}); len(got) != 0 {
		t.Fatalf("a deployment with no sign-in portal named callback addresses: %v", got)
	}
}
