package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/hotstore"
)

func TestClickHouseRetentionDoesNotPromiseUnenforcedProtection(t *testing.T) {
	holds := newLegalHoldStore(nil)
	retention := newRetentionOverrideStore(nil)
	if err := holds.Set("customer", "operator", "existing", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := retention.Set("audit", 365); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerLogsRetentionRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, hotstore.NewClickHouseStore("http://unused", "", "", "dsse", "events"), nil, nil, holds, retention)
	for _, op := range []struct{ method, path, body string }{
		{"GET", "/admin/legal-hold", ""},
		{"GET", "/admin/retention-config", ""},
		{"POST", "/admin/legal-hold", `{"active":false}`},
		{"POST", "/admin/legal-hold", `{"active":true}`},
		{"POST", "/admin/retention-config", `{"stream":"audit","days":1}`},
		{"POST", "/admin/retention-config", `{"stream":"audit","clear":true}`},
	} {
		req := httptest.NewRequest(op.method, op.path, strings.NewReader(op.body))
		req = requestWithAdminIdentity(req, adminIdentity{PrincipalID: "operator", TenantID: "customer"})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented || !strings.Contains(rec.Body.String(), "not enforced for ClickHouse") {
			t.Fatalf("%s %s: %d %s", op.method, op.path, rec.Code, rec.Body.String())
		}
		// The screen names the remedy from this field: without an archive it says one is needed rather than
		// offering a retry.
		var answer struct {
			ArchiveEnabled *bool `json:"archive_enabled"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || answer.ArchiveEnabled == nil || *answer.ArchiveEnabled {
			t.Fatalf("%s %s: the refusal does not say that no external archive is configured: %s", op.method, op.path, rec.Body.String())
		}
	}
	if d, ok := retention.Get("audit"); !ok || d != 365 {
		t.Fatal("unsupported request changed retention")
	}
	if !holds.IsHeld("customer") {
		t.Fatal("unsupported request changed hold")
	}
}

// With an archive configured, a refusal is something else not being ready, and the answer must not send the
// reader to configure an archive they already have.
func TestClickHouseRetentionRefusalWithAnArchiveDoesNotAskForOne(t *testing.T) {
	mux := http.NewServeMux()
	registerLogsRetentionRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, hotstore.NewClickHouseStore("http://unused", "", "", "dsse", "events"), nil, &fakeArchive{objs: map[string][]byte{}}, newLegalHoldStore(nil), newRetentionOverrideStore(nil))
	for _, path := range []string{"/admin/legal-hold", "/admin/retention-config"} {
		req := requestWithAdminIdentity(httptest.NewRequest("GET", path, nil), adminIdentity{PrincipalID: "operator", TenantID: "customer"})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var answer struct {
			ArchiveEnabled *bool `json:"archive_enabled"`
		}
		if rec.Code != http.StatusNotImplemented || json.Unmarshal(rec.Body.Bytes(), &answer) != nil || answer.ArchiveEnabled == nil || !*answer.ArchiveEnabled {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
}
