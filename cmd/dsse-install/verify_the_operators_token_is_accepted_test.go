package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// 2026-11-26, the lab clocks moved past ninety days: a refused operator token is said once, first, with what to do —
// not left to fifteen lines that each blame something else.
func TestARefusedOperatorTokenIsSaidFirst(t *testing.T) {
	accepted := "still-good"
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/session" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+accepted {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"admin authentication is required"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer cp.Close()
	got := verifyTheOperatorsTokenIsAccepted(cp.Client(), cp.URL, "expired")
	if len(got) != 1 || got[0].ok || !strings.Contains(got[0].note, "refused the token") || !strings.Contains(got[0].note, "ninety days") ||
		!strings.Contains(got[0].note, "-admin-token-file") {
		t.Fatalf("an expired token: %+v", got)
	}
	if got := verifyTheOperatorsTokenIsAccepted(cp.Client(), cp.URL, accepted); len(got) != 1 || !got[0].ok {
		t.Fatalf("a token the control plane accepts: %+v", got)
	}
	if got := verifyTheOperatorsTokenIsAccepted(cp.Client(), cp.URL, " "); len(got) != 0 {
		t.Fatalf("a walk given no token asked with none: %+v", got)
	}
}

// The walk asks about its token after the control plane answers and before any question that uses it: the call
// site, not only the helper.
func TestTheWalkAsksAboutItsTokenBeforeUsingIt(t *testing.T) {
	raw, err := os.ReadFile("verify.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	start := strings.Index(src, "func verifyDeployment(")
	if start < 0 {
		t.Fatal("verifyDeployment is gone")
	}
	fn := src[start:]
	if end := strings.Index(fn, "\n}\n"); end > 0 {
		fn = fn[:end]
	}
	body := fn[strings.Index(fn, "{"):]
	answers := strings.Index(body, `add("the control plane answers", true`)
	call := strings.Index(body, "verifyTheOperatorsTokenIsAccepted(client, cpAdmin, adminToken)")
	if answers < 0 || call < 0 || call < answers {
		t.Fatalf("the walk does not ask about its token after the control plane answers (answers at %d, asked at %d)", answers, call)
	}
	rest := strings.Replace(body, "verifyTheOperatorsTokenIsAccepted(client, cpAdmin, adminToken)", "", 1)
	if first := strings.Index(rest, "adminToken"); first >= 0 && first < call {
		t.Fatalf("the walk uses the operator's token before it asks whether it is accepted: %q", rest[first:first+80])
	}
}
