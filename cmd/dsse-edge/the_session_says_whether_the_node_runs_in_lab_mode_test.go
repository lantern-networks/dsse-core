package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// An agent's allowed tools and its delegations take effect only through the tool-call decision route, which a node
// registers under -lab-mode alone. The Console shows those settings only when the session says the node runs in lab
// mode, so the session answer carries lab_mode on such a node and says nothing about it anywhere else.
func TestTheSessionSaysWhetherTheNodeRunsInLabMode(t *testing.T) {
	for _, labMode := range []bool{false, true} {
		mux := http.NewServeMux()
		registerAdminSessionRoutes(mux, func(_ string, next http.HandlerFunc) http.HandlerFunc { return next }, serverConfig{}, testEvaluator(), nil, nil, newAdminAuthStore(), nil, nil, nil, labMode)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/session", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("lab mode %t: GET /admin/session = %d %s", labMode, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		got, present := body["lab_mode"]
		if labMode && got != true {
			t.Fatalf("a node in lab mode answered lab_mode=%v (present %t); the Console would hide what works here", got, present)
		}
		if !labMode && present {
			t.Fatalf("a production node answered lab_mode=%v; the Console would offer settings that take no effect", got)
		}
	}
}
