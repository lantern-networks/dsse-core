package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// installerTokenAnswers is where the installer's tests find what this control plane answers about the two tokens
// the installer makes (dsse-install restore.go, savedTokenServes: a saved token is used again only when the
// answer names the token asked for). Its tests serve these answers; this test keeps them what the control plane
// says. DSSE_REWRITE_TESTDATA=1 writes the file from the control plane.
const installerTokenAnswers = "../dsse-install/testdata/control_plane_token_answers.json"

// installerTokenAnswer is one token: what the installer asks to make, and the part of GET /admin/session it reads.
type installerTokenAnswer struct {
	Request json.RawMessage `json:"request"`
	Session struct {
		Roles       []string `json:"roles"`
		Scopes      []string `json:"scopes"`
		Permissions []string `json:"permissions"`
		AuthMethod  string   `json:"auth_method"`
		APITokenID  string   `json:"api_token_id"`
	} `json:"session"`
}

// The token ids are made at random; the file holds this one in their place.
const installerTokenAnswerID = "admin_api_token_from_the_testdata"

func TestTheInstallersTokensAreAnsweredAsItsTestdataSays(t *testing.T) {
	raw, err := os.ReadFile(installerTokenAnswers)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]installerTokenAnswer
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != 2 || want["operator"].Request == nil || want["read"].Request == nil {
		t.Fatalf("the testdata names %d tokens; the installer makes the operator's and the read token", len(want))
	}
	handler, _ := tokenMintHarness(t)
	got := map[string]installerTokenAnswer{}
	for name, token := range want {
		req := httptest.NewRequest(http.MethodPost, "/admin/api-tokens", bytes.NewReader(token.Request))
		req.AddCookie(&http.Cookie{Name: "admin_session", Value: "sess_operator"})
		req.Header.Set("x-csrf-token", "csrf_sess_operator")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: the installer's request was answered %d: %s", name, rec.Code, rec.Body.String())
		}
		var minted adminAPITokenCreateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &minted); err != nil || minted.RawToken == "" {
			t.Fatalf("%s: %v %s", name, err, rec.Body.String())
		}
		req = httptest.NewRequest(http.MethodGet, "/admin/session", nil)
		req.Header.Set("authorization", "Bearer "+minted.RawToken)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: GET /admin/session with the token made: %d %s", name, rec.Code, rec.Body.String())
		}
		answer := installerTokenAnswer{Request: token.Request}
		if err := json.Unmarshal(rec.Body.Bytes(), &answer.Session); err != nil {
			t.Fatal(err)
		}
		if answer.Session.APITokenID != minted.Token.ID {
			t.Fatalf("%s: the answer names token %q, made %q", name, answer.Session.APITokenID, minted.Token.ID)
		}
		answer.Session.APITokenID = installerTokenAnswerID
		got[name] = answer
	}
	gotJSON, _ := json.MarshalIndent(got, "", "  ")
	gotJSON = append(gotJSON, '\n')
	if os.Getenv("DSSE_REWRITE_TESTDATA") == "1" {
		if err := os.WriteFile(filepath.Clean(installerTokenAnswers), gotJSON, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	wantJSON, _ := json.MarshalIndent(want, "", "  ")
	wantJSON = append(wantJSON, '\n')
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("the control plane answers the installer's tokens otherwise than its testdata says "+
			"(DSSE_REWRITE_TESTDATA=1 rewrites it):\n%s\nthe testdata:\n%s", gotJSON, wantJSON)
	}
}
