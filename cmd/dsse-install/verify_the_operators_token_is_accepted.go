package main

import (
	"fmt"
	"net/http"
	"strings"
)

// verifyTheOperatorsTokenIsAccepted asks the control plane who the walk's token is, before anything is asked with it.
//
// ★★ ONE LINE SAYS THE TOKEN WAS REFUSED (measured 2026-11-26 on a lab whose clocks were moved past ninety days). An
// API token minted without an expiry of its own — -bootstrap-admin's are — lasts the control plane's ninety days.
// After that every question this walk asked as the operator came back 401, reported as fifteen failures that each
// blamed something else: "it predates this being reported", "nothing is being decrypted anywhere". The refusal is
// said first, with what to do, so the lines that follow it are read for what they are.
func verifyTheOperatorsTokenIsAccepted(client *http.Client, cpAdmin, adminToken string) []verifyResult {
	const name = "the operator's token is accepted"
	token := strings.TrimSpace(adminToken)
	if token == "" {
		return nil
	}
	url := strings.TrimRight(cpAdmin, "/") + "/admin/session"
	code, _, err := get(client, url, token)
	switch {
	case err == nil && code == http.StatusOK:
		return []verifyResult{{name: name, ok: true, note: url}}
	case err == nil && (code == http.StatusUnauthorized || code == http.StatusForbidden):
		return []verifyResult{{name: name, ok: false, note: fmt.Sprintf("%s -> %d: the control plane refused the token this walk was "+
			"given. An API token lasts until its expiry — ninety days when it was minted without one, as -bootstrap-admin's are — "+
			"or until it is revoked. Mint a named API token in the Console and pass it with -admin-token-file: until then every "+
			"check below that asks as the operator fails, whatever its line says", url, code)}}
	default:
		return []verifyResult{{name: name, ok: false, note: fmt.Sprintf("%s -> %d %v", url, code, err)}}
	}
}
