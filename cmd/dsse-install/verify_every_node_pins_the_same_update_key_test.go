package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	deploymentsUpdateKey = "cb65dbe0d5b6fd9d0000000000000000000000000000000000000000000000aa"
	aMintedUpdateKey     = "fc582288000000000000000000000000000000000000000000000000000000bb"
)

// aNodeThatPins answers /admin/agent-updates the way a control plane or Edge does, naming what it pins. A nil
// list is an older release that does not say.
func aNodeThatPins(t *testing.T, pinned []string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/agent-updates" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if pinned == nil {
			_, _ = w.Write([]byte(`{"envelopes":{},"pending":{}}`))
			return
		}
		list := "[]"
		if len(pinned) > 0 {
			list = `["` + strings.Join(pinned, `","`) + `"]`
		}
		_, _ = fmt.Fprintf(w, `{"envelopes":{},"pending":{},"pinned_update_keys":%s}`, list)
	}))
	t.Cleanup(s.Close)
	return s
}

// The 2026-12-08 lab: the founding machine and one other kept the deployment's key, the third pinned a key the
// upgrade minted there. Every node answered, and -verify passed.
func TestADeploymentWhoseNodesPinDifferentUpdateKeysFailsVerify(t *testing.T) {
	a := aNodeThatPins(t, []string{deploymentsUpdateKey})
	b := aNodeThatPins(t, []string{aMintedUpdateKey})
	c := aNodeThatPins(t, []string{deploymentsUpdateKey})
	r := verifyEveryNodePinsTheSameUpdateKey(a.Client(), []string{a.URL, b.URL, c.URL}, "t", deploymentsUpdateKey)
	if len(r) != 1 || r[0].ok || r[0].skipped {
		t.Fatalf("three nodes pinning two keys passed: %+v", r)
	}
	if !strings.Contains(r[0].note, b.URL) || !strings.Contains(r[0].note, "fc58228800000000") {
		t.Fatalf("the report does not name the node that pins another key, or the key: %s", r[0].note)
	}
}

// Every node agrees with the others but not with the key this machine holds: the founding machine's file is
// what a device kit is built from, so the nodes agreeing among themselves is not enough.
func TestNodesThatAgreeWithEachOtherButNotWithThisMachineFailVerify(t *testing.T) {
	a := aNodeThatPins(t, []string{aMintedUpdateKey})
	b := aNodeThatPins(t, []string{aMintedUpdateKey})
	r := verifyEveryNodePinsTheSameUpdateKey(a.Client(), []string{a.URL, b.URL}, "t", deploymentsUpdateKey)
	if len(r) != 1 || r[0].ok {
		t.Fatalf("nodes that all pin a key other than this machine's passed: %+v", r)
	}
}

func TestEveryNodePinningTheDeploymentsKeyPassesVerify(t *testing.T) {
	a := aNodeThatPins(t, []string{deploymentsUpdateKey})
	b := aNodeThatPins(t, []string{strings.ToUpper(deploymentsUpdateKey)})
	r := verifyEveryNodePinsTheSameUpdateKey(a.Client(), []string{a.URL, b.URL, a.URL + "/"}, "t", deploymentsUpdateKey+"\n")
	if len(r) != 1 || !r[0].ok {
		t.Fatalf("every node pins the deployment's key and the check failed: %+v", r)
	}
	if !strings.Contains(r[0].note, "2 node(s)") {
		t.Fatalf("a door named twice was counted twice: %s", r[0].note)
	}
}

// A node on a release that does not say what it pins is not a node that agrees.
func TestANodeThatCannotSayWhatItPinsIsNotCountedAsAgreeing(t *testing.T) {
	a := aNodeThatPins(t, []string{deploymentsUpdateKey})
	old := aNodeThatPins(t, nil)
	r := verifyEveryNodePinsTheSameUpdateKey(a.Client(), []string{a.URL, old.URL}, "t", deploymentsUpdateKey)
	if len(r) != 1 || r[0].ok || !strings.Contains(r[0].note, old.URL) || !strings.Contains(r[0].note, "does not say") {
		t.Fatalf("a node that does not say what it pins was not reported as one: %+v", r)
	}
}

func TestNoNodePinningAnyKeyFailsVerify(t *testing.T) {
	a := aNodeThatPins(t, []string{})
	b := aNodeThatPins(t, []string{})
	r := verifyEveryNodePinsTheSameUpdateKey(a.Client(), []string{a.URL, b.URL}, "t", "")
	if len(r) != 1 || r[0].ok {
		t.Fatalf("a deployment where nothing pins an update key passed: %+v", r)
	}
}

// ★ AGREEING ON SOMETHING THAT IS NOT A KEY IS NOT AGREEING ON A KEY (fourteenth review, R14-7). The update
// signature verifier drops a pinned value it cannot use as a key, without a word; a deployment whose every node and
// founding file hold the same such value pins nothing a release can be verified against, and the comparison above
// called it one key everywhere.
func TestNodesAgreeingOnAValueThatIsNotAKeyFailVerify(t *testing.T) {
	const notAKey = "cb65dbe0d5b6fd9d"
	a := aNodeThatPins(t, []string{notAKey})
	b := aNodeThatPins(t, []string{notAKey})
	r := verifyEveryNodePinsTheSameUpdateKey(a.Client(), []string{a.URL, b.URL}, "t", notAKey)
	if len(r) != 1 || r[0].ok || r[0].skipped {
		t.Fatalf("every node pinning the same value that is not a key passed: %+v", r)
	}
	if !strings.Contains(r[0].note, notAKey) {
		t.Fatalf("the report does not name the value: %s", r[0].note)
	}
	// And one malformed value beside the real key, on every node, is still not passed over.
	c := aNodeThatPins(t, []string{deploymentsUpdateKey, "zz"})
	d := aNodeThatPins(t, []string{deploymentsUpdateKey, "zz"})
	r = verifyEveryNodePinsTheSameUpdateKey(c.Client(), []string{c.URL, d.URL}, "t", deploymentsUpdateKey)
	if len(r) != 1 || r[0].ok {
		t.Fatalf("a malformed value pinned beside the key passed: %+v", r)
	}
}
