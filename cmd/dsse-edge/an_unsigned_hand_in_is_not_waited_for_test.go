package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/certrenewal"
)

// bodyThatMustNotBeRead fails the test if anything reads it.
type bodyThatMustNotBeRead struct{ read bool }

func (b *bodyThatMustNotBeRead) Read([]byte) (int, error) {
	b.read = true
	return 0, errors.New("the body was read")
}
func (b *bodyThatMustNotBeRead) Close() error { return nil }

// The hand-in is answered before any credential is checked, so anybody who reaches the door can open one. It read
// the whole body first and looked at the signature after — and this listener has no read timeout, because streams
// ride it — so a sender with no signature could hold a connection and its buffer for as long as it never finished.
func TestAHandInNobodySignedIsAnsweredWithoutItsBodyBeingRead(t *testing.T) {
	dir := t.TempDir()
	_, _, rootPath := handInRootForTest(t, dir)
	store := newDeploymentCertificateRenewals(nil)
	store.rootPath = rootPath
	mux := http.NewServeMux()
	registerDeploymentCertificateRenewalRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	for name, signature := range map[string]string{"none": "", "not base64": "!!!not-a-signature!!!", "too long": strings.Repeat("A", 2000)} {
		body := &bodyThatMustNotBeRead{}
		r := httptest.NewRequest("PUT", "/deployment-certificates", body)
		if signature != "" {
			r.Header.Set(certrenewal.HandInSignatureHeader, signature)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status %d, want 401", name, w.Code)
		}
		if body.read {
			t.Fatalf("%s: the body of a hand-in nobody signed was read", name)
		}
	}
}

// And a sender that puts something where the signature goes, then never finishes its body, is let go of.
func TestAHandInWhoseBodyNeverArrivesIsLetGoOf(t *testing.T) {
	dir := t.TempDir()
	_, _, rootPath := handInRootForTest(t, dir)
	store := newDeploymentCertificateRenewals(nil)
	store.rootPath = rootPath
	mux := http.NewServeMux()
	registerDeploymentCertificateRenewalRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
	// The server as the product makes it: no read timeout of its own.
	srv := httptest.NewUnstartedServer(mux)
	srv.Config = hardenedHTTPServer("", "test", mux)
	srv.Start()
	defer srv.Close()
	if srv.Config.ReadTimeout != 0 {
		t.Skip("this listener now bounds every read itself; the route's own bound is no longer what is tested")
	}
	if deploymentCertificateHandInReadTimeout > 30*time.Second {
		t.Fatalf("a hand-in's body may take %s to arrive", deploymentCertificateHandInReadTimeout)
	}
	was := deploymentCertificateHandInReadTimeout
	deploymentCertificateHandInReadTimeout = time.Second
	defer func() { deploymentCertificateHandInReadTimeout = was }()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Headers complete, a body promised and never sent.
	_, _ = io.WriteString(conn, "PUT /deployment-certificates HTTP/1.1\r\nHost: x\r\n"+certrenewal.HandInSignatureHeader+": QUJD\r\nContent-Length: 1000\r\n\r\npartial")
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	started := time.Now()
	answer, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("a body that never arrived was not answered within 15s (held open): %v", err)
	}
	if waited := time.Since(started); waited > 8*time.Second {
		t.Fatalf("the connection was held for %s", waited)
	}
	if answer.StatusCode != http.StatusBadRequest {
		t.Fatalf("a body that never arrived was answered %d", answer.StatusCode)
	}
}

// stalledPUT opens a request with its headers complete and a body promised and never finished, and returns the
// answer and how long it took to arrive.
func stalledPUT(t *testing.T, addr, headers string) (*http.Response, time.Duration) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_, _ = io.WriteString(conn, "PUT /deployment-certificates HTTP/1.1\r\nHost: x\r\n"+headers+"Content-Length: 100000\r\n\r\npartial")
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	started := time.Now()
	answer, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("a refusal was not sent while the body was being waited for (held 15s): %v", err)
	}
	return answer, time.Since(started)
}

// The refusals that come BEFORE the body is read — no signature, and too many requests — were written to a
// server that reads what is left of the body before it sends them, so that the connection can be kept. A sender
// who never finished held the connection through the refusal. The handler test above calls the handler and never
// meets that; this one goes through the server.
func TestARefusalBeforeTheBodyIsSentWithoutTheBodyBeingWaitedFor(t *testing.T) {
	dir := t.TempDir()
	_, _, rootPath := handInRootForTest(t, dir)
	store := newDeploymentCertificateRenewals(nil)
	store.rootPath = rootPath
	was := deploymentCertificateHandInReadTimeout
	deploymentCertificateHandInReadTimeout = time.Second
	defer func() { deploymentCertificateHandInReadTimeout = was }()

	serve := func(limiter *tokenBucketLimiter) *httptest.Server {
		mux := http.NewServeMux()
		registerDeploymentCertificateRenewalRoutes(mux, func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }, store, "")
		var handler http.Handler = mux
		if limiter != nil {
			handler = rateLimitMiddleware(mux, limiter, isRateLimitedEdgePath)
		}
		srv := httptest.NewUnstartedServer(handler)
		srv.Config = hardenedHTTPServer("", "test", handler)
		srv.Start()
		t.Cleanup(srv.Close)
		return srv
	}

	// No signature: 401, at once, and the connection is not kept.
	answer, waited := stalledPUT(t, serve(nil).Listener.Addr().String(), "")
	if answer.StatusCode != http.StatusUnauthorized || waited > 5*time.Second {
		t.Fatalf("no signature: status %d after %s", answer.StatusCode, waited)
	}
	if !answer.Close {
		t.Fatal("no signature: the connection is kept for a sender who has not finished its body")
	}

	// Too many requests: the limiter refuses before the handler runs.
	limited := serve(newTokenBucketLimiter(1, 1))
	first, err := http.DefaultClient.Do(mustRequest(t, http.MethodPut, "http://"+limited.Listener.Addr().String()+"/deployment-certificates"))
	if err != nil {
		t.Fatal(err)
	}
	first.Body.Close()
	answer, waited = stalledPUT(t, limited.Listener.Addr().String(), "")
	if answer.StatusCode != http.StatusTooManyRequests || waited > 5*time.Second {
		t.Fatalf("too many requests: status %d after %s", answer.StatusCode, waited)
	}
	if !answer.Close {
		t.Fatal("too many requests: the connection is kept for a sender who has not finished its body")
	}
}

func mustRequest(t *testing.T, method, url string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The hand-in is behind the limit that guards the doors anybody can knock on; reading one renewal by its key is not.
func TestTheHandInIsBehindTheLimitForUnauthenticatedDoors(t *testing.T) {
	if !isRateLimitedEdgePath("/deployment-certificates") {
		t.Fatal("the hand-in is not rate limited")
	}
	if isRateLimitedEdgePath("/deployment-certificates/" + strings.Repeat("a", 64)) {
		t.Fatal("reading a renewal by its key is rate limited as if it were the hand-in")
	}
}
