package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/connector"
	"github.com/lantern-networks/dsse-core/decision"
	devicestore "github.com/lantern-networks/dsse-core/device"
	"github.com/lantern-networks/dsse-core/dns"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/grantstore"
	"github.com/lantern-networks/dsse-core/idpregistry"
	"github.com/lantern-networks/dsse-core/logs"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
)

const muxTestTenant = "auth-resume-test"

type testMux struct {
	w      *hijackableCONNECTResponseWriter
	reader *bufio.Reader
	next   uint32
	rules  *policy.Store
	logDir string
}

// openTestMux is a device's tunnel to the production handler.
func openTestMux(t *testing.T, names *dns.ConntrackStore, policies []model.Policy, change ...func(*serverConfig, *policy.Store)) *testMux {
	t.Helper()
	const device = "resume-device"
	if os.Getenv("DSSE_DNS_RESOLVER_UPSTREAM") == "" {
		t.Setenv("DSSE_DNS_RESOLVER_UPSTREAM", "127.0.0.1:1") // no answer, and no question sent out of the test
	}
	bundle := model.PolicyBundle{TenantID: muxTestTenant}
	devices := devicestore.NewStore()
	if _, err := devices.Register(model.Device{ID: device, TenantID: muxTestTenant, DeviceTrustLevel: "noncompliant"}, bundle, time.Now()); err != nil {
		t.Fatal(err)
	}
	logDir := t.TempDir()
	writer, err := logs.NewWriter(logDir)
	if err != nil {
		t.Fatal(err)
	}
	rules := policy.NewStore(policies)
	config := serverConfig{Writer: writer, Evaluator: decision.Evaluator{PolicyBundle: bundle, Policies: policies}, PolicyStore: rules,
		DeviceStore: devices, DNSConntrack: names, ClientlessBaseURL: "https://portal.example", StepUpBindingSecret: "local-test-secret"}
	for _, c := range change {
		c(&config, rules)
	}
	handler := newServerWithConfig(config)
	registry := theIdPRegistry.Load()
	if _, err := registry.Upsert(idpregistry.Connection{IdPID: "corp", TenantID: muxTestTenant, Type: "oidc", Issuer: "https://idp.example", AuthorizationEndpoint: "https://idp.example/auth", ClientID: "client", VerifiedDomains: []string{"example"}}); err != nil {
		t.Fatal(err)
	}
	authTestAssign(t, registry, muxTestTenant, device, "user", "corp")
	req := httptest.NewRequest(http.MethodConnect, "/steer-mux", nil)
	cert := leafWithCN(t, device)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	w := newHijackableCONNECTResponseWriter()
	done := make(chan struct{})
	go func() { defer close(done); handler.ServeHTTP(w, req) }()
	t.Cleanup(func() { w.close(); <-done })
	_ = w.clientConn.SetDeadline(time.Now().Add(5 * time.Second))
	m := &testMux{w: w, reader: bufio.NewReader(w.clientConn), rules: rules, logDir: logDir}
	if response, err := http.ReadResponse(m.reader, req); err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("mux: %v %v", response, err)
	}
	return m
}

// open opens a flow and sends the client's first bytes without waiting for an answer, as the agents do.
func (m *testMux) open(t *testing.T, authority string, first []byte) uint32 {
	t.Helper()
	m.next++
	if err := authTestFrame(m.w.clientConn, m.next, 0, []byte(authority+"\x00op="+testAuthPrincipal+" ls="+testAuthSession)); err != nil {
		t.Fatal(err)
	}
	if len(first) > 0 {
		m.send(t, m.next, first)
	}
	return m.next
}

func (m *testMux) send(t *testing.T, id uint32, b []byte) {
	t.Helper()
	if err := authTestFrame(m.w.clientConn, id, 1, b); err != nil {
		t.Fatal(err)
	}
}

// frame returns the next frame of one flow.
func (m *testMux) frame(t *testing.T, id uint32) (byte, []byte) {
	t.Helper()
	for {
		header := make([]byte, 9)
		if _, err := io.ReadFull(m.reader, header); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, binary.BigEndian.Uint32(header[5:]))
		if _, err := io.ReadFull(m.reader, body); err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint32(header[:4]) == id {
			return header[4], body
		}
	}
}

// Two sites at one address, one of them denied: each is judged as itself, whichever was looked up last. Over http the
// opening of the connection is the only decision there is.
func TestSitesSharingAnAddressAreJudgedAsThemselves(t *testing.T) {
	const address = "127.0.0.1" // nothing listens on its port 80 here: a connection let through ends without an answer
	get := func(host string) []byte { return []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n") }
	deny := []model.Policy{
		{ID: "deny-bad", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": "bad.example"}, Action: model.PolicyAction{Decision: "deny"}},
		{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": 80}, Action: model.PolicyAction{Decision: "allow"}},
	}
	for _, tc := range []struct {
		name    string
		lookups []string
		asks    string
		refused bool
	}{
		{"denied, looked up last", []string{"good.example", "bad.example"}, "bad.example", true},
		{"denied, another looked up since", []string{"bad.example", "good.example"}, "bad.example", true},
		{"allowed, the denied one looked up since", []string{"good.example", "bad.example"}, "good.example", false},
		{"denied, looked up through another Edge", []string{"good.example"}, "BAD.example.", true},
		{"denied, no lookup seen", nil, "bad.example:80", true},
		{"a name never answered with this address does not lift a refusal", []string{"bad.example"}, "elsewhere.example", true},
	} {
		names := dns.NewConntrackStore()
		for _, n := range tc.lookups {
			names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: n, ResolvedIPs: []string{address}, TTLSeconds: 60}, time.Now())
		}
		m := openTestMux(t, names, deny)
		kind, body := m.frame(t, m.open(t, address+":80", get(tc.asks)))
		if refused := kind == 1 && bytes.Contains(body, []byte(" 403 ")); refused != tc.refused {
			t.Errorf("%s: refused=%v, want %v (frame %d %.60q)", tc.name, refused, tc.refused, kind, body)
		}
	}
}

func TestTheNameIsReadAndTheBytesPutBack(t *testing.T) {
	hello := string(clientHelloFor(t, "Site.Example"))
	request := "GET / HTTP/1.1\r\nHost: Site.Example:80\r\n\r\nbody"
	site := func(scheme string) siteClaim { return siteClaim{scheme, "site.example", false} }
	for name, tc := range map[string]struct {
		port  int
		sends []string
		want  siteClaim
	}{
		"TLS":                        {443, []string{hello}, site("https")},
		"TLS in pieces":              {443, []string{hello[:3], hello[3:]}, site("https")},
		"TLS on 8443":                {8443, []string{hello}, site("https")},
		"TLS on 8080":                {8080, []string{hello}, site("https")},
		"http in pieces":             {80, []string{"GE", "T / HTTP/1.1\r\nHo", "st: Site.Example:80\r\n", "\r\nbody"}, site("http")},
		"http on 8080":               {8080, []string{request}, site("http")},
		"http on 443":                {443, []string{request}, site("http")},
		"an address as Host":         {80, []string{"GET / HTTP/1.1\r\nHost: 203.0.113.7\r\n\r\n"}, siteClaim{"http", "", false}},
		"a malformed head":           {80, []string{"GET / HTTP/1.1\r\nX: y\r\nX : a.example\r\n\r\n"}, siteClaim{}},
		"not http, waits for answer": {80, []string{"\x01HELLO"}, siteClaim{}},
		"a word, waits for answer":   {80, []string{"HELLO"}, siteClaim{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			whole := strings.Join(tc.sends, "")
			type result struct {
				claim siteClaim
				back  string
			}
			done := make(chan result, 1)
			go edgeplane.NewSteerMux(server).Run(func(_ uint32, _ string, vc *edgeplane.MuxVirtualConn) {
				claim := readSiteClaim(vc, tc.port)
				back := make([]byte, len(whole))
				_, _ = io.ReadFull(vc, back)
				done <- result{claim, string(back)}
			})
			if err := authTestFrame(client, 1, 0, []byte("x:1")); err != nil {
				t.Fatal(err)
			}
			for _, b := range tc.sends {
				if err := authTestFrame(client, 1, 1, []byte(b)); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case got := <-done:
				if got.claim != tc.want || got.back != whole {
					t.Errorf("%+v, want %+v; bytes unchanged: %v", got.claim, tc.want, got.back == whole)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("still waiting")
			}
		})
	}
	// Where the server speaks first, nothing is read.
	if got := readSiteClaim(unreadable{}, 22); got != (siteClaim{}) {
		t.Error("port 22 was read")
	}
}

// unreadable panics when anything is read from it.
type unreadable struct{ firstBytesConn }

// allowWeb is the rule for everything the others do not name.
var allowWeb = model.Policy{ID: "allow-web", TenantID: muxTestTenant, Status: "active", Priority: 9, Conditions: map[string]any{"destination_port": []any{80, 443}}, Action: model.PolicyAction{Decision: "allow"}}

func signInRule(id, site string, metadata map[string]any) model.Policy {
	return model.Policy{ID: id, TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": site}, Action: model.PolicyAction{Decision: "require_reauthentication"}, Metadata: metadata}
}

// Two sites at one address, both asking for a sign-in: the one the connection is for decides what is asked, and when
// this Edge cannot tell, one sign-in has to satisfy both.
func TestTheStrongerSignInOfTwoSitesIsNotLost(t *testing.T) {
	const address = "203.0.113.7"
	weak := signInRule("a", "a.example", map[string]any{"max_age_seconds": 600, "required_amr": []string{"pwd"}})
	strong := signInRule("b", "b.example", map[string]any{"required_idp_id": "corp", "min_acr": "strong", "required_amr": []string{"mfa", "pwd"}})
	other := signInRule("c", "c.example", map[string]any{"min_acr": "another"})
	asked := func(t *testing.T, lookups []string, site string) (byte, url.Values) {
		names := dns.NewConntrackStore()
		for _, n := range lookups {
			names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: n, ResolvedIPs: []string{address}, TTLSeconds: 60}, time.Now())
		}
		m := openTestMux(t, names, []model.Policy{weak, strong, other, allowWeb})
		kind, body := m.frame(t, m.open(t, address+":443", clientHelloFor(t, site)))
		start, err := url.Parse(string(body))
		if err != nil {
			return kind, nil
		}
		return kind, start.Query()
	}
	for name, tc := range map[string]struct {
		stub    string
		lookups []string
		site    string
		want    string // return_to acr amr max_age
	}{
		"its own answer":               {"", []string{"b.example", "a.example"}, "b.example", "https://b.example:443 strong mfa,pwd "},
		"the weaker one, its own":      {"", []string{"b.example", "a.example"}, "a.example", "https://a.example:443  pwd 600"},
		"not known here":               {"", []string{"a.example"}, "b.example", "https://203.0.113.7:443 strong pwd,mfa 600"},
		"not known here, then asked":   {"b.example=203.0.113.7", []string{"a.example"}, "b.example", "https://b.example:443 strong mfa,pwd "},
		"asked, and somewhere else":    {"b.example=203.0.113.8", []string{"a.example"}, "b.example", "https://203.0.113.7:443 strong pwd,mfa 600"},
		"nothing known, only its rule": {"", nil, "b.example", "https://b.example:443 strong mfa,pwd "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("DSSE_DNS_STUB", tc.stub)
			kind, q := asked(t, tc.lookups, tc.site)
			if got := strings.Join([]string{q.Get("return_to"), q.Get("acr"), q.Get("amr"), q.Get("max_age")}, " "); kind != 3 || got != tc.want {
				t.Errorf("frame %d asks for %q, want %q", kind, got, tc.want)
			}
		})
	}
	// One sign-in cannot be both: nothing is asked for and nothing is let through.
	if kind, q := asked(t, []string{"c.example"}, "b.example"); kind == 3 {
		t.Errorf("asked for %v", q)
	}
}

// A connection opened ahead of use is decided by the rules in force when it is used.
func TestAConnectionOpenedAheadIsDecidedWhenItIsUsed(t *testing.T) {
	allow := model.Policy{ID: "p", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"destination_port": 80}, Action: model.PolicyAction{Decision: "allow"}}
	m := openTestMux(t, dns.NewConntrackStore(), []model.Policy{allow})
	early := m.open(t, "127.0.0.1:80", nil)
	time.Sleep(200 * time.Millisecond) // the flow is waiting for its first bytes
	deny := allow
	deny.Action.Decision = "deny"
	if _, err := m.rules.Upsert(context.Background(), deny, muxTestTenant, time.Now()); err != nil {
		t.Fatal(err)
	}
	m.send(t, early, []byte("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"))
	if kind, body := m.frame(t, early); kind != 1 || !bytes.Contains(body, []byte(" 403 ")) {
		t.Fatalf("decided by the rules of before: frame %d %.60q", kind, body)
	}
}

// What a flow sent before it was held counts against what a held flow may keep.
func TestAHeldFlowCountsWhatWasReadAhead(t *testing.T) {
	m := openTestMux(t, dns.NewConntrackStore(), []model.Policy{signInRule("a", "a.example", nil), allowWeb})
	head := func(size int) []byte {
		return []byte("GET / HTTP/1.1\r\nHost: a.example\r\nX: " + strings.Repeat("x", size) + "\r\n\r\n")
	}
	if kind, _ := m.frame(t, m.open(t, "203.0.113.7:80", head(8<<10))); kind != 3 {
		t.Fatalf("a request within the bound was not held: frame %d", kind)
	}
	if kind, _ := m.frame(t, m.open(t, "203.0.113.7:80", head(18<<10))); kind != 2 {
		t.Fatalf("a request beyond the bound was held: frame %d", kind)
	}
}

// When a web connection names no site, every site known at its address is considered, on every web port.
func TestAConnectionThatNamesNoSiteIsNotGivenAnothersPermission(t *testing.T) {
	names := dns.NewConntrackStore()
	for _, n := range []string{"bad.example", "good.example"} {
		names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: n, ResolvedIPs: []string{"127.0.0.1"}, TTLSeconds: 60}, time.Now())
	}
	m := openTestMux(t, names, []model.Policy{
		{ID: "deny-bad", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": "bad.example"}, Action: model.PolicyAction{Decision: "deny"}},
		{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": []any{80, 8080}}, Action: model.PolicyAction{Decision: "allow"}},
	})
	for _, tc := range []struct {
		port, host string
		refused    bool
	}{{"80", "127.0.0.1", true}, {"8080", "127.0.0.1", true}, {"8080", "bad.example", true}, {"8080", "good.example", false}} {
		kind, body := m.frame(t, m.open(t, "127.0.0.1:"+tc.port, []byte("GET / HTTP/1.1\r\nHost: "+tc.host+"\r\n\r\n")))
		if refused := kind == 1 && bytes.Contains(body, []byte(" 403 ")); refused != tc.refused {
			t.Errorf("%s on %s: refused=%v (frame %d %.60q)", tc.host, tc.port, refused, kind, body)
		}
	}
}

// A second request on an open connection, for another site: denied, it does not reach the server and the connection
// ends; allowed, it goes through. The same on a connection opened by name.
func TestALaterRequestIsDecidedForItsOwnSite(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Skip("port 8080 is in use here")
	}
	var mu sync.Mutex
	var served []string
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served = append(served, r.Host)
		mu.Unlock()
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	names := dns.NewConntrackStore()
	names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: "good.example", ResolvedIPs: []string{"127.0.0.1"}, TTLSeconds: 60}, time.Now())
	m := openTestMux(t, names, []model.Policy{
		{ID: "deny-bad", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": "bad.example"}, Action: model.PolicyAction{Decision: "deny"}},
		signInRule("sign-in", "private.example", nil),
		{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": 8080}, Action: model.PolicyAction{Decision: "allow"}},
	})
	get := func(host string) []byte { return []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n") }
	for _, tc := range []struct{ opened, first, refused string }{
		{"127.0.0.1", "good.example", "bad.example"}, {"127.0.0.1", "good.example", "private.example"}, {"localhost", "localhost", "bad.example"},
	} {
		served = nil
		id := m.open(t, tc.opened+":8080", get(tc.first))
		if kind, body := m.frame(t, id); kind != 1 || !bytes.Contains(body, []byte(" 200 ")) {
			t.Fatalf("%s: frame %d %.80q", tc.first, kind, body)
		}
		m.send(t, id, get("other.example"))
		if kind, body := m.frame(t, id); kind != 1 || !bytes.Contains(body, []byte(" 200 ")) {
			t.Fatalf("other.example: frame %d %.80q", kind, body)
		}
		m.send(t, id, get(tc.refused))
		if kind, body := m.frame(t, id); kind != 2 {
			t.Fatalf("%s: frame %d %.80q", tc.refused, kind, body)
		}
		mu.Lock()
		if got := strings.Join(served, " "); got != tc.first+" other.example" {
			t.Errorf("reached the server: %s", got)
		}
		mu.Unlock()
		// The record names the site that was refused, however the connection was opened.
		written, err := os.ReadFile(filepath.Join(m.logDir, "access.log.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		var last model.AccessLog
		lines := bytes.Split(bytes.TrimSpace(written), []byte("\n"))
		if err := json.Unmarshal(lines[len(lines)-1], &last); err != nil {
			t.Fatal(err)
		}
		if last.Destination == nil || *last.Destination != tc.refused || last.Decision == "allow" {
			t.Errorf("recorded: %.400s", lines[len(lines)-1])
		}
	}
}

// What was let through earlier on a connection is not let through again once a rule denies it: not a site it comes back
// to, not the one it was opened for, and not the one it is asking for all along.
func TestARuleMadeMeanwhileAppliesToTheNextRequest(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Skip("port 8080 is in use here")
	}
	var mu sync.Mutex
	served := map[string]int{}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served[r.Host]++
		mu.Unlock()
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	get := func(host string) []byte { return []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n") }
	for _, tc := range []struct {
		opened string
		before []string
		denied string // the rule made after those, and the next request
	}{
		{"127.0.0.1", []string{"a.example", "b.example", "a.example"}, "b.example"},
		{"127.0.0.1", []string{"a.example", "b.example"}, "a.example"},
		{"127.0.0.1", []string{"a.example"}, "a.example"},
		{"localhost", []string{"localhost", "b.example"}, "localhost"},
	} {
		clear(served)
		names := dns.NewConntrackStore()
		names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: "a.example", ResolvedIPs: []string{"127.0.0.1"}, TTLSeconds: 60}, time.Now())
		m := openTestMux(t, names, []model.Policy{{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": 8080}, Action: model.PolicyAction{Decision: "allow"}}})
		var id uint32
		times := 0
		for i, host := range tc.before {
			if i == 0 {
				id = m.open(t, tc.opened+":8080", get(host))
			} else {
				m.send(t, id, get(host))
			}
			if kind, body := m.frame(t, id); kind != 1 || !bytes.Contains(body, []byte(" 200 ")) {
				t.Fatalf("%s: frame %d %.80q", host, kind, body)
			}
			if host == tc.denied {
				times++
			}
		}
		deny := model.Policy{ID: "deny", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": tc.denied}, Action: model.PolicyAction{Decision: "deny"}}
		if _, err := m.rules.Upsert(context.Background(), deny, muxTestTenant, time.Now()); err != nil {
			t.Fatal(err)
		}
		m.send(t, id, get(tc.denied))
		if kind, body := m.frame(t, id); kind != 2 {
			t.Errorf("%v, then %s denied: frame %d %.80q", tc.before, tc.denied, kind, body)
		}
		mu.Lock()
		if served[tc.denied] != times {
			t.Errorf("%v, then %s denied: it reached the server", tc.before, tc.denied)
		}
		mu.Unlock()
	}
}

// How the client speaks decides what the sign-in is for, whether the connection was opened by name or to an address,
// and whatever the port suggests.
func TestASignInIsForHowTheConnectionReallySpeaks(t *testing.T) {
	names := dns.NewConntrackStore()
	names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: "app.example", ResolvedIPs: []string{"203.0.113.7"}, TTLSeconds: 60}, time.Now())
	m := openTestMux(t, names, []model.Policy{signInRule("s", "app.example", nil)})
	plain := []byte("GET / HTTP/1.1\r\nHost: app.example\r\n\r\n")
	for _, host := range []string{"app.example", "203.0.113.7"} {
		for _, port := range []string{"80", "443", "8080", "8443"} {
			for scheme, first := range map[string][]byte{"http": plain, "https": clientHelloFor(t, "app.example")} {
				kind, body := m.frame(t, m.open(t, host+":"+port, first))
				start, err := url.Parse(string(body))
				if want := scheme + "://app.example:" + port; kind != 3 || err != nil || start.Query().Get("return_to") != want {
					t.Errorf("%s:%s: frame %d %.200q, want a sign-in for %s", host, port, kind, body, want)
				}
			}
		}
	}
}

// A client that says nothing until the wait is over is judged by its port, and once more by what it then says.
func TestWhatIsSaidAfterTheWaitIsJudged(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:8443")
	if err != nil {
		t.Skip("port 8443 is in use here")
	}
	server := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	for _, granted := range []string{"https://localhost:8443", "http://localhost:8443"} {
		m := openTestMux(t, dns.NewConntrackStore(), []model.Policy{signInRule("s", "localhost", nil)})
		provider, _ := theIdPRegistry.Load().Get(muxTestTenant, "corp")
		for _, scope := range slices.Compact([]string{"https://localhost:8443", granted}) { // the first lets the silent connection open
			if _, err := theGrantStore.Load().Mint(grantstore.Grant{GrantID: scope, TenantID: muxTestTenant, UserID: "user", DeviceID: "resume-device", IdPID: "corp", Issuer: provider.Issuer,
				OSPrincipal: testAuthPrincipal, OSSession: testAuthSession, ProviderConfigSHA256: authEvidenceForOwner(provider, "resume-device", testAuthPrincipal, testAuthSession), Scope: scope}, time.Minute, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		id := m.open(t, "localhost:8443", nil)
		time.Sleep(clientSpeaksWait + 500*time.Millisecond)
		_ = m.w.clientConn.SetDeadline(time.Now().Add(5 * time.Second))
		m.send(t, id, []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"))
		kind, body := m.frame(t, id)
		if want := byte(2) - byte(strings.Count(granted, "http:")); kind != want {
			t.Errorf("signed in for %s: frame %d %.80q", granted, kind, body)
		}
	}
}

// A held flow goes on with the sign-in it asked for. When the rules changed meanwhile and now ask for one for something
// else, the one that was made is not that.
func TestAHeldFlowGoesOnOnlyWithTheSignInItNeedsNow(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Skip("port 8080 is in use here")
	}
	server := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	for _, changed := range []bool{false, true} {
		web := model.Policy{ID: "web", TenantID: muxTestTenant, Status: "active", Priority: 9, Conditions: map[string]any{"destination_port": 8080}, Action: model.PolicyAction{Decision: "allow"}}
		m := openTestMux(t, dns.NewConntrackStore(), []model.Policy{signInRule("b", "b.example", nil), web})
		id := m.open(t, "127.0.0.1:8080", []byte("GET / HTTP/1.1\r\nHost: b.example\r\n\r\n"))
		kind, body := m.frame(t, id)
		start, err := url.Parse(string(body))
		if kind != 3 || err != nil || start.Query().Get("return_to") != "http://b.example:8080" {
			t.Fatalf("frame %d %q", kind, body)
		}
		if changed { // now the address itself needs a sign-in too
			web.Action.Decision = "require_reauthentication"
			if _, err := m.rules.Upsert(context.Background(), web, muxTestTenant, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		provider, _ := theIdPRegistry.Load().Get(muxTestTenant, "corp")
		if _, err := theGrantStore.Load().Mint(grantstore.Grant{GrantID: "held", TenantID: muxTestTenant, UserID: "user", DeviceID: "resume-device", IdPID: "corp", Issuer: provider.Issuer,
			OSPrincipal: testAuthPrincipal, OSSession: testAuthSession, ProviderConfigSHA256: authEvidenceForOwner(provider, "resume-device", testAuthPrincipal, testAuthSession), Scope: "http://b.example:8080"}, time.Minute, time.Now()); err != nil {
			t.Fatal(err)
		}
		served := false
		for kind != 2 && !served {
			kind, body = m.frame(t, id)
			served = served || kind == 1 && bytes.Contains(body, []byte(" 200 "))
		}
		if served == changed {
			t.Errorf("rules changed=%v: reached the server=%v", changed, served)
		}
	}
}

// A sign-in is asked for by the rules of the way a flow goes. When the route layer says another way by the time it is
// made, the flow is not let go on: the next connection is decided anew.
func TestAHeldFlowDoesNotGoOnAnotherWayThanTheOneItSignedInFor(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Skip("port 8080 is in use here")
	}
	reached := false
	server := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	registry := connector.NewRegistry()
	web := model.Policy{ID: "web", TenantID: muxTestTenant, Status: "active", Priority: 9, Conditions: map[string]any{"destination_port": 8080}, Action: model.PolicyAction{Decision: "allow"}}
	m := openTestMux(t, dns.NewConntrackStore(), []model.Policy{signInRule("b", "b.example", nil), web}, func(c *serverConfig, _ *policy.Store) { c.Registry = registry })
	id := m.open(t, "127.0.0.1:8080", []byte("GET / HTTP/1.1\r\nHost: b.example\r\n\r\n"))
	kind, body := m.frame(t, id)
	if kind != 3 {
		t.Fatalf("frame %d %q", kind, body)
	}
	// Meanwhile a Connector is given the address.
	if _, err := registry.Register(model.ConnectorRegistration{ID: "conn", TenantID: muxTestTenant, Status: "active", PrivateBaseURL: "https://internal.invalid",
		ReachableRoutes: model.ConnectorReachableRoutes{CIDRs: []string{"127.0.0.1/32"}}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	provider, _ := theIdPRegistry.Load().Get(muxTestTenant, "corp")
	if _, err := theGrantStore.Load().Mint(grantstore.Grant{GrantID: "held-route", TenantID: muxTestTenant, UserID: "user", DeviceID: "resume-device", IdPID: "corp", Issuer: provider.Issuer,
		OSPrincipal: testAuthPrincipal, OSSession: testAuthSession, ProviderConfigSHA256: authEvidenceForOwner(provider, "resume-device", testAuthPrincipal, testAuthSession), Scope: "http://b.example:8080"}, time.Minute, time.Now()); err != nil {
		t.Fatal(err)
	}
	for kind != 2 {
		kind, _ = m.frame(t, id)
	}
	written, _ := os.ReadFile(filepath.Join(m.logDir, "access.log.jsonl"))
	if reached || !strings.Contains(string(written), reasonCodeResumeRefused) {
		t.Errorf("reached the server=%v; %.600s", reached, written)
	}
}
