package main

import (
	"bytes"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/dns"
	"github.com/lantern-networks/dsse-core/model"
)

// macOS names a connection by the address it goes to: the name last looked up there, by any application. The site the
// client asks for decides, in both directions, and only where the two names are at one address.
func TestAConnectionNamedForItsNeighbourIsJudgedAsTheSiteItAsksFor(t *testing.T) {
	const shared, other = "127.0.0.1", "127.0.0.2"
	deny := []model.Policy{
		{ID: "deny-bad", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": "bad.example"}, Action: model.PolicyAction{Decision: "deny"}},
		{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": 80}, Action: model.PolicyAction{Decision: "allow"}},
	}
	for _, tc := range []struct {
		name, opened, asks string
		refused            bool
		logged             string
	}{
		{"allowed, named for the denied one", "bad.example", "good.example", false, "good.example"},
		{"denied, named for the allowed one", "good.example", "bad.example", true, "bad.example"},
		{"named as it asks", "good.example", "good.example", false, "good.example"},
		{"a name at another address does not lift a refusal", "bad.example", "elsewhere.example", true, "bad.example"},
		{"a name at no known address does not lift a refusal", "bad.example", "unknown.example", true, "bad.example"},
	} {
		names := dns.NewConntrackStore()
		for n, ip := range map[string]string{"good.example": shared, "bad.example": shared, "elsewhere.example": other} {
			names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: n, ResolvedIPs: []string{ip}, TTLSeconds: 60}, time.Now())
		}
		m := openTestMux(t, names, deny)
		kind, body := m.frame(t, m.open(t, tc.opened+":80", []byte("GET / HTTP/1.1\r\nHost: "+tc.asks+"\r\n\r\n")))
		if refused := kind == 1 && bytes.Contains(body, []byte(" 403 ")); refused != tc.refused {
			t.Errorf("%s: refused=%v, want %v (frame %d %.60q)", tc.name, refused, tc.refused, kind, body)
		}
		if !tc.refused {
			continue
		}
		written, _ := os.ReadFile(filepath.Join(m.logDir, "access.log.jsonl"))
		if !bytes.Contains(written, []byte(`"destination":"`+tc.logged+`"`)) {
			t.Errorf("%s: the record does not name %s: %.400s", tc.name, tc.logged, written)
		}
	}
}

// And it is taken there: the neighbour's name leads nowhere from here, the name asked for does.
func TestAConnectionNamedForItsNeighbourIsTakenToTheSiteItAsksFor(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Skip("port 8080 is in use here")
	}
	if _, err := net.LookupHost("site.localhost"); err != nil {
		_ = listener.Close()
		t.Skip("names under localhost do not resolve here")
	}
	server := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	names := dns.NewConntrackStore()
	for _, n := range []string{"neighbour.invalid", "site.localhost"} {
		names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: n, ResolvedIPs: []string{"127.0.0.1"}, TTLSeconds: 60}, time.Now())
	}
	m := openTestMux(t, names, []model.Policy{{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": 8080}, Action: model.PolicyAction{Decision: "allow"}}})
	if kind, body := m.frame(t, m.open(t, "neighbour.invalid:8080", []byte("GET / HTTP/1.1\r\nHost: site.localhost\r\n\r\n"))); kind != 1 || !bytes.Contains(body, []byte(" 200 ")) {
		t.Fatalf("frame %d %.120q", kind, body)
	}
}

// Where a flow goes. Nothing is looked up for it: a name an agent gives may be an internal one.
func TestWhereAWebFlowGoes(t *testing.T) {
	sites := map[string]string{"app.inside.example": "hq", "wiki": "hq", "files.inside.example": "hq", "10.0.0.5": "hq", "app.branch.example": "branch"}
	at := map[string][]string{"one.example": {"192.0.2.1"}, "two.example": {"192.0.2.3", "192.0.2.1"}, "far.example": {"192.0.2.9"}}
	names := flowNames{tenant: "t", site: func(d string) (string, bool) { s, ok := sites[d]; return s, ok },
		addresses: func(_, name string, _ time.Time) []string { return at[name] }}
	https, http := func(n string) siteClaim { return siteClaim{scheme: "https", name: n} }, func(n string) siteClaim { return siteClaim{scheme: "http", name: n} }
	for _, tc := range []struct {
		opened    string
		claim     siteClaim
		decrypted bool
		want      string
	}{
		{"one.example", https("two.example"), false, "two.example"},
		{"One.Example.", http("two.example"), false, "two.example"},
		{"one.example", https("far.example"), false, "one.example"},
		{"one.example", https("far.example"), true, "far.example"},
		{"one.example", http("far.example"), false, "one.example"},
		{"one.example", https("never-seen.example"), false, "one.example"},
		{"one.example", https("never-seen.example"), true, "never-seen.example"},
		{"one.example", https(""), true, "one.example"},
		{"one.example", https("192.0.2.1"), true, "one.example"},
		{"intranet", https("intranet.example"), true, "intranet"},
		{"intranet.example", https("intranet"), true, "intranet.example"},
		{"192.0.2.1", https("two.example"), true, "192.0.2.1"},
		// A Connector declares the server name, at another Site than the address or name opened, or at none.
		{"one.example", https("app.inside.example"), false, "app.inside.example"},
		{"192.0.2.1", https("app.inside.example"), false, "app.inside.example"},
		{"192.0.2.1", https("wiki"), false, "wiki"},
		{"192.0.2.1", http("app.inside.example"), false, "192.0.2.1"},
		{"10.0.0.5", https("app.inside.example"), false, "10.0.0.5"},
		{"files.inside.example", https("app.inside.example"), false, "files.inside.example"},
		{"files.inside.example", https("one.example"), true, "one.example"},
		{"files.inside.example", https("app.inside.example"), true, "app.inside.example"},
		{"10.0.0.5", https("app.branch.example"), false, "app.branch.example"},
		{"files.inside.example", https("app.branch.example"), false, "app.branch.example"},
		{"10.0.0.5", http("app.branch.example"), false, "10.0.0.5"},
	} {
		if got := names.destinationAskedFor(tc.opened, tc.claim, tc.decrypted); got != tc.want {
			t.Errorf("opened as %q, asks for %v, decrypted %v: %q, want %q", tc.opened, tc.claim, tc.decrypted, got, tc.want)
		}
	}
}
