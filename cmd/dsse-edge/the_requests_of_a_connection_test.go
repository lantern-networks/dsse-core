package main

import (
	"cmp"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/dns"
	"github.com/lantern-networks/dsse-core/model"
)

// Every site named by a request is asked about, wherever the bytes were cut, and never one a body only looks like.
func TestEveryRequestOfAConnectionIsAskedAbout(t *testing.T) {
	const next = "GET / HTTP/1.1\r\nHost: bad.example\r\n\r\n"
	get := func(host string) string { return "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n" }
	for name, tc := range map[string]struct {
		sent string
		want string // names asked about; "-" for a request that names none
		ends bool   // the connection is ended
	}{
		"two sites":                    {get("good.example") + get("BAD.example.:80"), "good.example bad.example", false},
		"after a body":                 {"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello" + next, "a.example bad.example", false},
		"a body that looks like one":   {"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 37\r\n\r\n" + next + get("c.example"), "a.example c.example", false},
		"after chunks":                 {"POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n25;x=y\r\n" + next + "\r\n0\r\nT: v\r\n\r\n" + next, "a.example bad.example", false},
		"an absolute target":           {"GET http://bad.example/x HTTP/1.1\r\nHost: good.example\r\n\r\n", "bad.example good.example", false},
		"a proxy request":              {"CONNECT bad.example:443 HTTP/1.1\r\nHost: good.example\r\n\r\n", "bad.example good.example", false},
		"another method":               {"PROPFIND / HTTP/1.1\r\nHost: bad.example\r\n\r\n", "bad.example", false},
		"empty lines first":            {"\r\n\n" + next, "bad.example", false},
		"no Host":                      {"GET / HTTP/1.0\r\n\r\n" + next, "- bad.example", false},
		"an address":                   {get("203.0.113.7:80") + get("[2001:db8::7]"), "- -", false},
		"an upgrade that was refused":  {"GET / HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\n\r\n" + next, "a.example bad.example", false},
		"an upgrade":                   {"GET / HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\n\r\n\x82\x05hello\n" + next, "a.example", false},
		"not http":                     {"\x00\x01\n" + next, "", false},
		"a word":                       {"HELLO", "", false},
		"TLS":                          {string(clientHelloFor(t, "Bad.example")) + next, "bad.example", false},
		"both lengths":                 {"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", "", true},
		"two lengths":                  {"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", "", true},
		"a signed length":              {"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n", "", true},
		"an empty length":              {"POST / HTTP/1.1\r\nContent-Length:\r\n\r\n", "", true},
		"another coding":               {"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", "", true},
		"two Hosts":                    {"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n", "", true},
		"a space before the colon":     {"GET / HTTP/1.1\r\nHost : a.example\r\n\r\n", "", true},
		"a folded header":              {"GET / HTTP/1.1\r\nX: a\r\n Host: b.example\r\n\r\n", "", true},
		"a bare line feed":             {"GET / HTTP/1.1\r\nX: a\nContent-Length: 5\r\n\r\n", "", true},
		"a bare line feed after GET":   {"GET / HTTP/1.1\nHost: bad.example\n\n", "", true},
		"a loose request line":         {"GET  / HTTP/1.1\r\nHost: bad.example\r\n\r\n", "", true},
		"a Host read two ways":         {"GET / HTTP/1.1\r\nHost: a.example,b.example\r\n\r\n", "", true},
		"a user in the target":         {"GET http://good.example@bad.example/ HTTP/1.1\r\n\r\n", "", true},
		"a bad chunk":                  {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcd\r\n", "-", true},
		"other bytes between requests": {get("a.example") + "\x00\x01", "a.example", true},
		"http/2":                       {"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "", true},
	} {
		for _, size := range []int{1, 7, len(tc.sent)} {
			var asked []string
			w := &requestWatch{permit: func(_, n string) bool { asked = append(asked, cmp.Or(n, "-")); return true }}
			ok := true
			for rest := tc.sent; rest != "" && ok; {
				n := min(size, len(rest))
				ok = w.feed([]byte(rest[:n]))
				rest = rest[n:]
			}
			if got := strings.Join(asked, " "); got != tc.want || ok == tc.ends {
				t.Errorf("%s, %d at a time: asked %q ended=%v, want %q %v", name, size, got, !ok, tc.want, tc.ends)
			}
		}
	}
	private := &requestWatch{http2: true, permit: func(scheme, _ string) bool { return scheme == "http" }}
	if !private.feed([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")) {
		t.Error("http/2 to a private application was ended")
	}
}

// Nothing is held back while a request is incomplete, and a refused one ends the connection before its last byte.
func TestARefusedRequestDoesNotReachTheServer(t *testing.T) {
	client, edge := net.Pipe()
	defer client.Close()
	w := &requestWatch{Conn: edge, permit: func(_, n string) bool { return n != "bad.example" }}
	first := "GET / HTTP/1.1\r\nHost: good.example\r\n\r\nGET / HTTP/1.1\r\nHost: bad"
	go func() {
		_, _ = client.Write([]byte(first))
		_, _ = client.Write([]byte(".example\r\n\r\n"))
	}()
	_ = edge.SetDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len(first))
	if _, err := io.ReadFull(w, got); err != nil || string(got) != first {
		t.Fatalf("%q %v", got, err)
	}
	if n, err := w.Read(got); n != 0 || err != io.EOF {
		t.Fatalf("the refused request went on: %q %v", got[:n], err)
	}
}

// A server that ends its connection ends the device's: a response without a length is over only then.
func TestTheEndOfAServersConnectionReachesTheDevice(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Skip("port 8080 is in use here")
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 4096))
			_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\n\r\nall of it"))
			_ = c.Close()
		}
	}()
	allow := model.Policy{ID: "web", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"destination_port": 8080}, Action: model.PolicyAction{Decision: "allow"}}
	m := openTestMux(t, dns.NewConntrackStore(), []model.Policy{allow})
	id := m.open(t, "127.0.0.1:8080", []byte("GET / HTTP/1.0\r\nHost: site.example\r\n\r\n"))
	var got []byte
	for {
		kind, body := m.frame(t, id) // fails when nothing comes
		if kind == 2 {
			break
		}
		if kind == 1 {
			got = append(got, body...)
		}
	}
	if !strings.HasSuffix(string(got), "all of it") {
		t.Errorf("ended after %q", got)
	}
}
