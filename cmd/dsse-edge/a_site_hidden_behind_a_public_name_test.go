package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/lantern-networks/dsse-core/dns"
	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
)

// echConfigFor is a published ECH configuration with that public name.
func echConfigFor(t *testing.T, public string) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte{1, 0, 0x20, 0, 32}, key.PublicKey().Bytes()...)
	body = append(body, 0, 4, 0, 1, 0, 1, 0, byte(len(public)))
	body = append(append(body, public...), 0, 0)
	config := append([]byte{0xfe, 0x0d, 0, byte(len(body))}, body...)
	return append([]byte{0, byte(len(config))}, config...)
}

func hiddenClientHello(t *testing.T, site string, config []byte) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: site, MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: config}).Handshake()
	}()
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 8192)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// echUpstream is the resolver this Edge asks: it answers HTTPS questions for the names in published with their ECH
// configuration, if they have one, and fails every other name.
func echUpstream(t *testing.T, published map[string][]byte) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			config, known := published[q.Questions[0].Name.String()]
			q.Response = true
			if !known {
				q.RCode = dnsmessage.RCodeServerFailure
			} else if q.Questions[0].Type == dnsmessage.TypeHTTPS && config != nil {
				body := &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}}
				body.SetParam(dnsmessage.SVCParamECH, config)
				q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET, TTL: 60}, Body: body}}
			}
			if out, err := q.Pack(); err == nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	t.Setenv("DSSE_DNS_RESOLVER_UPSTREAM", pc.LocalAddr().String())
}

// A denied site publishes ECH behind a public name at its own address. In a connection that is not decrypted, its
// refusal is not lifted by that name. Where it is known not to be hidden there, the extension means nothing.
func TestARefusalIsNotLiftedByAPublicName(t *testing.T) {
	published := map[string][]byte{"hidden.example.": echConfigFor(t, "public.invalid"), "elsewhere.example.": echConfigFor(t, "other.invalid"), "plain.example.": nil}
	echUpstream(t, published)
	logEveryDecision(t)
	const shared = "127.0.0.1"
	for _, tc := range []struct {
		denied  string
		ech     bool
		refused bool
		rule    string
	}{
		{"hidden.example", true, true, "deny"},
		{"unanswered.example", true, true, "deny"},
		{"elsewhere.example", true, false, "deny"},
		{"plain.example", true, false, "deny"},
		{"hidden.example", false, false, "deny"},
		{"hidden.example", true, true, "require_reauthentication"}, // whose sign-in it would be cannot be told
		{"hidden.example", false, false, "require_reauthentication"},
	} {
		// unconfirmed: opened by the address, where nobody was given the name shown. Without ECH the flow is then judged by
		// the rules of both, and a sign-in is for the address; with it, a sign-in for the address is not one for the site.
		const unconfirmed = "the address, the name shown not known there"
		for _, opened := range []string{tc.denied, shared, "public.invalid", "front.example", unconfirmed} {
			names := dns.NewConntrackStore()
			at, want := []string{"public.invalid", tc.denied}, tc.refused
			switch opened {
			case "front.example":
				at[0] = opened // a site of its own; the public name was looked up by nobody
			case unconfirmed:
				at, opened, want = at[1:], shared, tc.refused || tc.rule == "deny"
			}
			for _, n := range at {
				names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: n, ResolvedIPs: []string{shared}, TTLSeconds: 60}, time.Now())
			}
			m := openTestMux(t, names, []model.Policy{
				{ID: "deny", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": tc.denied}, Action: model.PolicyAction{Decision: tc.rule}},
				{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": 443}, Action: model.PolicyAction{Decision: "allow"}},
			})
			hello := clientHelloFor(t, "public.invalid")
			if tc.ech {
				hello = hiddenClientHello(t, "inner.example", echConfigFor(t, "public.invalid"))
			}
			m.open(t, opened+":443", hello)
			var written []byte
			for i := 0; i < 200 && len(written) == 0; i++ {
				time.Sleep(20 * time.Millisecond)
				written, _ = os.ReadFile(filepath.Join(m.logDir, "access.log.jsonl"))
			}
			if refused := strings.Contains(string(written), `"decision":"deny"`); len(written) == 0 || refused != want {
				t.Errorf("%s %s, opened as %s with %v known there, ech %v: refused %v, want %v (%.300s)", tc.denied, tc.rule, opened, at, tc.ech, refused, want, written)
			}
		}
	}
}

func TestASiteMayHideWhenNoNameIsShown(t *testing.T) {
	names := flowNames{addresses: func(string, string, time.Time) []string { return []string{"192.0.2.1"} },
		echNames: func(context.Context, string, string, time.Time) ([]string, error) { return nil, nil }}
	if !names.mayHideBehind(context.Background(), "hidden.example", "") {
		t.Error("a ClientHello with ECH and no server name was taken for one that hides nothing")
	}
	if names.mayHideBehind(context.Background(), "hidden.example", "public.example") {
		t.Error("a site known to publish no ECH was taken for a hidden one")
	}
}

// One rule, whatever is known of the flow and wherever the other name came from: a site the flow may be for that would
// be treated differently refuses it, unless that site is known not to hide behind the name shown.
func TestEverySiteAFlowMayBeForIsHeldToTheOneRule(t *testing.T) {
	const shown, other, address = "public.example", "other.example", "192.0.2.1"
	both := map[string][]string{shown: {address}, other: {address}}
	flows := map[string]struct {
		site     flowSite
		openedAs string
		recorded map[string][]string
	}{
		"opened by address, the name shown known there":      {flowSite{host: address, confirmed: shown}, "", both},
		"opened by address, the name shown not known there":  {flowSite{host: address, known: []string{other}, claimed: shown}, "", map[string][]string{other: {address}}},
		"opened by the other name":                           {flowSite{host: other, confirmed: other}, "", nil},
		"opened by address; what was known there has lapsed": {flowSite{host: address, known: []string{other}, claimed: shown}, "", nil},
		"opened by the other name, known":                    {flowSite{host: other, confirmed: other}, "", map[string][]string{other: {address}}},
		"opened by the other name, taken to the name shown":  {flowSite{host: shown, confirmed: shown}, other, both},
		"opened by the other name the Edge never answered":   {flowSite{host: shown, confirmed: shown}, other, nil},
		"opened by the name shown":                           {flowSite{host: shown, confirmed: shown}, "", both},
	}
	treatments := map[string]struct {
		decision           string
		content, decrypted bool
		differently        bool
	}{
		"allowed":                                {"allow", false, true, false},
		"refused":                                {"deny", false, false, true},
		"asked to sign in":                       {"require_reauthentication", false, false, true},
		"checked for what is sent":               {"allow", true, true, true},
		"would be checked, were it decrypted":    {"allow", true, false, false},
		"decrypted, and nothing stops what goes": {"allow", false, true, false},
	}
	hides := map[string]struct {
		names []string
		err   error
		may   bool
	}{
		"behind the name shown": {[]string{shown}, nil, true},
		"cannot be found out":   {nil, errors.New("no answer"), true},
		"publishes no ECH":      {nil, nil, false},
		"behind another name":   {[]string{"elsewhere.example"}, nil, false},
	}
	for flowName, flow := range flows {
		for treatmentName, treatment := range treatments {
			for hideName, hide := range hides {
				asked := 0
				names := flowNames{tenant: "t",
					addresses: func(_, name string, _ time.Time) []string { return flow.recorded[name] },
					at: func(_, ip string, _ time.Time) (answered []string, latest string) {
						for name, at := range flow.recorded {
							if slices.Contains(at, ip) {
								answered = append(answered, name)
							}
						}
						return answered, ""
					},
					echNames: func(_ context.Context, _, name string, _ time.Time) ([]string, error) {
						if asked++; name != other {
							t.Errorf("%s: asked about %s", flowName, name)
						}
						return hide.names, hide.err
					}}
				evaluate := func(req model.DecisionRequest) (model.DecisionRequest, model.AccessDecision) {
					if req.FQDN == other {
						return req, model.AccessDecision{Decision: treatment.decision}
					}
					return req, model.AccessDecision{Decision: "allow"}
				}
				needsContent := func(name string, _ model.AccessDecision) bool {
					return name == other && treatment.content && treatment.decrypted
				}
				flow.site.port, flow.site.scheme = "443", "https"
				refused, hidden := flow.site.siteECHMayHide(context.Background(), names, flow.openedAs, shown, model.DecisionRequest{FQDN: shown}, evaluate, needsContent)
				// A name this Edge gave no device an address for is not asked about: it may be an internal one.
				known := len(flow.recorded[other]) > 0
				want := treatment.differently && (hide.may || !known)
				if hidden != want || hidden && (refused.req.FQDN != other || refused.dec.Decision != "deny") {
					t.Errorf("%s; the other site is %s and %s: refused %v (%s %s), want %v", flowName, treatmentName, hideName, hidden, refused.req.FQDN, refused.dec.Decision, want)
				}
				if wantAsked := treatment.differently && known; (asked > 0) != wantAsked {
					t.Errorf("%s; the other site is %s and %s: asked %d times, want asked %v", flowName, treatmentName, hideName, asked, wantAsked)
				}
			}
		}
	}
}

// A site whose uploads are checked, and stopped, when its connection is decrypted is not reached undecrypted behind a
// name that is exempt from it. One whose rule only observes loses nothing that would have stopped anything.
func TestACheckThatStopsUploadsIsNotLostBehindAPublicName(t *testing.T) {
	published := map[string][]byte{"hidden.example.": echConfigFor(t, "public.invalid"), "plain.example.": nil}
	echUpstream(t, published)
	logEveryDecision(t)
	const shared = "127.0.0.1"
	for _, tc := range []struct {
		checked, onMatch string
		ech, exempt      bool
		everywhere       bool // the check is a rule of its own, for every site, and not part of the site's rule
		refused          bool
		seen             bool // the name shown is decrypted here as well, so nothing is hidden from this Edge
	}{
		{"hidden.example", "block", true, false, false, true, false},
		{"hidden.example", "authenticate", true, false, false, true, false},
		{"hidden.example", "block", true, false, true, true, false},
		{"hidden.example", "observe", true, false, false, false, false},
		{"hidden.example", "observe", true, false, true, false, false},
		{"hidden.example", "block", false, false, false, false, false}, // the site is seen
		{"plain.example", "block", true, false, false, false, false},   // known not to hide there
		{"hidden.example", "block", true, true, false, false, false},   // its own connection would not be decrypted either
		{checked: "hidden.example", onMatch: "block", ech: true, seen: true},
	} {
		names := dns.NewConntrackStore()
		for _, n := range []string{"public.invalid", tc.checked} {
			names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: n, ResolvedIPs: []string{shared}, TTLSeconds: 60}, time.Now())
		}
		site := model.Policy{ID: "checked", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": tc.checked}, Action: model.PolicyAction{Decision: "allow"}}
		saved := ""
		if tc.everywhere {
			saved = filepath.Join(t.TempDir(), "dlp_rules.json")
			file, err := cpStateBlobPersister(saved, nil, "dlp_rules")
			if err != nil {
				t.Fatal(err)
			}
			authored := newDLPRuleRuntimeStore()
			if err := authored.SetPersister(file); err != nil {
				t.Fatal(err)
			}
			authored.SetRules(muxTestTenant, []model.DLPRule{{ID: "everywhere", TenantID: muxTestTenant, Status: "active", Identifiers: []string{"credit_card"}, OnMatch: tc.onMatch}})
			if err := authored.PersistIfDirty(); err != nil {
				t.Fatal(err)
			}
		} else {
			site.DLP = &model.DLPSpec{Identifiers: []string{"credit_card"}, OnMatch: tc.onMatch}
		}
		m := openTestMux(t, names, []model.Policy{site,
			{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": 443}, Action: model.PolicyAction{Decision: "allow"}},
		}, func(c *serverConfig, _ *policy.Store) {
			c.DLPRuleStorePath = saved
			engine, err := edgeplane.NewNetworkExtensionLabTLSInterception([]string{"*"}, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			exempt := []string{"public.invalid"}
			if tc.seen {
				exempt = nil
			}
			if tc.exempt {
				exempt = append(exempt, tc.checked)
			}
			engine.SetBypassHosts(exempt)
			c.NetworkExtensionLabTLS = engine
		})
		hello := clientHelloFor(t, "public.invalid")
		if tc.ech {
			hello = hiddenClientHello(t, "inner.example", echConfigFor(t, "public.invalid"))
		}
		m.open(t, shared+":443", hello)
		var written []byte
		for i := 0; i < 200 && len(written) == 0; i++ {
			time.Sleep(20 * time.Millisecond)
			written, _ = os.ReadFile(filepath.Join(m.logDir, "access.log.jsonl"))
		}
		if refused := strings.Contains(string(written), reasonCodeHiddenSite); len(written) == 0 || refused != tc.refused {
			t.Errorf("%+v: refused %v (%.400s)", tc, refused, written)
		}
	}
}

// On a port where the client may wait for the server, a ClientHello that comes after the connection was let through is
// held to the same rule as one that was there when it opened.
func TestAClientHelloThatComesLateIsHeldToTheSameRule(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:8443")
	if err != nil {
		t.Skip("port 8443 is in use here")
	}
	defer listener.Close()
	// On this port nothing is asked: what a site publishes for the port is not what it publishes for 443.
	echUpstream(t, map[string][]byte{"hidden.example.": nil})
	names := dns.NewConntrackStore()
	for _, n := range []string{"localhost", "hidden.example"} {
		names.RecordEdgeAnswer(dns.ObservationRequest{TenantID: muxTestTenant, FQDN: n, ResolvedIPs: []string{"127.0.0.1"}, TTLSeconds: 60}, time.Now())
	}
	m := openTestMux(t, names, []model.Policy{
		{ID: "deny", TenantID: muxTestTenant, Status: "active", Priority: 1, Conditions: map[string]any{"fqdn": "hidden.example"}, Action: model.PolicyAction{Decision: "deny"}},
		{ID: "allow", TenantID: muxTestTenant, Status: "active", Priority: 2, Conditions: map[string]any{"destination_port": 8443}, Action: model.PolicyAction{Decision: "allow"}},
	})
	hello := hiddenClientHello(t, "inner.example", echConfigFor(t, "public.invalid"))
	id := m.open(t, "localhost:8443", nil)
	time.Sleep(clientSpeaksWait + 500*time.Millisecond)
	_ = m.w.clientConn.SetDeadline(time.Now().Add(5 * time.Second))
	m.send(t, id, hello)
	if kind, body := m.frame(t, id); kind != 2 {
		t.Errorf("frame %d %.80q", kind, body)
	}
	written, _ := os.ReadFile(filepath.Join(m.logDir, "access.log.jsonl"))
	if !strings.Contains(string(written), reasonCodeHiddenSite) {
		t.Errorf("%.600s", written)
	}
}

func TestWhatStopsOnTheContentOfAConnection(t *testing.T) {
	inspect := func(metadata map[string]any) model.DecisionAction {
		return model.DecisionAction{Type: "dlp_inspect", Metadata: metadata}
	}
	policies := newDLPPolicyObjectStore()
	if err := policies.Upsert(model.DLPPolicyObject{ID: "named", TenantID: "t", Name: "named", Identifiers: []string{"credit_card"}, OnMatch: "block"}); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		actions []model.DecisionAction
		want    bool
	}{
		"nothing":                         {nil, false},
		"observed":                        {[]model.DecisionAction{inspect(map[string]any{"identifiers": []string{"credit_card"}, "action": "observe"})}, false},
		"warned":                          {[]model.DecisionAction{inspect(map[string]any{"identifiers": []string{"credit_card"}, "action": "warn"})}, false},
		"blocked":                         {[]model.DecisionAction{inspect(map[string]any{"identifiers": []string{"credit_card"}, "action": "block"})}, true},
		"stopped with 401":                {[]model.DecisionAction{inspect(map[string]any{"identifiers": []string{"credit_card"}, "action": "authenticate"})}, true},
		"a named policy that blocks":      {[]model.DecisionAction{inspect(map[string]any{"dlp_policy_id": "named", "action": "observe"})}, true},
		"a named policy nobody can find":  {[]model.DecisionAction{inspect(map[string]any{"dlp_policy_id": "gone", "action": "observe"})}, true},
		"held to the company's accounts":  {[]model.DecisionAction{{Type: "inject_saas_tenant_restriction_header"}}, true},
		"something recorded, not stopped": {[]model.DecisionAction{{Type: "emit_audit_event"}}, false},
	} {
		if got := stopsOnContent(model.AccessDecision{TenantID: "t", Decision: "allow", Actions: tc.actions}, policies); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
