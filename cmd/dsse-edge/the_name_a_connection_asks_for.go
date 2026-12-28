package main

// An agent that opens connections to addresses (the Windows agent; any application that resolves names itself) leaves
// the site to be worked out. The Edge recovered it from its own DNS answers, and an address many sites share — every
// CDN — has one name there: the one looked up last. So a rule for one site was applied to another at the same address,
// in both directions: a site nobody had denied was refused, and a denied one was let through wherever the opening of
// the connection is the only decision — plain http, and sites that are not inspected.
//
// The client says which site it wants in its first bytes: the server name of a TLS ClientHello, the Host of an http
// request. They are looked at before anything about the flow is decided, and put back.
//
// What the client says is a claim. When this Edge's own resolver gives that address for that name, the connection is
// for that site and no other (flowSite.confirmed). Otherwise it may be for any site known at the address, or for the
// one claimed, and it has to satisfy the rules of all of them (siteJudgment).

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/lantern-networks/dsse-core/model"
)

// firstBytesConn is a flow whose first bytes can be looked at and put back.
type firstBytesConn interface {
	net.Conn
	Unread([]byte)
	WaitForInput(time.Duration) bool
}

// siteClaim is what the first bytes of a connection say: how it speaks ("https", "http", "" unknown) and the site.
//
// ech: the ClientHello carries the Encrypted ClientHello extension, so the server name may not be the site.
type siteClaim struct {
	scheme, name string
	ech          bool
}

const (
	maxPeekedHead = 64 << 10
	// clientSpeaksWait is how long a client that may be waiting for the server is waited for.
	clientSpeaksWait = 3 * time.Second
)

func isWebFamily(family string) bool { return family == "https" || family == "http" }

// readSiteClaim looks at the first bytes of a web connection, and puts them back. One opened by name needs it too: the
// port does not say whether it speaks TLS, and a sign-in for the one is not for the other. On 443 and 80 the client
// speaks first, and one that has not spoken yet has nothing to be decided. On the other web ports, and when the bytes
// may be another protocol's, the wait ends: what comes later is read, and judged, by requestWatch.
func readSiteClaim(conn firstBytesConn, port int) siteClaim {
	if conn == nil || !isWebFamily(steerServiceFamilyForPort(port)) {
		return siteClaim{}
	}
	var claim siteClaim
	var watch *requestWatch
	watch = &requestWatch{http2: true, permit: func(scheme, name string) bool {
		if claim.scheme == "" {
			claim = siteClaim{scheme: scheme, name: name, ech: watch.ech}
		}
		return true
	}}
	var read []byte
	defer func() { conn.Unread(read) }()
	buf := make([]byte, 4096)
	for len(read) < maxPeekedHead {
		serverMaySpeakFirst := len(read) == 0 && port != 443 && port != 80
		if (serverMaySpeakFirst || len(read) > 0 && !watch.tls && !beginsHTTPRequest(read)) && !conn.WaitForInput(clientSpeaksWait) {
			break
		}
		n, err := conn.Read(buf)
		read = append(read, buf[:n]...)
		if ok := watch.feed(buf[:n]); !ok || err != nil || watch.heads > 0 || watch.state == watchPassing {
			break
		}
	}
	return claim
}

func beginsHTTPRequest(b []byte) bool {
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace, http.MethodConnect} {
		m += " "
		if n := min(len(m), len(b)); string(b[:n]) == m[:n] {
			return true
		}
	}
	return false
}

// flowSite is which site a flow is for, worked out once when it opens. A sign-in may take minutes, and the names an
// address was looked up under lapse meanwhile; what is judged again then is the same question.
type flowSite struct {
	host, port string
	scheme     string // of a web connection; "" for any other flow
	confirmed  string
	claimed    string   // not confirmed
	known      []string // when none is confirmed: every name recorded for the address
}

// siteOfFlow works out the site of a flow. named is the name it was opened for, if it was.
func siteOfFlow(tenant, host, port, named, family string, claim siteClaim, namesAt func(tenantID, ip string, now time.Time) (answered []string, latest string)) flowSite {
	site := flowSite{host: host, port: port}
	if !isWebFamily(family) {
		return site
	}
	if site.scheme = claim.scheme; site.scheme == "" {
		site.scheme = family
	}
	if named = plainHostName(named); named != "" {
		site.confirmed = named
		return site
	}
	answered, latest := namesAt(tenant, host, time.Now())
	site.claimed = claim.name
	if latest != "" {
		site.known = []string{latest}
	}
	var same []string
	for _, name := range answered {
		if name == claim.name {
			site.confirm(name)
			return site
		}
		if sameSiteName(claim.name, name) {
			same = append(same, name)
		}
		if name != latest {
			site.known = append(site.known, name)
		}
	}
	if len(same) == 1 {
		site.confirm(same[0])
	}
	return site
}

func (s *flowSite) confirm(name string) { s.confirmed, s.claimed, s.known = name, "", nil }

// sameSiteName: a single label is the short form of a name inside the organization ("intranet" for intranet.example).
func sameSiteName(asked, name string) bool {
	return asked != "" && (asked == name || !strings.Contains(asked, ".") && strings.HasPrefix(name, asked+"."))
}

// covers reports whether the rules for name were part of what the flow was judged by when it opened.
func (s flowSite) covers(name string) bool {
	return sameSiteName(name, s.confirmed) || name == s.claimed || slices.ContainsFunc(s.known, func(k string) bool { return sameSiteName(name, k) })
}

// forRequest is the site a request on the open connection is for, named the way a new connection asking for it would be:
// how it really speaks, and, where the site was not confirmed, with every site known at the address.
func (s flowSite) forRequest(scheme, name string) flowSite {
	s.scheme = scheme
	switch {
	case name == "" || s.covers(name):
	case s.confirmed != "":
		s.confirm(name)
	default:
		s.claimed = name
	}
	return s
}

// signInFor is what a sign-in for name at this flow's port is recorded under. A web connection's sign-in is its site's,
// the same the requests inside it ask for; it is never one for the other protocol on the same port.
func (s flowSite) signInFor(name string) string {
	at := net.JoinHostPort(name, s.port)
	if s.scheme == "" {
		return at
	}
	return s.scheme + "://" + at
}

// siteJudgment is the decision for a flow, the request it was made for, and what a sign-in it asks for is for.
type siteJudgment struct {
	req         model.DecisionRequest
	dec         model.AccessDecision
	destination string
}

func (j siteJudgment) allowed() bool { return steerStrictness(j.dec) == 0 }

// judge decides a flow under the rules of every site it may be for. The strictest decision stands. When several ask for
// a sign-in, one has to satisfy them all: their requirements are put together, and requirements that cannot be met by
// one sign-in are met by none (authFlowRequirements).
func (s flowSite) judge(req model.DecisionRequest, evaluate func(model.DecisionRequest) (model.DecisionRequest, model.AccessDecision)) siteJudgment {
	names := slices.Clone(s.known)
	if s.confirmed != "" {
		names = []string{s.confirmed}
	} else if len(names) == 0 {
		names = []string{req.FQDN} // the bare address, or a flow that is not web
	}
	recorded := len(names)
	if s.claimed != "" {
		names = append(names, s.claimed)
	}
	var out siteJudgment
	for i, name := range names {
		asked, dec := evaluate(requestForSite(req, name))
		stricter := i == 0 || steerStrictness(dec) > steerStrictness(out.dec)
		if !stricter {
			if steerStrictness(dec) == 1 && steerStrictness(out.dec) == 1 {
				out.dec.Actions = append(slices.Clone(out.dec.Actions), dec.Actions...)
			}
			continue
		}
		// A sign-in is for the site when its name is confirmed, or when the rule for the claimed site is the only one that
		// asks. In every other case it is for the address: no other site's sign-in there is used, or made, for this one.
		at := s.host
		if s.scheme != "" && !asked.ConnectorRouteVerified && (s.confirmed != "" || i >= recorded) {
			at = name
		}
		out = siteJudgment{req: asked, dec: dec, destination: s.signInFor(at)}
	}
	return out
}

// requestForSite is the decision request of a flow, for one of the sites it may be for.
func requestForSite(req model.DecisionRequest, name string) model.DecisionRequest {
	req.FQDN = name
	if req.Destination != "" && net.ParseIP(req.Destination) == nil && plainHostName(req.Destination) != name {
		req.Destination = name // the flow was opened for another site; SaaS conditions and the log read this one
	}
	return req
}

func steerStrictness(dec model.AccessDecision) int {
	switch {
	case dec.Decision == "allow" || decisionPermitsConnectorRoute(dec.Decision):
		return 0
	case decisionRequiresOIDCRedirect(dec.Decision):
		return 1
	}
	return 2
}

// siteConfirmWait bounds the questions about one flow. Without an answer the flow is judged as unconfirmed.
const siteConfirmWait = 2 * time.Second

// flowNames is what this Edge's own resolver knows about one organization's names. A question is asked with the
// organization's DNS rules, and its answer is recorded as any other.
type flowNames struct {
	tenant    string
	resolve   func(ctx context.Context, tenantID string, raw []byte, now time.Time) ([]byte, error)
	addresses func(tenantID, name string, now time.Time) []string
	at        func(tenantID, ip string, now time.Time) (answered []string, latest string)
	// site is the Site whose Connector carries this name or address, if one does.
	site func(destination string) (string, bool)
	// forwarded: the organization's own DNS answers for this name.
	forwarded func(name string) bool
	// echNames are the public names a name publishes ECH under.
	echNames func(ctx context.Context, tenantID, name string, now time.Time) ([]string, error)
}

func (n flowNames) recorded(name string) []string {
	return n.addresses(n.tenant, name, time.Now())
}

// ask has the resolver answer for name, and reports whether it did in time.
func (n flowNames) ask(ctx context.Context, name string, kind dnsmessage.Type) bool {
	asked, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return false
	}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(time.Now().UnixNano()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: asked, Type: kind, Class: dnsmessage.ClassINET}}}
	raw, err := query.Pack()
	if err != nil {
		return false
	}
	answered := make(chan struct{})
	go func() { defer close(answered); _, _ = n.resolve(ctx, n.tenant, raw, time.Now()) }()
	select {
	case <-answered:
		return true
	case <-ctx.Done():
		return false
	}
}

// confirmClaim asks whether the claimed name has the flow's address, for the flows where it matters: the name was
// looked up through another Edge, or before this one started.
func (s *flowSite) confirmClaim(ctx context.Context, names flowNames) bool {
	if s.claimed == "" || !strings.Contains(s.claimed, ".") {
		return false
	}
	if _, private := names.site(s.claimed); private && !names.forwarded(s.claimed) {
		return false // its Site resolves it; the question would take an internal name to a public resolver
	}
	address, kind := net.ParseIP(s.host), dnsmessage.TypeA
	if address.To4() == nil {
		kind = dnsmessage.TypeAAAA
	}
	ctx, cancel := context.WithTimeout(ctx, siteConfirmWait)
	defer cancel()
	if !names.ask(ctx, s.claimed, kind) {
		return false
	}
	for _, a := range names.recorded(s.claimed) {
		if address.Equal(net.ParseIP(a)) {
			s.confirm(s.claimed)
			return true
		}
	}
	return false
}

// destinationAskedFor is where a web flow goes: what it is decided as, and the only place it is carried to.
//
// macOS names a connection by the address it goes to, so where sites share one, the name is the last one anybody looked
// up there: another site's rules and DLP would be applied, and a decrypted request would be sent to that site. The site
// the client asks for stands instead, as if the agent had opened the flow for it, when
//   - its connection is decrypted here: every request in it is then seen, and is sent to that site; or
//   - this Edge's resolver gave the organization's devices one address for the two; or
//   - a Connector declares it, and the flow was not opened to that Connector's own Site. Two Sites may use one address
//     range, and the server name is what tells their applications apart.
//
// Otherwise the flow goes where it was opened to, under the rules of both. Nobody is asked anything for this: a name an
// agent gives may be an internal one.
func (n flowNames) destinationAskedFor(opened string, claim siteClaim, decrypted bool) string {
	named, asked := plainHostName(opened), claim.name
	if named == "" || asked == "" || net.ParseIP(asked) != nil || named == asked {
		return opened
	}
	if claim.scheme == "https" {
		if its, declared := n.site(asked); declared {
			if at, carried := n.site(named); !carried || at != its {
				return asked
			}
		}
	}
	if net.ParseIP(named) != nil || !strings.Contains(asked, ".") || sameSiteName(named, asked) {
		return opened
	}
	if claim.scheme == "https" && decrypted {
		return asked
	}
	at := n.recorded(named)
	if slices.ContainsFunc(n.recorded(asked), func(a string) bool { return slices.Contains(at, a) }) {
		return asked
	}
	return opened
}

// siteECHMayHide is the one rule for a connection that is relayed without being decrypted and whose ClientHello carries
// the ECH extension. The server name it shows may be the public name another site hides behind, or, as every current
// browser sends the extension to every site, simply the site; nothing in the connection says which.
//
// Such a connection is let through only as what it is seen to be, and only if no other site it may be for would have
// been treated differently. The other sites are every name known for it, wherever the name came from: the name the
// agent gave, the names the flow was judged by, and the names this Edge's resolver gave the organization's devices at
// its addresses. One of them is treated differently when the rules refuse it or ask for a sign-in (whose sign-in it
// would be cannot be told, and one made for the address is not one made for the site), or when needsContent says its
// connection would have been decrypted here for a check that can stop what is sent. If such a site publishes ECH under
// the name shown, or that cannot be found out, the connection is refused. Without ECH, or decrypted, the site is seen.
func (s flowSite) siteECHMayHide(ctx context.Context, names flowNames, openedAs, shown string, req model.DecisionRequest,
	evaluate func(model.DecisionRequest) (model.DecisionRequest, model.AccessDecision), needsContent func(name string, dec model.AccessDecision) bool) (siteJudgment, bool) {
	var others, addresses []string
	add := func(found ...string) {
		for _, name := range found {
			if name = plainHostName(name); name != "" && name != shown && net.ParseIP(name) == nil && !slices.Contains(others, name) {
				others = append(others, name)
			}
		}
	}
	for _, from := range append([]string{openedAs, s.host, s.confirmed, s.claimed}, s.known...) {
		if net.ParseIP(from) != nil {
			addresses = append(addresses, from)
		} else if from = plainHostName(from); from != "" {
			add(from)
			addresses = append(addresses, names.recorded(from)...)
		}
	}
	for _, address := range addresses {
		answered, latest := names.at(names.tenant, address, time.Now())
		add(answered...)
		add(latest)
	}
	var differently []siteJudgment
	for _, name := range others {
		asked, dec := evaluate(requestForSite(req, name))
		if steerStrictness(dec) > 0 || needsContent(name, dec) {
			differently = append(differently, siteJudgment{req: asked, dec: refusedAsHiddenSite(dec)})
		}
	}
	if len(differently) == 0 {
		return siteJudgment{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, siteConfirmWait)
	defer cancel()
	hidden := make([]bool, len(differently))
	var asking sync.WaitGroup
	for i := range differently {
		asking.Add(1)
		go func() {
			defer asking.Done()
			hidden[i] = s.port != "443" || names.mayHideBehind(ctx, differently[i].req.FQDN, shown)
		}()
	}
	asking.Wait()
	if i := slices.Index(hidden, true); i >= 0 {
		return differently[i], true
	}
	return siteJudgment{}, false
}

const reasonCodeHiddenSite = "ech_may_hide_site"

func refusedAsHiddenSite(dec model.AccessDecision) model.AccessDecision {
	reason := "Denied: this connection hides which site it is for (ECH), and it may be this one."
	dec.Decision, dec.Reason = "deny", &reason
	dec.ReasonCodes = append(slices.Clone(dec.ReasonCodes), reasonCodeHiddenSite)
	return dec
}

// mayHideBehind reports whether name publishes ECH with that public name, or whether that could not be found out. Only
// a name this Edge has answered a device for is asked about, and it is asked the same way.
func (n flowNames) mayHideBehind(ctx context.Context, name, public string) bool {
	if public == "" || len(n.recorded(name)) == 0 {
		return true
	}
	type answer struct {
		names []string
		err   error
	}
	answered := make(chan answer, 1)
	go func() {
		found, err := n.echNames(ctx, n.tenant, name, time.Now())
		answered <- answer{found, err}
	}()
	select {
	case a := <-answered:
		return a.err != nil || slices.ContainsFunc(a.names, func(p string) bool { return plainHostName(p) == public })
	case <-ctx.Done():
		return true
	}
}
