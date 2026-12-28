package dnsresolver

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/lantern-networks/dsse-core/dnsech"
)

func httpsAnswer(t *testing.T, priority uint16, ech []byte, change func(*dnsmessage.Message)) []byte {
	t.Helper()
	name := dnsmessage.MustNewName("site.example.")
	body := &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: priority, Target: dnsmessage.MustNewName(".")}}
	if ech != nil {
		body.SetParam(dnsmessage.SVCParamECH, ech)
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET, TTL: 60}, Body: body}}}
	if change != nil {
		change(&m)
	}
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func config(public string) []byte {
	body := append([]byte{1, 0, 0x20, 0, 2, 8, 8, 0, 4, 0, 1, 0, 1, 0, byte(len(public))}, public...)
	body = append(body, 0, 0)
	unknown := []byte{0xfe, 0x0a, 0, 1, 9}
	all := append(unknown, append([]byte{0xfe, 0x0d, 0, byte(len(body))}, body...)...)
	return append([]byte{0, byte(len(all))}, all...)
}

func TestThePublicNamesASiteHidesBehind(t *testing.T) {
	good := config("public.example")
	for name, tc := range map[string]struct {
		raw    []byte
		want   []string
		failed bool
	}{
		"published":   {httpsAnswer(t, 1, good, nil), []string{"public.example"}, false},
		"none":        {httpsAnswer(t, 1, nil, nil), nil, false},
		"alias":       {httpsAnswer(t, 0, nil, nil), nil, true},
		"cut short":   {httpsAnswer(t, 1, good[:len(good)-6], nil), nil, true},
		"truncated":   {httpsAnswer(t, 1, nil, func(m *dnsmessage.Message) { m.Truncated = true }), nil, true},
		"name error":  {httpsAnswer(t, 1, nil, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError }), nil, true},
		"not a reply": {[]byte{1}, nil, true},
	} {
		got, err := dnsech.PublicNames(tc.raw)
		if !slices.Equal(got, tc.want) || (err != nil) != tc.failed {
			t.Errorf("%s: %v %v, want %v", name, got, err, tc.want)
		}
	}
}

type echoingUpstream struct {
	answer []byte
	asked  *int
}

func (u echoingUpstream) Resolve(raw []byte) ([]byte, error) {
	*u.asked++
	out := slices.Clone(u.answer)
	copy(out[:2], raw[:2])
	return out, nil
}

// This Edge reads the names; a device still gets the answer without them.
func TestADeviceIsNotGivenTheECHThisEdgeReads(t *testing.T) {
	asked := 0
	r := NewWithUpstream("t", echoingUpstream{httpsAnswer(t, 1, config("public.example"), nil), &asked}, nil)
	policy, err := PolicyFromDTO(PolicyDTO{StubIPv4: map[string]string{"stub.inside": "10.0.0.5"}, Sinkhole: map[string]string{"sunk.example": "10.0.0.6"}, Deny: []string{"denied.example"}})
	if err != nil {
		t.Fatal(err)
	}
	r.SetPolicy(policy)
	names, err := r.ECHPublicNames(context.Background(), "t", "Site.Example.", time.Now())
	if err != nil || !slices.Equal(names, []string{"public.example"}) {
		t.Fatalf("%v %v", names, err)
	}
	resp, err := r.HandleQueryForTenant(context.Background(), "t", dnsQuery(t, "site.example.", dnsmessage.TypeHTTPS), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if names, err := dnsech.PublicNames(resp); err != nil || len(names) != 0 {
		t.Fatalf("a device was given %v %v", names, err)
	}
	if _, err := r.ECHPublicNames(context.Background(), "t", "site.example", time.Now()); err != nil || asked != 2 {
		t.Fatalf("asked %d times, %v: an answer is remembered", asked, err)
	}
	// Nobody else is asked about a name this Edge answers for itself.
	for _, name := range []string{"stub.inside", "www.sunk.example", "denied.example"} {
		if _, err := r.ECHPublicNames(context.Background(), "t", name, time.Now()); err == nil || asked != 2 {
			t.Errorf("%s: %v, asked %d times", name, err, asked)
		}
	}
}

type changingUpstream struct {
	answer func() []byte
	asked  int
	fails  bool
}

func (u *changingUpstream) Resolve(raw []byte) ([]byte, error) {
	if u.asked++; u.fails {
		return nil, errors.New("no answer")
	}
	out := u.answer()
	copy(out[:2], raw[:2])
	return out, nil
}

// What a site publishes is asked again once the answer about it has run out: a site that starts to hide behind a name
// is not taken for one that does not. An answer that may not be kept is not, and when no new one comes nothing is known.
func TestWhatASitePublishesIsBelievedForAsLongAsTheAnswerSaid(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	lifetime := func(seconds uint32, soa bool) func(*dnsmessage.Message) {
		return func(m *dnsmessage.Message) {
			if !soa {
				m.Answers[0].Header.TTL = seconds
				return
			}
			zone := dnsmessage.MustNewName("example.")
			m.Answers = nil
			m.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: zone, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 3600},
				Body: &dnsmessage.SOAResource{NS: zone, MBox: zone, MinTTL: seconds}}}
		}
	}
	// alias: the answer passes on to another name and has no HTTPS record there. soaMinimum < 0: nor a SOA.
	alias := func(seconds uint32, soaMinimum int) func(*dnsmessage.Message) {
		return func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: seconds},
				Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("target.example.")}}}
			if soaMinimum >= 0 {
				zone := dnsmessage.MustNewName("example.")
				m.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: zone, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 3600},
					Body: &dnsmessage.SOAResource{NS: zone, MBox: zone, MinTTL: uint32(soaMinimum)}}}
			}
		}
	}
	for name, tc := range map[string]struct {
		first         func(*dnsmessage.Message)
		keptFor, gone time.Duration
	}{
		"another name, no record there: the zone's minute":      {alias(600, 60), 59 * time.Second, 61 * time.Second},
		"another name for half a minute, no record there":       {alias(30, 600), 29 * time.Second, 31 * time.Second},
		"another name, no record there, and nothing on keeping": {alias(600, -1), -1, 0},
		"a record for a minute":                                 {lifetime(60, false), 59 * time.Second, 61 * time.Second},
		"no record, for the zone's minute":                      {lifetime(60, true), 59 * time.Second, 61 * time.Second},
		"a record for a day":                                    {lifetime(86400, false), 299 * time.Second, 301 * time.Second}, // no longer than a device keeps an address
		"a record that may not be kept":                         {lifetime(0, false), -1, 0},
		"no record, and nothing on keeping":                     {func(m *dnsmessage.Message) { m.Answers = nil }, -1, 0},
	} {
		hides := false
		upstream := &changingUpstream{answer: func() []byte {
			if hides {
				return httpsAnswer(t, 1, config("public.example"), nil)
			}
			return httpsAnswer(t, 1, nil, tc.first)
		}}
		r := NewWithUpstream("t", upstream, nil)
		ask := func(after time.Duration) ([]string, error) {
			return r.ECHPublicNames(context.Background(), "t", "site.example", start.Add(after))
		}
		if got, err := ask(0); err != nil || len(got) != 0 {
			t.Fatalf("%s: %v %v", name, got, err)
		}
		hides = true
		if tc.keptFor >= 0 {
			if got, err := ask(tc.keptFor); err != nil || len(got) != 0 || upstream.asked != 1 {
				t.Errorf("%s: within its lifetime the answer was asked for again (%d) or changed: %v %v", name, upstream.asked, got, err)
			}
		}
		before := upstream.asked
		if got, err := ask(tc.gone); err != nil || !slices.Equal(got, []string{"public.example"}) || upstream.asked != before+1 {
			t.Errorf("%s: after its lifetime: %v %v, asked %d more times", name, got, err, upstream.asked-before)
		}
		// And when the next answer does not come, the last one is not what is known.
		upstream.fails = true
		if got, err := ask(tc.gone + 301*time.Second); err == nil {
			t.Errorf("%s: with no answer, still %v", name, got)
		}
	}
}
