package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/deploymentcrl"
)

// The name certificates carry for the revocation lists is answered over plain HTTP on the port the plan publishes
// them on. Checked like a TLS door it was asked for a certificate on 443, where the shipped plans answer nothing:
// a correct deployment failed, and an answer on 443 would have said nothing about a list.
func TestTheRevocationListsNameIsCheckedByFetchingTheRootsList(t *testing.T) {
	now := time.Now()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Deployment Root"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(der)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &otherKey.PublicKey, otherKey)
	other, _ := x509.ParseCertificate(otherDER)

	listFrom := func(signer *x509.Certificate, signerKey *ecdsa.PrivateKey, this, next time.Time) []byte {
		out, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: this, NextUpdate: next}, signer, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	list := func(signer *x509.Certificate, signerKey *ecdsa.PrivateKey, next time.Time) []byte {
		out, err := listFrom(signer, signerKey, now.Add(-time.Minute), next), error(nil)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	served := list(root, key, now.Add(time.Hour))
	asked := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		if !strings.HasSuffix(r.URL.Path, ".crl") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(served)
	}))
	defer srv.Close()
	at, _ := url.Parse(srv.URL)
	origin := "http://crl.example.test:" + at.Port()
	entry := clientHostEntry{Name: "crl.example.test", IP: net.ParseIP("127.0.0.1")}
	resolve := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	dialed := ""
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = addr
		return (&net.Dialer{}).DialContext(ctx, network, at.Host)
	}
	probe := func(anchors ...*x509.Certificate) clientHostProbe {
		return probeClientRevocationListHost(context.Background(), entry, origin, anchors, resolve, dial, now)
	}

	if got := probe(root); !got.OK {
		t.Fatalf("a deployment that publishes its lists as planned failed: %s", got.Error)
	}
	want, _ := deploymentcrl.DistributionPoints([]string{origin}, root, root)
	wantURL, _ := url.Parse(want[0])
	if asked != wantURL.Path || dialed != "crl.example.test:"+at.Port() {
		t.Fatalf("asked %q at %q; want the root's list %q on the plan's port %s, not 443", asked, dialed, wantURL.Path, at.Port())
	}
	// A list another root signed is not this deployment's.
	if got := probe(other); got.OK {
		t.Fatal("a list the deployment's root did not sign passed")
	}
	// No root, no check — said, not passed.
	if got := probe(); got.OK || !strings.Contains(got.Error, "-ca") {
		t.Fatalf("without the root: %+v", got)
	}
	// A lapsed list is what a device refuses.
	served = list(root, key, now.Add(-time.Second))
	if got := probe(root); got.OK || !strings.Contains(got.Error, "not one a device accepts") {
		t.Fatalf("a lapsed list passed: %+v", got)
	}
	// A list dated ahead of this machine's clock: its signature and its end are fine, and a device refuses it.
	served = listFrom(root, key, now.Add(6*time.Hour), now.Add(12*time.Hour))
	if got := probe(root); got.OK {
		t.Fatal("a list dated in the future passed, which the product's own revocation check refuses")
	}
	// Something other than a list.
	served = []byte("<html>not a list</html>")
	if got := probe(root); got.OK {
		t.Fatal("an answer that is not a list passed")
	}
	// A name resolving somewhere else.
	elsewhere := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}}, nil
	}
	if got := probeClientRevocationListHost(context.Background(), entry, origin, []*x509.Certificate{root}, elsewhere, dial, now); got.OK {
		t.Fatal("a name that resolves outside the declared entry passed")
	}
}

// A name the plan uses both as a door and for the revocation lists is checked as both. Checked for the list
// alone, a wrong certificate on its door went unseen until a device reached it.
func TestANameThatIsADoorAndCarriesTheListsIsCheckedAsBoth(t *testing.T) {
	entry := clientHostEntry{Name: "portal.example.test", IP: net.ParseIP("127.0.0.1")}
	resolve := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	asked := map[string]int{}
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		asked[addr]++
		return nil, errors.New("nothing answers in this test")
	}
	// As a list only: 443 is not asked.
	got := probeClientNameForEveryRoleItHas(context.Background(), entry, false, "http://portal.example.test:8080", nil, nil, resolve, dial, time.Now())
	if asked["portal.example.test:443"] != 0 {
		t.Fatal("a name that only carries the lists was asked for a certificate on 443")
	}
	// As both: the door on 443 is asked too, and its failure fails the name.
	asked = map[string]int{}
	got = probeClientNameForEveryRoleItHas(context.Background(), entry, true, "http://portal.example.test:8080", x509.NewCertPool(), nil, resolve, dial, time.Now())
	if asked["portal.example.test:443"] != 1 {
		t.Fatalf("the door of a name used for both was not checked: %v", asked)
	}
	if got.OK || !strings.Contains(got.Error, "as a door on 443") {
		t.Fatalf("a door that does not answer passed because the name also carries the lists: %+v", got)
	}
	// As a door only: nothing about lists.
	asked = map[string]int{}
	_ = probeClientNameForEveryRoleItHas(context.Background(), entry, true, "", x509.NewCertPool(), nil, resolve, dial, time.Now())
	if len(asked) != 1 || asked["portal.example.test:443"] != 1 {
		t.Fatalf("a door was asked for something else: %v", asked)
	}
}

// And in the hosts lines such a name stays on its door's machine: the lists are answered there too, and moving the
// name to the founding machine would move the door.
func TestANameThatIsAlsoADoorKeepsItsDoorsAddress(t *testing.T) {
	for _, file := range []string{"three-regions-multi-edge.json", "one-region-three-independent-entries.json"} {
		p, err := LoadPlan("../../docs/plans/" + file)
		if err != nil {
			t.Fatal(err)
		}
		// A door that is not on the founding machine, also named for the lists.
		var door string
		before := p.clientHostsAddresses()
		founding := before["admin."+p.Deployment]
		for name, at := range before {
			if at != "" && at != founding && at != before[strings.ToLower(p.DeploymentCRLOrigins[0][len("http://"):])] && strings.Contains(name, "agents") {
				door = name
				break
			}
		}
		if door == "" {
			for name, at := range before {
				if at != "" && at != founding {
					door = name
					break
				}
			}
		}
		if door == "" {
			t.Fatalf("%s: no door away from the founding machine to test with", file)
		}
		was := before[door]
		p.DeploymentCRLOrigins = []string{"http://" + door}
		if !p.clientTLSDoorNames(nil)[door] {
			t.Fatalf("%s: %s is not taken for a door once it also carries the lists", file, door)
		}
		if now := p.clientHostsAddresses()[door]; now != was {
			t.Fatalf("%s: %s moved from %s to %s when it was also named for the lists", file, door, was, now)
		}
	}
}

func TestOnlyANameThePlanAnswersListsOnIsCheckedThatWay(t *testing.T) {
	p, err := LoadPlan("../../docs/plans/three-regions-multi-edge.json")
	if err != nil {
		t.Fatal(err)
	}
	byHost := p.deploymentCRLOriginByHost()
	if len(byHost) != 1 {
		t.Fatalf("the shipped plan names %d list origin(s): %v", len(byHost), byHost)
	}
	for name, origin := range byHost {
		if !strings.HasPrefix(origin, "http://"+name) {
			t.Fatalf("%s -> %s", name, origin)
		}
	}
	if _, isList := byHost["agents."+p.Deployment]; isList {
		t.Fatal("a TLS door is taken for the revocation lists' name")
	}
	p.DeploymentCRLHTTPListen = ""
	if len(p.deploymentCRLOriginByHost()) != 0 {
		t.Fatal("a list published elsewhere is checked as if this deployment answered it")
	}
}
