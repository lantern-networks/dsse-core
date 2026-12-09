package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/authrollout"
	"github.com/lantern-networks/dsse-core/blobstore"
	"github.com/lantern-networks/dsse-core/enrolledinventory"
)

func pkiTestAuthorities(t *testing.T) (*tenantTransportAuthority, *tenantDeviceAuthority, *tenantInterceptionAuthority) {
	t.Helper()
	tr := newTenantTransportAuthority(nil, nil, time.Now)
	if _, err := tr.EnsureCA("tenant_a", "a.dsse.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RotateCA("tenant_a"); err != nil {
		t.Fatal(err)
	}
	de := newTenantDeviceAuthority(nil, nil, time.Now)
	if _, err := de.EnsureCA("tenant_a", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := de.RotateCA("tenant_a"); err != nil {
		t.Fatal(err)
	}
	in := newTenantInterceptionAuthority(nil, nil, time.Now)
	for i := 0; i < 2; i++ {
		root, key := interceptionTestCA(t, "root", nil, nil, time.Now())
		issuer, ik := interceptionTestCA(t, "issuer", root, key, time.Now())
		if _, err := in.Import("tenant_a", certPEMForTest(root), certPEMForTest(issuer), ecKeyPEMForTest(t, ik)); err != nil {
			t.Fatal(err)
		}
	}
	return tr, de, in
}

// Exercise the actual six admin paths: rejection must preserve both authorities and generation.
func TestPKIAdminTransitionsRequireEvidence(t *testing.T) {
	for _, gateMode := range []string{"missing", "unavailable", "accepted"} {
		for _, route := range []string{"transport/retire-previous", "transport/abandon-rotation", "device/retire-previous", "device/abandon-rotation", "interception/promote", "interception/withdraw-incoming"} {
			t.Run(gateMode+"/"+route, func(t *testing.T) {
				tr, de, in := pkiTestAuthorities(t)
				before := string(encodeAuthoritySnapshot(tr.cas)) + string(encodeAuthoritySnapshot(de.cas)) + string(encodeAuthoritySnapshot(in.issuers))
				generation := tr.generation + de.generation + in.generation
				var gates []pkiTransitionAdmission
				called := false
				if gateMode != "missing" {
					gates = []pkiTransitionAdmission{func(c pkiAuthorityTransition) error {
						called = true
						if c.Tenant != "tenant_a" || c.Kind != strings.Split(route, "/")[0] {
							t.Fatalf("wrong transition: %s/%s", c.Kind, c.Tenant)
						}
						if gateMode == "unavailable" {
							return errors.New("pki_evidence_unavailable: injected read failure")
						}
						return nil
					}}
				}
				mux := http.NewServeMux()
				admin := func(_ string, h http.HandlerFunc) http.HandlerFunc { return h }
				registerTenantTransportRotationAdminRoutes(mux, admin, tr, "", gates...)
				registerTenantDeviceAuthorityAdminRoute(mux, admin, de, "", nil, gates...)
				registerTenantInterceptionAuthorityAdminRoute(mux, admin, in, nil, "", nil, gates...)
				parts := strings.Split(route, "/")
				response := httptest.NewRecorder()
				mux.ServeHTTP(response, httptest.NewRequest("POST", "/admin/tenant-"+parts[0]+"-authority/"+parts[1], strings.NewReader(`{"tenant_id":"tenant_a"}`)))
				want := http.StatusConflict
				if gateMode == "accepted" {
					want = http.StatusOK
				}
				if response.Code != want {
					t.Fatalf("HTTP %d: %s", response.Code, response.Body.String())
				}
				if gateMode != "missing" && !called {
					t.Fatal("gate was not called")
				}
				after := string(encodeAuthoritySnapshot(tr.cas)) + string(encodeAuthoritySnapshot(de.cas)) + string(encodeAuthoritySnapshot(in.issuers))
				if gateMode != "accepted" && (before != after || generation != tr.generation+de.generation+in.generation) {
					t.Fatal("refused transition changed authority")
				}
				if gateMode == "accepted" && before == after {
					t.Fatal("accepted transition was not committed")
				}
			})
		}
	}
}

func TestPKIAdmissionCASBindsEvidenceToSnapshot(t *testing.T) {
	backend := &authorityMemoryCAS{}
	p := protectPKIAuthorityPersister(backend, "tenant_transport_authorities")
	seed, err := p.Load()
	if err != nil {
		t.Fatal(err)
	}
	a := newTenantTransportAuthorityWithReload(seed, p.Save, p.Load, time.Now)
	if _, err := a.EnsureCA("tenant_a", "a.dsse.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RotateCA("tenant_a"); err != nil {
		t.Fatal(err)
	}
	competitor := authorityClient(t, "transport", backend)
	gate := func(c pkiAuthorityTransition) error {
		if c.TransportBefore.Incoming == nil || c.TransportAfter.Incoming != nil {
			t.Fatal("not judging the proposed transition")
		}
		return competitor.create("tenant_b")
	}
	row, err := a.admitTransition("tenant_a", "retire-previous", []pkiTransitionAdmission{gate}, func(a *tenantTransportAuthority, id string) (*storedTenantTransportCA, error) {
		return a.RetirePrevious(id)
	})
	if !errors.Is(err, errAuthorityConflict) || row != nil {
		t.Fatalf("uncommitted transition escaped: row=%t err=%v", row != nil, err)
	}
	if a.cas["tenant_a"].Incoming == nil || a.cas["tenant_b"] == nil {
		t.Fatal("conflict published the candidate or lost the concurrent winner")
	}
	if _, err := a.IssueAllFor("tenant_a", "edge", time.Hour); err != nil {
		t.Fatal(err)
	}
	if a.cas["tenant_a"].Incoming == nil || a.cas["tenant_b"] == nil {
		t.Fatal("concurrent winner lost")
	}
}

func TestPKITransitionEvidence(t *testing.T) {
	tr, de, in := pkiTestAuthorities(t)
	now := time.Now().UTC()
	for _, kind := range []string{"transport", "interception", "device"} {
		t.Run(kind, func(t *testing.T) {
			c := pkiAuthorityTransition{Kind: kind, Tenant: "tenant_a", Action: "retire-previous"}
			c.TransportBefore = copyAuthority(tr.cas["tenant_a"])
			c.TransportAfter = copyAuthority(c.TransportBefore.Incoming)
			c.DeviceBefore = copyAuthority(de.cas["tenant_a"])
			c.DeviceAfter = copyAuthority(c.DeviceBefore.Incoming)
			c.InterceptionBefore = copyAuthority(in.issuers["tenant_a"])
			c.InterceptionAfter = copyAuthority(c.InterceptionBefore.Incoming)
			if kind == "interception" {
				c.Action = "promote"
				// What Promote leaves behind: the root moved off stays announced.
				c.InterceptionAfter.RetiringRootPEMs = []string{c.InterceptionBefore.RootPEM}
			}
			roots := []string{fingerprintOfFirstCert(c.InterceptionBefore.RootPEM), fingerprintOfFirstCert(c.InterceptionAfter.RootPEM)}
			bundle := agentpolicy.TrustBundlePayload{TenantID: "tenant_a", Serial: 9, TransportCAPEM: c.TransportAfter.CACertPEM, InterceptionRootSHA256: roots}
			report := observedExclusionEntry{TenantID: "tenant_a", DeviceIdentity: "mac", ReportedAt: now, AdoptedTrustSerial: 9, PinnedTransportCASHA256: []string{fingerprintOfFirstCert(c.TransportAfter.CACertPEM)}, PinnedInterceptionRootSHA256: roots, InterceptionRootPinSHA256: roots[0]}
			fact := deviceCertificateFact{TenantID: "tenant_a", Identity: "mac", LastSeenAt: now.Format(time.RFC3339), NotAfter: now.Add(time.Hour).Format(time.RFC3339), AnchorSHA256: fingerprintOfFirstCert(deviceAnchorsOf(c.DeviceAfter))}
			check := func(pop []string, r observedExclusionEntry, f deviceCertificateFact, b []agentpolicy.TrustBundlePayload) error {
				return checkPKITransitionEvidence(c, pop, []observedExclusionEntry{r}, []deviceCertificateFact{f}, b, now)
			}
			bundles := []agentpolicy.TrustBundlePayload{bundle, bundle, bundle}
			if err := check([]string{"mac"}, report, fact, bundles); err != nil {
				t.Fatal(err)
			}
			// An organization with no device may move to its next interception authority; nobody is stranded.
			// The other kinds keep refusing an empty population.
			if err := check(nil, report, fact, bundles); kind == "interception" && err != nil {
				t.Fatalf("an organization with no device could not switch its interception authority: %v", err)
			} else if kind != "interception" && err == nil {
				t.Fatal("empty population passed")
			}
			if err := check([]string{"mac", "offline"}, report, fact, bundles); err == nil {
				t.Fatal("missing member passed")
			}
			for _, mutation := range []string{"stale", "future", "zero", "wrong-tenant", "wrong-authority", "old-serial", "unannounced-pin"} {
				if (kind == "device" && mutation == "old-serial") || (kind != "interception" && mutation == "unannounced-pin") {
					continue
				}
				t.Run(mutation, func(t *testing.T) {
					r, f := report, fact
					switch mutation {
					case "stale":
						r.ReportedAt = now.Add(-6 * time.Minute)
						f.LastSeenAt = r.ReportedAt.Format(time.RFC3339)
					case "future":
						r.ReportedAt = now.Add(time.Minute)
						f.LastSeenAt = r.ReportedAt.Format(time.RFC3339)
					case "zero":
						r.AdoptedTrustSerial = 0
						f.LastSeenAt = ""
					case "wrong-tenant":
						r.TenantID = "tenant_b"
						f.TenantID = "tenant_b"
					case "wrong-authority":
						r.PinnedTransportCASHA256 = nil
						r.PinnedInterceptionRootSHA256 = nil
						f.AnchorSHA256 = "other"
					case "old-serial":
						r.AdoptedTrustSerial = 8
					case "unannounced-pin":
						r.InterceptionRootPinSHA256 = strings.Repeat("ab", 32)
					}
					if err := check([]string{"mac"}, r, f, bundles); err == nil {
						t.Fatal("bad evidence passed")
					}
				})
			}
			for _, mutation := range []string{"serial", "tenant", "missing-root"} {
				if kind == "device" && mutation == "missing-root" {
					continue
				}
				b := append([]agentpolicy.TrustBundlePayload(nil), bundles...)
				switch mutation {
				case "serial":
					b[2].Serial = 8
				case "tenant":
					b[2].TenantID = "tenant_b"
				case "missing-root":
					b[2].TransportCAPEM = ""
					b[2].InterceptionRootSHA256 = nil
				}
				if err := check([]string{"mac"}, report, fact, b); err == nil {
					t.Fatalf("region %s divergence passed", mutation)
				}
			}
			// Device certificates, including connector certificates, are measured from verified handshakes.
			if kind == "device" {
				if err := check([]string{"mac"}, observedExclusionEntry{}, fact, bundles); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestPKIPopulationRequiresTenantAndKeepsServiceCertificates(t *testing.T) {
	entries := []enrolledinventory.Entry{{Identity: "mac", TenantID: "tenant_a", Enabled: true}, {Identity: "connector", TenantID: "tenant_a", Kind: enrolledinventory.KindService, Enabled: true}, {Identity: "other", TenantID: "tenant_b", Enabled: true}}
	for _, kind := range []string{"transport", "interception", "device"} {
		c := pkiAuthorityTransition{Tenant: "tenant_a", Kind: kind}
		pop, err := pkiTransitionPopulation(serverConfig{}, c, entries)
		want := 1
		if kind == "device" {
			want = 2
		}
		if err != nil || len(pop) != want {
			t.Fatalf("%s population %v: %v", kind, pop, err)
		}
		unknown := append(append([]enrolledinventory.Entry(nil), entries...), enrolledinventory.Entry{Identity: "unassigned", Enabled: true})
		if _, err := pkiTransitionPopulation(serverConfig{}, c, unknown); err == nil {
			t.Fatal("unattributed member ignored")
		}
	}
}

func TestPKIRegionProbeVerifiesServingCAAndSignedTenantBundle(t *testing.T) {
	tr, _, _ := pkiTestAuthorities(t)
	material, err := tr.IssueAllFor("tenant_a", "edge", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := agentpolicy.LoadOrGenerateSigner(filepath.Join(t.TempDir(), "signer.key"), true)
	if err != nil {
		t.Fatal(err)
	}
	payload := agentpolicy.TrustBundlePayload{TenantID: "tenant_a", Serial: 9, TransportCAPEM: material[1].AnchorPEM, TransportServerName: material[1].ServerName}
	envelope, err := signer.SignTrustBundlePayload(payload, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bootstrap/trust-bundle" || r.URL.Query().Get("tenant") != "tenant_a" {
			t.Error("unexpected probe path")
		}
		_ = json.NewEncoder(w).Encode(envelope)
	}))
	pair, err := tls.X509KeyPair([]byte(material[1].CertPEM), []byte(material[1].KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	region := regionEndpoint{Region: "east", Endpoint: server.URL}
	probe := func(roots, name, key string) error {
		_, err := probePKIRegionTrust(context.Background(), region, "tenant_a", name, roots, key)
		return err
	}
	if err := probe(material[1].AnchorPEM, material[1].ServerName, signer.PublicKeyHex()); err != nil {
		t.Fatal(err)
	}
	if err := probe(material[0].AnchorPEM, material[1].ServerName, signer.PublicKeyHex()); err == nil {
		t.Fatal("old CA accepted new serving certificate")
	}
	if err := probe(material[1].AnchorPEM, "wrong.dsse.invalid", signer.PublicKeyHex()); err == nil {
		t.Fatal("wrong SNI passed")
	}
	if err := probe(material[1].AnchorPEM, material[1].ServerName, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong signature key passed")
	}
	payload.TenantID = "tenant_b"
	envelope, err = signer.SignTrustBundlePayload(payload, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := probe(material[1].AnchorPEM, material[1].ServerName, signer.PublicKeyHex()); err == nil {
		t.Fatal("another tenant's signed bundle passed")
	}
}

func TestPKIFleetRequiresEveryConfiguredRegion(t *testing.T) {
	now := time.Now()
	store := newFleetConfigStatusStore(time.Second)
	store.authoritySince = now.Add(-time.Hour)
	regions := []regionEndpoint{{Region: "east"}, {Region: "west"}, {Region: "osaka"}}
	for _, r := range regions {
		store.Record(fleetConfigReport{RegionID: r.Region, NodeID: r.Region + "-1", HaveApplied: true}, now)
	}
	if _, err := pkiFleetMembership(store, regions, now, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := pkiFleetMembership(store, regions, now.Add(time.Minute), ""); err == nil {
		t.Fatal("stale fleet passed")
	}
	store.Record(fleetConfigReport{RegionID: "east", NodeID: "east-2", HaveApplied: true}, now)
	if _, err := pkiFleetMembership(store, regions, now, ""); err == nil {
		t.Fatal("multi-node region hidden behind one endpoint, with nothing to say what its other nodes serve")
	}
}

// says is a census Edge that said, in its own capability report at the time given, that it serves digest.
func says(machine, digest string, at time.Time) censusEdge {
	return censusEdge{Machine: machine, Observed: &authrollout.Observation{
		Report: authrollout.Report{NodeID: machine + "/edge", TrustDistributionDigest: digest}, ReceivedAt: at}}
}

// Where the control plane distributes the organization trust bundles, every Edge names the set it serves, and
// a region may have several: the probe measured one, and every other names the same set. An Edge that has not
// taken it — or says nothing, being of a release before 0.5.1 — holds the switch back. So does an Edge of the
// census whose reports stopped: it is no longer in the fleet view, and the others cannot answer for it. And so
// does one whose own report, under its own certificate, does not say it: the fleet report travels under a
// credential every Edge shares.
func TestPKIFleetCountsEveryEdgeThatServesTheDistributedBundles(t *testing.T) {
	now := time.Now()
	regions := []regionEndpoint{{Region: "east"}, {Region: "west"}}
	fleet := func(reports ...fleetConfigReport) *fleetConfigStatusStore {
		store := newFleetConfigStatusStore(time.Second)
		store.authoritySince = now.Add(-time.Hour)
		for _, r := range reports {
			r.HaveApplied = true
			r.Machine = r.NodeID
			store.Record(r, now)
		}
		return store
	}
	current := "digest-of-what-the-control-plane-distributes"
	census := []censusEdge{says("east-1", current, now), says("east-2", current, now), says("west-1", current, now), says("west-2", current, now)}
	withEdge := func(i int, edge censusEdge) []censusEdge {
		out := append([]censusEdge(nil), census...)
		out[i] = edge
		return out
	}
	all := fleet(
		fleetConfigReport{RegionID: "east", NodeID: "east-1", TrustDistributionDigest: current},
		fleetConfigReport{RegionID: "east", NodeID: "east-2", TrustDistributionDigest: current},
		fleetConfigReport{RegionID: "west", NodeID: "west-1", TrustDistributionDigest: current},
		fleetConfigReport{RegionID: "west", NodeID: "west-2", TrustDistributionDigest: current},
	)
	members, err := pkiFleetMembershipOf(all, regions, now, current, census)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(members, "/") != 4 {
		t.Fatalf("membership names %q", members)
	}
	for name, tc := range map[string]struct {
		store  *fleetConfigStatusStore
		census []censusEdge
	}{
		"an Edge behind": {fleet(
			fleetConfigReport{RegionID: "east", NodeID: "east-1", TrustDistributionDigest: current},
			fleetConfigReport{RegionID: "east", NodeID: "east-2", TrustDistributionDigest: "an-earlier-set"},
			fleetConfigReport{RegionID: "west", NodeID: "west-1", TrustDistributionDigest: current}), census[:3]},
		"an Edge of an earlier release": {fleet(
			fleetConfigReport{RegionID: "east", NodeID: "east-1", TrustDistributionDigest: current},
			fleetConfigReport{RegionID: "west", NodeID: "west-1"}), []censusEdge{census[0], census[2]}},
		"a region with no Edge": {fleet(
			fleetConfigReport{RegionID: "east", NodeID: "east-1", TrustDistributionDigest: current}), census[:1]},
		"an Edge of the census whose reports stopped, its sibling current": {fleet(
			fleetConfigReport{RegionID: "east", NodeID: "east-1", TrustDistributionDigest: current},
			fleetConfigReport{RegionID: "west", NodeID: "west-1", TrustDistributionDigest: current},
			fleetConfigReport{RegionID: "west", NodeID: "west-2", TrustDistributionDigest: current}), census},
		"several Edges in a region and no census to name them":                 {all, nil},
		"the fleet report says so, the Edge's own report names an earlier set": {all, withEdge(1, says("east-2", "an-earlier-set", now))},
		"the fleet report says so, the Edge's own report says nothing of it":   {all, withEdge(2, says("west-1", "", now))},
		"the fleet report says so, the Edge has not reported itself":           {all, withEdge(3, censusEdge{Machine: "west-2"})},
		"the Edge's own report is older than it may be": {all, withEdge(0, says("east-1", current,
			now.Add(-authrollout.FreshFor-time.Second)))},
	} {
		if _, err := pkiFleetMembershipOf(tc.store, regions, now, current, tc.census); err == nil {
			t.Fatalf("%s: admitted", name)
		}
	}
	// One Edge per region needs no census: the probe measured the only one.
	one := fleet(
		fleetConfigReport{RegionID: "east", NodeID: "east-1", TrustDistributionDigest: current},
		fleetConfigReport{RegionID: "west", NodeID: "west-1", TrustDistributionDigest: current})
	if _, err := pkiFleetMembershipOf(one, regions, now, current, nil); err != nil {
		t.Fatalf("one Edge per region without a census: %v", err)
	}
}

// The census names its Edges by the machine each runs on, as each Edge reports itself; retired members and the
// control planes are not Edges to wait for.
func TestTheCensusNamesItsEdgesByTheirMachines(t *testing.T) {
	store := authrollout.NewStore(blobstore.NewSingleWriterFilePersister(blobstore.FilePersister{Path: filepath.Join(t.TempDir(), "rollout.json")}))
	m := authrollout.Manifest{Deployment: "lab", Generation: 1, Members: []authrollout.Member{
		{ID: "tokyo-1/cp", Role: "cp", PublicKeySHA256: strings.Repeat("a", 64), Version: "0.5.1"},
		{ID: "tokyo-1/edge", Role: "edge", PublicKeySHA256: strings.Repeat("b", 64), Version: "0.5.1"},
		{ID: "tokyo-2/edge", Role: "edge", PublicKeySHA256: strings.Repeat("c", 64), Version: "0.5.1"},
		{ID: "osaka-1/edge", Role: "edge", PublicKeySHA256: strings.Repeat("d", 64), Version: "0.5.1", Retired: true, RetirementReason: "removed"},
	}}
	if err := store.Configure(context.Background(), 0, m); err != nil {
		t.Fatal(err)
	}
	previous := theAuthRollout.Load()
	t.Cleanup(func() { theAuthRollout.Store(previous) })
	theAuthRollout.Store(&authRolloutRuntime{authority: store})
	got, err := pkiCensusEdges()
	machines := []string{}
	for _, edge := range got {
		machines = append(machines, edge.Machine)
	}
	if err != nil || strings.Join(machines, ",") != "tokyo-1,tokyo-2" {
		t.Fatalf("census Edges %v (%v)", machines, err)
	}
	// What each says under its own certificate is what the store took from it (the pin names the member).
	set := strings.Repeat("e", 64)
	now := time.Now()
	for _, r := range []struct{ id, pin string }{{"tokyo-1/edge", strings.Repeat("b", 64)}, {"tokyo-2/edge", strings.Repeat("c", 64)}} {
		if err := store.Record(context.Background(), r.pin, authrollout.Report{Generation: 1, NodeID: r.id, Version: "0.5.1",
			Features: []string{authrollout.RetiringInterceptionRootsFeature}, TrustDistributionDigest: set}, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Record(context.Background(), strings.Repeat("b", 64), authrollout.Report{Generation: 1, NodeID: "tokyo-2/edge",
		Version: "0.5.1", TrustDistributionDigest: set}, now); err == nil {
		t.Fatal("one Edge's certificate said what another serves")
	}
	if err := store.Record(context.Background(), strings.Repeat("b", 64), authrollout.Report{Generation: 1, NodeID: "tokyo-1/edge",
		Version: "0.5.1", TrustDistributionDigest: "not-a-digest"}, now); err == nil {
		t.Fatal("a digest that is not one was taken")
	}
	// And the switch's own check asks it: tokyo-2's reports stopped, and tokyo-1 alone answers for the region.
	fleet := newFleetConfigStatusStore(time.Second)
	fleet.authoritySince = now.Add(-time.Hour)
	fleet.Record(fleetConfigReport{RegionID: "tokyo", NodeID: "tokyo-1", Machine: "tokyo-1", HaveApplied: true, TrustDistributionDigest: set}, now)
	fleet.Record(fleetConfigReport{RegionID: "tokyo", NodeID: "tokyo-2", Machine: "tokyo-2", HaveApplied: true, TrustDistributionDigest: set}, now.Add(-time.Minute))
	_, err = pkiFleetMembership(fleet, []regionEndpoint{{Region: "tokyo"}}, now, set)
	if err == nil || !strings.Contains(err.Error(), "the Edge on tokyo-2, in the deployment's census") {
		t.Fatalf("an Edge of the census whose reports stopped was answered for: %v", err)
	}
	fleet.Record(fleetConfigReport{RegionID: "tokyo", NodeID: "tokyo-2", Machine: "tokyo-2", HaveApplied: true, TrustDistributionDigest: set}, now)
	if _, err := pkiFleetMembership(fleet, []regionEndpoint{{Region: "tokyo"}}, now, set); err != nil {
		t.Fatalf("both Edges reporting the set: %v", err)
	}
	// tokyo-2's own report names an earlier set: its fleet report, which any Edge's shared credential could have
	// sent, does not answer for it.
	if err := store.Record(context.Background(), strings.Repeat("c", 64), authrollout.Report{Generation: 1, NodeID: "tokyo-2/edge",
		Version: "0.5.1", Features: []string{authrollout.RetiringInterceptionRootsFeature}, TrustDistributionDigest: strings.Repeat("f", 64)}, now); err != nil {
		t.Fatal(err)
	}
	_, err = pkiFleetMembership(fleet, []regionEndpoint{{Region: "tokyo"}}, now, set)
	if err == nil || !strings.Contains(err.Error(), "the Edge on tokyo-2, in the deployment's census, has not said under its own certificate") {
		t.Fatalf("an Edge whose own report names an earlier set was answered for by its fleet report: %v", err)
	}
	theAuthRollout.Store(nil)
	if got, err := pkiCensusEdges(); err != nil || got != nil {
		t.Fatalf("without a census: %v (%v)", got, err)
	}
}

// What an Edge names is computed the way the control plane names what it distributes, from the same set: the
// set as taken, whatever order it arrived in.
func TestAnEdgeNamesTheBundlesItServesAsTheControlPlaneNamesThem(t *testing.T) {
	signer, err := agentpolicy.LoadOrGenerateSigner(filepath.Join(t.TempDir(), "signer.key"), true)
	if err != nil {
		t.Fatal(err)
	}
	items := map[string]tenantTrustDistribution{}
	for i, tenant := range []string{"tenant_b", "tenant_a"} {
		envelope, err := signer.SignTrustBundlePayload(agentpolicy.TrustBundlePayload{TenantID: tenant, Serial: int64(10 + i),
			TransportCAPEM: string(testCertPEM(t, "anchor-"+tenant))}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		items[tenant] = tenantTrustDistribution{Envelope: envelope}
	}
	cache := &tenantTrustDistributionCache{keys: []string{signer.PublicKeyHex()}}
	if cache.Digest() != "" {
		t.Fatal("an Edge that took nothing named a set")
	}
	if err := cache.Adopt(items); err != nil {
		t.Fatal(err)
	}
	if cache.Digest() != tenantTrustDistributionsDigest(items) || cache.Digest() == "" {
		t.Fatal("the Edge and the control plane name the same set differently")
	}
	changed := map[string]tenantTrustDistribution{"tenant_a": items["tenant_a"]}
	if tenantTrustDistributionsDigest(changed) == cache.Digest() {
		t.Fatal("a different set has the same name")
	}
	// The same organizations, one of them at a later distribution: a different set.
	later, err := signer.SignTrustBundlePayload(agentpolicy.TrustBundlePayload{TenantID: "tenant_a", Serial: 99,
		TransportCAPEM: string(testCertPEM(t, "anchor-tenant_a"))}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	moved := map[string]tenantTrustDistribution{"tenant_a": {Envelope: later}, "tenant_b": items["tenant_b"]}
	if tenantTrustDistributionsDigest(moved) == cache.Digest() {
		t.Fatal("an organization's later bundle left the set's name unchanged")
	}
	var nothing *tenantTrustDistributionCache
	if nothing.Digest() != "" {
		t.Fatal("a node without the cache named a set")
	}
}

// The first switch of an interception authority waits for every member of the census to say it keeps the roots
// an organization was moved off.
func TestTheCensusMustKeepRetiringRootsBeforeAnInterceptionSwitch(t *testing.T) {
	now := time.Now()
	state := authrollout.State{Manifest: authrollout.Manifest{Generation: 3, Members: []authrollout.Member{{ID: "cp-a", Role: "cp"}, {ID: "edge-a", Role: "edge"}}},
		Observed: map[string]authrollout.Observation{
			"cp-a":   {Report: authrollout.Report{Generation: 3, NodeID: "cp-a", Features: []string{authrollout.RetiringInterceptionRootsFeature}}, ReceivedAt: now.Add(-time.Minute)},
			"edge-a": {Report: authrollout.Report{Generation: 3, NodeID: "edge-a", Features: []string{authrollout.EvidenceFeature}}, ReceivedAt: now.Add(-time.Minute)},
		}}
	if state.Ready([]string{authrollout.RetiringInterceptionRootsFeature}, now) {
		t.Fatal("an Edge of an earlier release read as ready")
	}
	state.Observed["edge-a"] = authrollout.Observation{Report: authrollout.Report{Generation: 3, NodeID: "edge-a",
		Features: []string{authrollout.EvidenceFeature, authrollout.RetiringInterceptionRootsFeature}}, ReceivedAt: now.Add(-time.Minute)}
	if !state.Ready([]string{authrollout.RetiringInterceptionRootsFeature}, now) {
		t.Fatal("every member saying it read as not ready")
	}
	if state.Ready([]string{authrollout.RetiringInterceptionRootsFeature}, now.Add(5*time.Minute)) {
		t.Fatal("reports from five minutes ago read as ready")
	}
	src, err := os.ReadFile("auth_rollout_reporter.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "authrollout.RetiringInterceptionRootsFeature") {
		t.Fatal("this release does not say it keeps retiring roots")
	}
	gate, err := os.ReadFile("pki_transition_evidence.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gate), `if change.Kind == "interception" {
			if err := pkiCensusKeepsRetiringRoots(time.Now()); err != nil {`) {
		t.Fatal("an interception switch does not ask the census")
	}
}

func TestPKIAdmissionUsesSharedPopulationAndAdoption(t *testing.T) {
	dsn := os.Getenv("POSTGRES_QUEUE_E2E_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_QUEUE_E2E_DSN not set")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS cp_state_blobs (store_key text PRIMARY KEY,payload bytea NOT NULL,updated_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for _, schema := range [][]string{postgresObservedExclusionSchemaSQL(), postgresObservedTrustTelemetrySchemaSQL(), postgresObservedRecoveryNameSchemaSQL(), postgresObservedRecoveryTargetSchemaSQL(), postgresObservedInterceptionRefusalsSchemaSQL(), postgresObservedAgentPolicyKeysSchemaSQL(), postgresObservedExtensionStopsSchemaSQL()} {
		for _, statement := range schema {
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
	}
	key := fmt.Sprintf("test_pki_population_%d", time.Now().UnixNano())
	defer db.Exec("DELETE FROM cp_state_blobs WHERE store_key=$1", key)
	store := postgresBlobPersister{db: db, key: key}
	ledger := enrolledinventory.NewLedger()
	if err := ledger.SetPersisterChecked(store); err != nil {
		t.Fatal(err)
	}
	tenant := fmt.Sprintf("tenant_pki_%d", time.Now().UnixNano())
	if _, err := ledger.Enroll("mac", tenant, "", time.Now().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	initial, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	tr := newTenantTransportAuthority(nil, nil, time.Now)
	if _, err := tr.EnsureCA(tenant, "a.dsse.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RotateCA(tenant); err != nil {
		t.Fatal(err)
	}
	change := pkiAuthorityTransition{Kind: "transport", Action: "retire-previous", Tenant: tenant, TransportBefore: copyAuthority(tr.cas[tenant]), TransportAfter: copyAuthority(tr.cas[tenant].Incoming)}
	signer, err := agentpolicy.LoadOrGenerateSigner(filepath.Join(t.TempDir(), "signer.key"), true)
	if err != nil {
		t.Fatal(err)
	}
	observed := &postgresObservedExclusionStore{db: db}
	defer db.Exec("DELETE FROM observed_steer_exclusions WHERE tenant_id=$1", tenant)
	observed.Record(observedExclusionEntry{TenantID: tenant, DeviceIdentity: "mac", ReportedAt: time.Now(), AdoptedTrustSerial: 9, PinnedTransportCASHA256: []string{fingerprintOfFirstCert(change.TransportAfter.CACertPEM)}})
	catalog, err := parseRegionEndpoints("east=https://east.invalid;west=https://west.invalid;osaka=https://osaka.invalid")
	if err != nil {
		t.Fatal(err)
	}
	previous := regionMap.Catalog()
	regionMap.Set(catalog)
	defer regionMap.Set(previous)
	fleet := newFleetConfigStatusStore(time.Second)
	fleet.authoritySince = time.Now().Add(-time.Hour)
	for _, r := range catalog.allowedRegionEndpoints(nil, "") {
		fleet.Record(fleetConfigReport{RegionID: r.Region, NodeID: r.Region + "-1", HaveApplied: true}, time.Now())
	}
	config := serverConfig{AgentPolicySigner: signer, EnrolledLedger: ledger, ObservedExclusions: observed, FleetConfigStatus: fleet, RegionEndpoints: catalog}
	count := 0
	mode := "ready"
	probe := func(_ context.Context, r regionEndpoint, gotTenant, name, roots, publicKey string) (agentpolicy.TrustBundlePayload, error) {
		count++
		if roots != change.TransportAfter.CACertPEM || publicKey != signer.PublicKeyHex() || name != "a.dsse.invalid" || gotTenant != tenant {
			t.Fatal("probe not bound to retained authority")
		}
		if mode == "old-region" && r.Region == "osaka" {
			return agentpolicy.TrustBundlePayload{}, errors.New("TLS verification failed")
		}
		if mode == "population-changed" && count == 1 {
			if _, err := ledger.Enroll("windows", tenant, "", time.Now().Format(time.RFC3339)); err != nil {
				t.Fatal(err)
			}
		}
		return agentpolicy.TrustBundlePayload{TenantID: tenant, Serial: 9, TransportCAPEM: roots, TransportServerName: name}, nil
	}
	gate := newPKITransitionAdmissionWithProbe(config, probe)
	if err := gate(change); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("probed %d regions", count)
	}
	mode = "old-region"
	count = 0
	if err := gate(change); err == nil {
		t.Fatal("unverified region admitted")
	}
	mode = "population-changed"
	count = 0
	if err := gate(change); err == nil {
		t.Fatal("population changed during judgement")
	}
	if err := store.Save(initial); err != nil {
		t.Fatal(err)
	}
	mode = "ready"
	count = 0
	if err := gate(change); err != nil {
		t.Fatalf("must use restored shared population, not local windows cache: %v", err)
	}
	if _, err := db.Exec("UPDATE observed_steer_exclusions SET adopted_trust_serial=0 WHERE tenant_id=$1", tenant); err != nil {
		t.Fatal(err)
	}
	if err := gate(change); err == nil {
		t.Fatal("zero serial in shared DB passed")
	}
	// A missing population row and a failed adoption connection are both unavailable, never empty success.
	if err := store.Save([]byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := gate(change); err == nil {
		t.Fatal("corrupt shared inventory passed")
	}
	if err := store.Save(initial); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
	config.ObservedExclusions = &postgresObservedExclusionStore{db: other}
	if err := newPKITransitionAdmissionWithProbe(config, probe)(change); err == nil {
		t.Fatal("unavailable adoption source passed")
	}
}

// A slow regional probe must not suspend issuance for every tenant. Mutations
// during that probe invalidate its snapshot even when they concern another tenant.
func TestPKIAdmissionDoesNotHoldIssuanceLockDuringEvidence(t *testing.T) {
	for _, kind := range []string{"transport", "device", "interception"} {
		t.Run(kind, func(t *testing.T) {
			tr, de, in := pkiTestAuthorities(t)
			entered, release := make(chan struct{}), make(chan struct{})
			gate := []pkiTransitionAdmission{func(pkiAuthorityTransition) error {
				close(entered)
				<-release
				return nil
			}}
			done := make(chan error, 1)
			go func() {
				var err error
				switch kind {
				case "transport":
					_, err = tr.admitTransition("tenant_a", "retire-previous", gate, (*tenantTransportAuthority).RetirePrevious)
				case "device":
					_, err = de.admitTransition("tenant_a", "retire-previous", gate, (*tenantDeviceAuthority).RetirePrevious)
				case "interception":
					_, err = in.admitTransition("tenant_a", "promote", gate, (*tenantInterceptionAuthority).Promote)
				}
				done <- err
			}()
			<-entered
			issued := make(chan error, 1)
			go func() {
				var err error
				switch kind {
				case "transport":
					_, err = tr.IssueAllFor("tenant_a", "edge", time.Hour)
				case "device":
					_, err = de.IssueFor("tenant_a", time.Hour)
				case "interception":
					_, err = in.IssueFor("tenant_a", "edge", time.Hour)
				}
				issued <- err
			}()
			select {
			case err := <-issued:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(2 * time.Second):
				t.Error("regional probe blocked certificate issuance")
			}
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The control plane names the set it distributes exactly as the material route hands it to Edges, and an Edge
// that took that set names it the same — so the comparison the gate makes is between the same two things.
func TestTheControlPlaneNamesTheSetItHandsEdges(t *testing.T) {
	d, tr := trustDistributorFixture(t)
	config := serverConfig{TenantTrustDistributor: d, TenantTransportAuthority: tr}
	named, err := currentTrustDistributionDigest(config)
	if err != nil || named == "" {
		t.Fatalf("named %q, %v", named, err)
	}
	handed := publishTrustForTest(t, d, tr)
	cache := &tenantTrustDistributionCache{keys: []string{d.config.AgentPolicySigner.PublicKeyHex()}}
	if err := cache.Adopt(handed); err != nil {
		t.Fatal(err)
	}
	if cache.Digest() != named {
		t.Fatal("an Edge holding what the control plane hands out names it differently from the control plane")
	}
	if again, _ := currentTrustDistributionDigest(config); again != named {
		t.Fatal("naming the set twice changed it")
	}
	if none, err := currentTrustDistributionDigest(serverConfig{}); none != "" || err != nil {
		t.Fatalf("a node that distributes nothing named %q, %v", none, err)
	}
}

// An Edge says, on every fleet report, which set of organization trust bundles it serves.
func TestAnEdgesFleetReportSaysWhichBundlesItServes(t *testing.T) {
	d, tr := trustDistributorFixture(t)
	cache := &tenantTrustDistributionCache{keys: []string{d.config.AgentPolicySigner.PublicKeyHex()}}
	if err := cache.Adopt(publishTrustForTest(t, d, tr)); err != nil {
		t.Fatal(err)
	}
	previous := reportedTrustDistributions.Load()
	reportedTrustDistributions.Store(cache)
	t.Cleanup(func() { reportedTrustDistributions.Store(previous) })
	var got fleetConfigReport
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer server.Close()
	reporter := &fleetConfigReporter{url: server.URL, client: server.Client(), regionID: "east", nodeID: "east-1"}
	if err := reporter.report(context.Background(), fleetConfigReport{HaveApplied: true}); err != nil {
		t.Fatal(err)
	}
	if got.TrustDistributionDigest == "" || got.TrustDistributionDigest != cache.Digest() {
		t.Fatalf("the report named %q, the Edge serves %q", got.TrustDistributionDigest, cache.Digest())
	}
}

// Through the census the control plane keeps: an Edge of an earlier release holds the first interception
// switch back until it runs one that keeps retiring roots and says so.
func TestAnInterceptionSwitchAsksTheCensus(t *testing.T) {
	store := authrollout.NewStore(blobstore.NewSingleWriterFilePersister(blobstore.FilePersister{Path: filepath.Join(t.TempDir(), "rollout.json")}))
	m := authrollout.Manifest{Deployment: "lab", Generation: 1, Members: []authrollout.Member{
		{ID: "cp-a", Role: "cp", PublicKeySHA256: strings.Repeat("a", 64), Version: "0.5.1"},
		{ID: "edge-a", Role: "edge", PublicKeySHA256: strings.Repeat("b", 64), Version: "0.5.0"},
	}}
	if err := store.Configure(context.Background(), 0, m); err != nil {
		t.Fatal(err)
	}
	previous := theAuthRollout.Load()
	theAuthRollout.Store(&authRolloutRuntime{authority: store})
	t.Cleanup(func() { theAuthRollout.Store(previous) })
	now := time.Now()
	say := func(member authrollout.Member, features ...string) {
		if err := store.Record(context.Background(), member.PublicKeySHA256, authrollout.Report{Generation: 1, NodeID: member.ID, Version: member.Version, Features: features}, now); err != nil {
			t.Fatal(err)
		}
	}
	say(m.Members[0], authrollout.EvidenceFeature, authrollout.RetiringInterceptionRootsFeature)
	say(m.Members[1], authrollout.EvidenceFeature)
	if err := pkiCensusKeepsRetiringRoots(now); err == nil || !strings.Contains(err.Error(), "pki_fleet_not_updated") {
		t.Fatalf("an Edge of an earlier release let the switch through: %v", err)
	}
	say(m.Members[1], authrollout.EvidenceFeature, authrollout.RetiringInterceptionRootsFeature)
	if err := pkiCensusKeepsRetiringRoots(now); err != nil {
		t.Fatalf("every member saying it still held the switch back: %v", err)
	}
	theAuthRollout.Store(nil)
	if err := pkiCensusKeepsRetiringRoots(now); err != nil {
		t.Fatalf("a deployment without a census was held back: %v", err)
	}
}

// An organization served the deployment's shared certificate — the default, with no transport authority of its own
// — can switch its interception authority: the gate asks every region's door for the organization's bundle under
// the deployment's anchor and no name of the organization's, which is what its devices send and verify, instead of
// refusing before asking anything (2026-12-05 lab: "organization transport authority missing" on the first switch).
// An organization with its own transport authority is still asked under its own name and authority.
func TestAnInterceptionSwitchOfAnOrganizationOnTheSharedCertificateAsksTheRegions(t *testing.T) {
	dsn := os.Getenv("POSTGRES_QUEUE_E2E_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_QUEUE_E2E_DSN not set")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS cp_state_blobs (store_key text PRIMARY KEY,payload bytea NOT NULL,updated_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for _, schema := range [][]string{postgresObservedExclusionSchemaSQL(), postgresObservedTrustTelemetrySchemaSQL(), postgresObservedRecoveryNameSchemaSQL(), postgresObservedRecoveryTargetSchemaSQL(), postgresObservedInterceptionRefusalsSchemaSQL(), postgresObservedAgentPolicyKeysSchemaSQL(), postgresObservedExtensionStopsSchemaSQL()} {
		for _, statement := range schema {
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
	}
	key := fmt.Sprintf("test_pki_shared_transport_%d", time.Now().UnixNano())
	defer db.Exec("DELETE FROM cp_state_blobs WHERE store_key=$1", key)
	ledger := enrolledinventory.NewLedger()
	if err := ledger.SetPersisterChecked(postgresBlobPersister{db: db, key: key}); err != nil {
		t.Fatal(err)
	}
	shared := fmt.Sprintf("tenant_shared_%d", time.Now().UnixNano())
	own := shared + "_own"
	for _, tenant := range []string{shared, own} {
		if _, err := ledger.Enroll("mac-"+tenant, tenant, "", time.Now().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	signer, err := agentpolicy.LoadOrGenerateSigner(filepath.Join(t.TempDir(), "signer.key"), true)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := parseRegionEndpoints("east=https://east.invalid;west=https://west.invalid")
	if err != nil {
		t.Fatal(err)
	}
	previous := regionMap.Catalog()
	regionMap.Set(catalog)
	defer regionMap.Set(previous)
	census := pkiCensusKeepsRetiringRoots
	pkiCensusKeepsRetiringRoots = func(time.Time) error { return nil }
	defer func() { pkiCensusKeepsRetiringRoots = census }()
	fleet := newFleetConfigStatusStore(time.Second)
	fleet.authoritySince = time.Now().Add(-time.Hour)
	for _, r := range catalog.allowedRegionEndpoints(nil, "") {
		fleet.Record(fleetConfigReport{RegionID: r.Region, NodeID: r.Region + "-1", HaveApplied: true}, time.Now())
	}
	tr := newTenantTransportAuthority(nil, nil, time.Now)
	if _, err := tr.EnsureCA(own, "own.dsse.invalid"); err != nil {
		t.Fatal(err)
	}
	const anchor = "-----BEGIN CERTIFICATE-----\nZGVwbG95bWVudC1hbmNob3I=\n-----END CERTIFICATE-----\n"
	config := serverConfig{AgentPolicySigner: signer, EnrolledLedger: ledger, ObservedExclusions: &postgresObservedExclusionStore{db: db},
		FleetConfigStatus: fleet, RegionEndpoints: catalog, TenantTransportAuthority: tr, TrustBundleCAPEM: anchor}
	type asked struct{ tenant, name, roots string }
	var calls []asked
	stop := errors.New("asked; stopping here")
	probe := func(_ context.Context, _ regionEndpoint, tenant, name, roots, _ string) (agentpolicy.TrustBundlePayload, error) {
		calls = append(calls, asked{tenant, name, roots})
		return agentpolicy.TrustBundlePayload{}, stop
	}
	gate := newPKITransitionAdmissionWithProbe(config, probe)

	err = gate(pkiAuthorityTransition{Kind: "interception", Action: "promote", Tenant: shared})
	if err == nil || !strings.Contains(err.Error(), stop.Error()) || len(calls) != 1 {
		t.Fatalf("an organization on the shared certificate was not asked about (%v, %d asked)", err, len(calls))
	}
	if calls[0].tenant != shared || calls[0].name != "" || calls[0].roots != strings.TrimSpace(anchor) {
		t.Fatalf("asked under %+v, want no name of its own and the deployment's anchor", calls[0])
	}

	calls = nil
	if err := gate(pkiAuthorityTransition{Kind: "interception", Action: "promote", Tenant: own}); err == nil || len(calls) != 1 {
		t.Fatalf("an organization with its own transport authority was not asked about (%v)", err)
	}
	if calls[0].name != "own.dsse.invalid" || calls[0].roots != tr.cas[own].CACertPEM {
		t.Fatalf("an organization with its own transport authority was asked under %+v", calls[0])
	}

	// Without the deployment's anchor there is nothing to verify the doors with: refused, by name.
	config.TrustBundleCAPEM = ""
	calls = nil
	err = newPKITransitionAdmissionWithProbe(config, probe)(pkiAuthorityTransition{Kind: "interception", Action: "promote", Tenant: shared})
	if err == nil || !strings.Contains(err.Error(), "-trust-bundle-ca") || len(calls) != 0 {
		t.Fatalf("no anchor: %v, %d asked", err, len(calls))
	}
}
