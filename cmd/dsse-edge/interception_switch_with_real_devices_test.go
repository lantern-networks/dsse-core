package main

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lantern-networks/dsse-core/agentpolicy"
	"github.com/lantern-networks/dsse-core/edgeplane"
)

// The switch to an organization's next interception authority, measured with the reports real agents send.
//
// A Mac reports the root of the configuration it was installed with as its pin, and that configuration is made
// from the root in use — so during a rotation every Mac is pinned to the CURRENT root, never the incoming one.
// A Windows agent reports the roots it holds and no pin. These are the only shapes a deployment has; the switch
// has to go through with them, twice in a row, and the roots the organization was moved off have to stay
// announced on every Edge afterwards.

const realDevicesTenant = "tenant_a"

// regionBundles is what three regions announce while `row` is in force, as the control plane signs it.
func regionBundles(row *storedTenantInterceptionIssuer) []agentpolicy.TrustBundlePayload {
	b := agentpolicy.TrustBundlePayload{TenantID: realDevicesTenant, Serial: 9, InterceptionRootSHA256: interceptionRootsAnnouncedFor(row)}
	return []agentpolicy.TrustBundlePayload{b, b, b}
}

func macReport(now time.Time, pin string, holds ...string) observedExclusionEntry {
	return observedExclusionEntry{TenantID: realDevicesTenant, DeviceIdentity: "mac-1", ReportedAt: now, AdoptedTrustSerial: 9,
		PinnedInterceptionRootSHA256: holds, InterceptionRootPinSHA256: pin}
}

func windowsReport(now time.Time, holds ...string) observedExclusionEntry {
	return observedExclusionEntry{TenantID: realDevicesTenant, DeviceIdentity: "win-1", ReportedAt: now, AdoptedTrustSerial: 9,
		PinnedInterceptionRootSHA256: holds}
}

func stageNextInterceptionAuthority(t *testing.T, in *tenantInterceptionAuthority) {
	t.Helper()
	root, key := interceptionTestCA(t, "root", nil, nil, time.Now())
	issuer, ik := interceptionTestCA(t, "issuer", root, key, time.Now())
	if _, err := in.Import(realDevicesTenant, certPEMForTest(root), certPEMForTest(issuer), ecKeyPEMForTest(t, ik)); err != nil {
		t.Fatal(err)
	}
}

// switchWith runs the real promotion through the real gate, with the evidence a deployment would measure while
// the authority is staged.
func switchWith(t *testing.T, in *tenantInterceptionAuthority, action string, reports func(before *storedTenantInterceptionIssuer) ([]string, []observedExclusionEntry),
	bundles func(before *storedTenantInterceptionIssuer) []agentpolicy.TrustBundlePayload) error {
	t.Helper()
	now := time.Now().UTC()
	gate := func(c pkiAuthorityTransition) error {
		known, rows := reports(c.InterceptionBefore)
		return checkPKITransitionEvidence(c, known, rows, nil, bundles(c.InterceptionBefore), now)
	}
	operation := func(candidate *tenantInterceptionAuthority, tenant string) (*storedTenantInterceptionIssuer, error) {
		if action == "promote" {
			return candidate.Promote(tenant)
		}
		return candidate.WithdrawIncoming(tenant)
	}
	_, err := in.admitTransition(realDevicesTenant, action, []pkiTransitionAdmission{gate}, operation)
	return err
}

func rootOf(pemText string) string { return fingerprintOfFirstCert(pemText) }

func TestTheSwitchGoesThroughWithTheReportsRealDevicesSend(t *testing.T) {
	_, _, in := pkiTestAuthorities(t) // one authority in force, the next one staged
	now := time.Now().UTC()
	staged, _ := in.Row(realDevicesTenant)
	first, second := rootOf(staged.RootPEM), rootOf(staged.Incoming.RootPEM)

	// Both machines hold both roots (the new one was put on them by device management); the Mac stays pinned to
	// the root it was installed with.
	devices := func(*storedTenantInterceptionIssuer) ([]string, []observedExclusionEntry) {
		return []string{"mac-1", "win-1"}, []observedExclusionEntry{
			macReport(now, first, first, second), windowsReport(now, first, second)}
	}
	if err := switchWith(t, in, "promote", devices, regionBundles); err != nil {
		t.Fatalf("an organization with a Mac and a Windows machine could not switch: %v", err)
	}
	row, _ := in.Row(realDevicesTenant)
	if rootOf(row.RootPEM) != second || row.Incoming != nil {
		t.Fatal("the promotion did not make the staged authority the one in force")
	}
	if got := interceptionRootsAnnouncedFor(&row); strings.Join(got, ",") != second+","+first {
		t.Fatalf("after the switch the organization announces %v; the root its Macs are pinned to must stay", got)
	}

	// Every Edge, including one that never saw the switch, is handed the root moved off.
	material, err := in.IssueFor(realDevicesTenant, "edge-new", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(material.RetiringRootPEMs) != 1 || rootOf(material.RetiringRootPEMs[0]) != first {
		t.Fatal("the material an Edge fetches does not carry the root the organization was moved off")
	}

	// ★ THE NEXT RENEWAL, TWO YEARS LATER, WITH THE SAME MAC NEVER REINSTALLED. Its pin is still the first
	// root, which is still announced, so the switch goes through again and the first root stays.
	stageNextInterceptionAuthority(t, in)
	staged, _ = in.Row(realDevicesTenant)
	third := rootOf(staged.Incoming.RootPEM)
	devices = func(*storedTenantInterceptionIssuer) ([]string, []observedExclusionEntry) {
		return []string{"mac-1", "win-1"}, []observedExclusionEntry{
			macReport(now, first, first, second, third), windowsReport(now, second, third)}
	}
	if err := switchWith(t, in, "promote", devices, regionBundles); err != nil {
		t.Fatalf("the second renewal was refused for a Mac still pinned to the first root: %v", err)
	}
	row, _ = in.Row(realDevicesTenant)
	if got := interceptionRootsAnnouncedFor(&row); strings.Join(got, ",") != third+","+first+","+second {
		t.Fatalf("after the second switch the organization announces %v", got)
	}
}

func TestAnOrganizationWithNoDeviceCanSwitch(t *testing.T) {
	_, _, in := pkiTestAuthorities(t)
	nobody := func(*storedTenantInterceptionIssuer) ([]string, []observedExclusionEntry) { return nil, nil }
	if err := switchWith(t, in, "promote", nobody, regionBundles); err != nil {
		t.Fatalf("an organization with no device could not switch, so its authority could never be renewed: %v", err)
	}
}

func TestTheSwitchStillRefusesWhatWouldStrandADevice(t *testing.T) {
	// Each case reads the clock after its authorities are made: the staged authority's time is when it was made (to
	// the second), and a report has to come after it. One clock read for every case made a report older than the
	// staging whenever making the keys took past a second boundary (a full run under load, 2026-12-19).
	t.Run("a device that does not hold the new root", func(t *testing.T) {
		_, _, in := pkiTestAuthorities(t)
		now := time.Now().UTC()
		staged, _ := in.Row(realDevicesTenant)
		first := rootOf(staged.RootPEM)
		devices := func(*storedTenantInterceptionIssuer) ([]string, []observedExclusionEntry) {
			return []string{"win-1"}, []observedExclusionEntry{windowsReport(now, first)}
		}
		if err := switchWith(t, in, "promote", devices, regionBundles); err == nil || !strings.Contains(err.Error(), "pki_interception_not_adopted") {
			t.Fatalf("a machine without the new root was switched anyway: %v", err)
		}
	})
	t.Run("a pin to a root not every region announces", func(t *testing.T) {
		_, _, in := pkiTestAuthorities(t)
		now := time.Now().UTC()
		staged, _ := in.Row(realDevicesTenant)
		first, second := rootOf(staged.RootPEM), rootOf(staged.Incoming.RootPEM)
		other := strings.Repeat("cd", 32)
		devices := func(*storedTenantInterceptionIssuer) ([]string, []observedExclusionEntry) {
			return []string{"mac-1"}, []observedExclusionEntry{macReport(now, other, first, second)}
		}
		// The pin is announced by two regions out of three: a device served by the third disagrees with it.
		partly := func(before *storedTenantInterceptionIssuer) []agentpolicy.TrustBundlePayload {
			b := regionBundles(before)
			for i := 0; i < 2; i++ {
				b[i].InterceptionRootSHA256 = append(append([]string{}, b[i].InterceptionRootSHA256...), other)
			}
			return b
		}
		if err := switchWith(t, in, "promote", devices, partly); err == nil || !strings.Contains(err.Error(), "pki_interception_pin_not_announced") {
			t.Fatalf("a pin only some regions announce was accepted: %v", err)
		}
		everywhere := func(before *storedTenantInterceptionIssuer) []agentpolicy.TrustBundlePayload {
			b := regionBundles(before)
			for i := range b {
				b[i].InterceptionRootSHA256 = append(append([]string{}, b[i].InterceptionRootSHA256...), other)
			}
			return b
		}
		if err := switchWith(t, in, "promote", devices, everywhere); err != nil {
			t.Fatalf("a pin every region announces was refused: %v", err)
		}
	})
	t.Run("a promotion that would drop the root a Mac is pinned to", func(t *testing.T) {
		_, _, in := pkiTestAuthorities(t)
		now := time.Now().UTC()
		staged, _ := in.Row(realDevicesTenant)
		first, second := rootOf(staged.RootPEM), rootOf(staged.Incoming.RootPEM)
		before := copyAuthority(&staged)
		after := copyAuthority(staged.Incoming) // what Promote did before it kept the root it moves off
		c := pkiAuthorityTransition{Kind: "interception", Action: "promote", Tenant: realDevicesTenant,
			InterceptionBefore: before, InterceptionAfter: after}
		err := checkPKITransitionEvidence(c, []string{"mac-1"}, []observedExclusionEntry{macReport(now, first, first, second)},
			nil, regionBundles(before), now)
		if err == nil || !strings.Contains(err.Error(), "pki_interception_pin_withdrawn") {
			t.Fatalf("a switch that stops announcing a Mac's pinned root was accepted: %v", err)
		}
	})
	t.Run("taking back a staged authority", func(t *testing.T) {
		_, _, in := pkiTestAuthorities(t)
		now := time.Now().UTC()
		staged, _ := in.Row(realDevicesTenant)
		first, second := rootOf(staged.RootPEM), rootOf(staged.Incoming.RootPEM)
		devices := func(*storedTenantInterceptionIssuer) ([]string, []observedExclusionEntry) {
			return []string{"mac-1", "win-1"}, []observedExclusionEntry{
				macReport(now, first, first), windowsReport(now, first)}
		}
		if err := switchWith(t, in, "withdraw-incoming", devices, regionBundles); err != nil {
			t.Fatalf("a staged authority could not be taken back with a Mac and a Windows machine enrolled: %v", err)
		}
		_, _, in = pkiTestAuthorities(t)
		now = time.Now().UTC()
		staged, _ = in.Row(realDevicesTenant)
		first, second = rootOf(staged.RootPEM), rootOf(staged.Incoming.RootPEM)
		pinnedToIncoming := func(*storedTenantInterceptionIssuer) ([]string, []observedExclusionEntry) {
			return []string{"mac-1"}, []observedExclusionEntry{macReport(now, second, first, second)}
		}
		if err := switchWith(t, in, "withdraw-incoming", pinnedToIncoming, regionBundles); err == nil || !strings.Contains(err.Error(), "pki_interception_pin_withdrawn") {
			t.Fatalf("taking back the root a device is pinned to was accepted: %v", err)
		}
	})
}

// ★ AN EDGE THAT NEVER SAW THE SWITCH. It restarted, was replaced or joined afterwards: it has only what the
// control plane hands it, and it must still announce the root the organization was moved off.
func TestAnEdgeThatNeverSawTheSwitchStillAnnouncesTheRootMovedOff(t *testing.T) {
	_, _, in := pkiTestAuthorities(t)
	staged, _ := in.Row(realDevicesTenant)
	first, second := rootOf(staged.RootPEM), rootOf(staged.Incoming.RootPEM)
	if _, err := in.Promote(realDevicesTenant); err != nil {
		t.Fatal(err)
	}
	material, err := in.IssueFor(realDevicesTenant, "edge-new", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := edgeplane.NewNetworkExtensionLabTLSInterception([]string{"*"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := loadTenantInterceptionMaterialIntoEngine(engine, material); err != nil {
		t.Fatal(err)
	}
	announced := strings.Join(engine.OfflineTenantAnnouncedRootFingerprints(realDevicesTenant), ",")
	if !strings.Contains(announced, second) || !strings.Contains(announced, first) {
		t.Fatalf("a freshly started Edge announces %q; it must name the new root and the one moved off", announced)
	}
	// Fetched again, nothing doubles.
	if err := loadTenantInterceptionMaterialIntoEngine(engine, material); err != nil {
		t.Fatal(err)
	}
	if n := len(engine.OfflineTenantAnnouncedRootFingerprints(realDevicesTenant)); n != 2 {
		t.Fatalf("a second fetch left %d announced roots, want 2", n)
	}
	// Withdrawing it on this Edge alone would be undone by the next fetch, so it is refused here.
	if removed, err := engine.WithdrawRetiringTenantRoot(realDevicesTenant, first); err == nil || removed {
		t.Fatal("a root the control plane holds was withdrawn on one Edge")
	}
}

// The trust bundle the control plane signs for an organization is what a device adopts and what the switch
// gate measures. It has to keep naming the root the organization was moved off — and an organization that
// never switched must be signed exactly the list it was before, so its serial does not move.
func TestTheSignedTrustBundleKeepsTheRootMovedOff(t *testing.T) {
	d, tr := trustDistributorFixture(t)
	_, _, in := pkiTestAuthorities(t)
	staged, _ := in.Row(realDevicesTenant)
	first, second := rootOf(staged.RootPEM), rootOf(staged.Incoming.RootPEM)
	publish := func() agentpolicy.TrustBundlePayload {
		t.Helper()
		snapshot, err := tr.materialSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		interception, err := in.materialSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		all, err := d.Publish(snapshot, interception)
		if err != nil {
			t.Fatal(err)
		}
		return trustPayloadForTest(t, d, all[realDevicesTenant])
	}
	during := publish()
	if strings.Join(during.InterceptionRootSHA256, ",") != first+","+second {
		t.Fatalf("while staged the bundle names %v, want the current root then the incoming one", during.InterceptionRootSHA256)
	}
	if again := publish(); again.Serial != during.Serial {
		t.Fatal("an organization that has not switched was re-signed under a new serial")
	}
	// ★ THE SWITCH CHANGES NOTHING A DEVICE IS TOLD. The same two roots are named before and after it — only
	// which one signs moves — so the bundle keeps its serial and no device has anything to adopt.
	if _, err := in.Promote(realDevicesTenant); err != nil {
		t.Fatal(err)
	}
	after := publish()
	if sortedJoin(after.InterceptionRootSHA256) != sortedJoin([]string{first, second}) || after.Serial != during.Serial {
		t.Fatalf("after the switch the bundle names %v under serial %d (was %d); want the same two roots unchanged",
			after.InterceptionRootSHA256, after.Serial, during.Serial)
	}
	// The next renewal adds the third root while staged, and the first one is still there after it.
	stageNextInterceptionAuthority(t, in)
	staged, _ = in.Row(realDevicesTenant)
	third := rootOf(staged.Incoming.RootPEM)
	next := publish()
	if sortedJoin(next.InterceptionRootSHA256) != sortedJoin([]string{first, second, third}) || next.Serial <= after.Serial {
		t.Fatalf("staging the next authority names %v under serial %d", next.InterceptionRootSHA256, next.Serial)
	}
	if _, err := in.Promote(realDevicesTenant); err != nil {
		t.Fatal(err)
	}
	if last := publish(); sortedJoin(last.InterceptionRootSHA256) != sortedJoin([]string{first, second, third}) {
		t.Fatalf("after the second switch the bundle names %v; the first root, which Macs installed at the start are pinned to, must stay", last.InterceptionRootSHA256)
	}
}

func sortedJoin(values []string) string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestTheSwitchIsOfferedForAnOrganizationWithNoDevice(t *testing.T) {
	r := measureInterceptionAuthorityRotationExcluding(realDevicesTenant, "aa", "bb", nil, nil, nil)
	if !r.Rotating || !r.MayPromote {
		t.Fatalf("an organization with no device is not offered the switch: %+v", r)
	}
	// Only devices that are agents count; a connector alone is still nobody to strand.
	r = measureInterceptionAuthorityRotationExcluding(realDevicesTenant, "aa", "bb", []string{"conn-1"}, nil, map[string]bool{"conn-1": true})
	if !r.MayPromote {
		t.Fatalf("an organization whose only identity is a connector is not offered the switch: %+v", r)
	}
	// And one device that has said nothing still holds it shut.
	r = measureInterceptionAuthorityRotationExcluding(realDevicesTenant, "aa", "bb", []string{"mac-1"}, nil, nil)
	if r.MayPromote {
		t.Fatal("a device that has reported nothing no longer holds the switch shut")
	}
}

// The population read is where an empty organization used to be refused, before any evidence was looked at.
func TestAnEmptyOrganizationIsAPopulationOnlyForTheInterceptionSwitch(t *testing.T) {
	for _, kind := range []string{"transport", "interception", "device"} {
		_, err := pkiTransitionPopulation(serverConfig{}, pkiAuthorityTransition{Tenant: realDevicesTenant, Kind: kind}, nil)
		if kind == "interception" && err != nil {
			t.Fatalf("an organization with no device cannot switch its interception authority: %v", err)
		}
		if kind != "interception" && err == nil {
			t.Fatalf("%s now accepts an empty population", kind)
		}
	}
}

// Edges ask for material only when this number moves. An organization that never switched must get the number
// every release computes for it, and one whose roots moved off changed must get a new one.
func TestTheMaterialNumberFollowsTheRootsMovedOff(t *testing.T) {
	_, _, in := pkiTestAuthorities(t)
	row := in.issuers[realDevicesTenant]
	want := "interception\x1f" + realDevicesTenant + "\x1f" + row.RootPEM + "\x1f" + row.IssuingCertPEM + "\x1f" +
		row.Incoming.RootPEM + "\x1e" + row.Incoming.IssuingCertPEM
	if parts := in.GenerationParts(); len(parts) != 1 || parts[0] != want {
		t.Fatal("an organization that never switched is described differently from before, so Edges of two releases disagree")
	}
	before := in.GenerationParts()[0]
	row.RetiringRootPEMs = []string{row.RootPEM}
	if in.GenerationParts()[0] == before {
		t.Fatal("a change to the roots moved off does not change what Edges compare, so none of them would fetch it")
	}
}
