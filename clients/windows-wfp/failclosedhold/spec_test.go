package failclosedhold

import "testing"

// Every IP version has exactly one block, and it is the lowest-weighted row, so every exception is evaluated
// before it. A hold without a block is not a hold; a block above an exception would cut the new agent off
// from its Edge and leave the endpoint closed forever.
func TestEachIPVersionHasOneBlockBelowItsExceptions(t *testing.T) {
	for _, layer := range []GUID{LayerALEAuthConnectV4, LayerALEAuthConnectV6} {
		var blocks []Filter
		var exceptions []Filter
		for _, f := range Filters() {
			if f.Layer != layer {
				continue
			}
			if f.IsBlock() {
				blocks = append(blocks, f)
			} else {
				exceptions = append(exceptions, f)
			}
		}
		if len(blocks) != 1 {
			t.Fatalf("layer %s: %d block rows, want exactly 1 — without it nothing is held", layer, len(blocks))
		}
		for _, e := range exceptions {
			if e.Weight <= blocks[0].Weight {
				t.Errorf("layer %s: exception %s (weight %d) is not above the block (weight %d)", layer, e.Name, e.Weight, blocks[0].Weight)
			}
		}
		kinds := map[Kind]bool{}
		for _, e := range exceptions {
			kinds[e.Kind] = true
		}
		for _, want := range []Kind{PermitLoopback, PermitAgent, PermitDHCP} {
			if !kinds[want] {
				t.Errorf("layer %s: no exception of kind %d — the new agent could not arm (loopback/agent) or the lease could lapse (DHCP)", layer, want)
			}
		}
	}
}

// The exceptions are exactly loopback, the agent and DHCP. Anything wider is traffic leaving uninspected.
func TestNoExceptionBeyondLoopbackTheAgentAndDHCP(t *testing.T) {
	for _, f := range Filters() {
		switch f.Kind {
		case BlockAll, PermitLoopback, PermitAgent:
		case PermitDHCP:
		default:
			t.Errorf("%s is of an unknown kind %d", f.Name, f.Kind)
		}
	}
}

// ★ Fifth review, P2-7 (2026-12-07): the DHCP exception admitted any program sending UDP to remote port 67/547,
// to any host. It now admits only the operating system's DHCP client: from the client port to the server port,
// from svchost.exe, carrying the Dhcp service's SID.
func TestTheDHCPExceptionIsOnlyTheOperatingSystemsDHCPClient(t *testing.T) {
	want := map[GUID][2]uint16{LayerALEAuthConnectV4: {67, 68}, LayerALEAuthConnectV6: {547, 546}}
	seen := 0
	for _, f := range Filters() {
		if f.Kind != PermitDHCP {
			continue
		}
		seen++
		w := want[f.Layer]
		if f.RemotePort != w[0] || f.LocalPort != w[1] {
			t.Errorf("%s admits %d -> %d; the DHCP client sends from %d to %d", f.Name, f.LocalPort, f.RemotePort, w[1], w[0])
		}
		if f.ServiceSID != DhcpServiceSID {
			t.Errorf("%s is not limited to the Dhcp service (service SID %q)", f.Name, f.ServiceSID)
		}
		if f.AppImage != DhcpClientImage {
			t.Errorf("%s is not limited to the DHCP client's program (%q)", f.Name, f.AppImage)
		}
	}
	if seen != 2 {
		t.Fatalf("%d DHCP exceptions, want one per IP version", seen)
	}
	if got := UserMatchSDDL(DhcpServiceSID); got != "D:(A;;CC;;;"+DhcpServiceSID+")" {
		t.Errorf("the user condition grants %q; it must grant match (CC) to the Dhcp service SID alone", got)
	}
}

// The other exceptions carry nothing that could widen them: loopback is loopback, the agent is one program.
func TestLoopbackAndAgentExceptionsCarryNoDHCPFields(t *testing.T) {
	for _, f := range Filters() {
		if f.Kind == PermitDHCP {
			continue
		}
		if f.RemotePort != 0 || f.LocalPort != 0 || f.ServiceSID != "" || f.AppImage != "" {
			t.Errorf("%s carries DHCP fields it does not use", f.Name)
		}
	}
}

// A release deletes every key that was placed, and the keys are distinct from each other and from the
// sublayer. A key that is placed and never deleted is a machine that stays offline after an upgrade.
func TestReleaseDeletesEveryPlacedKey(t *testing.T) {
	placed := map[GUID]string{}
	// A rollback places the hold with the installer's pin; a release deletes that row too.
	for _, f := range append(Filters(), PinFilter()) {
		if prev, dup := placed[f.Key]; dup {
			t.Fatalf("%s and %s share a key", prev, f.Name)
		}
		if f.Key == SubLayerKey {
			t.Fatalf("%s uses the sublayer's key", f.Name)
		}
		placed[f.Key] = f.Name
	}
	released := map[GUID]bool{}
	for _, k := range ReleaseKeys() {
		released[k] = true
	}
	for k, name := range placed {
		if !released[k] {
			t.Errorf("%s (%s) is placed but a release does not delete it", name, k)
		}
	}
	if len(released) != len(placed) {
		t.Errorf("release deletes %d keys, %d are placed", len(released), len(placed))
	}
}

func TestDecide(t *testing.T) {
	cases := []struct {
		steered, known, failOpen, want bool
	}{
		{true, true, false, true},  // fail-closed: hold
		{true, true, true, false},  // fail-open: unchanged
		{true, false, false, true}, // unknown: treated as the Console's default, fail-closed
		{true, false, true, true},
		// Never enrolled and the agent not running (2026-12-06): nothing is steered, and nothing would lift it.
		{false, false, false, false},
		{false, true, false, false},
	}
	for _, c := range cases {
		got, why := Decide(c.steered, c.known, c.failOpen)
		if got != c.want {
			t.Errorf("Decide(steered=%v, known=%v, failOpen=%v) = %v (%s), want %v", c.steered, c.known, c.failOpen, got, why, c.want)
		}
		if why == "" {
			t.Errorf("Decide(steered=%v, known=%v, failOpen=%v) gave no reason", c.steered, c.known, c.failOpen)
		}
	}
}

// ★ Ninth review, P1: the pin is one extra row, distinct from the hold's, and harmless (a loopback permit) —
// its only job is to be there.
func TestThePinIsAnExtraHarmlessRow(t *testing.T) {
	p := PinFilter()
	if p.Key != PinKey || p.Kind != PermitLoopback {
		t.Fatalf("pin row %+v", p)
	}
	for _, f := range Filters() {
		if f.Key == PinKey {
			t.Fatalf("the pin shares its key with %s", f.Name)
		}
	}
}
