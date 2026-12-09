// Package failclosedhold keeps a fail-closed endpoint closed while its agent is being replaced.
//
// The redirect that steers this machine belongs to the DsseWfp callout driver, and both halves of a version
// change take it away. The installer stops DsseSteer first, and a clean stop clears the redirect (the
// driver's owner handle only keeps a fail-closed box closed when the agent DIES, not when it is told to
// stop). Then PrepareDriverReplacement and InstallWfpDriver unload and reload the driver itself, and an
// unloaded driver redirects nothing. Measured on a fail-closed device on 2026-12-05: from the stop until the
// new agent armed, about 100 seconds, every connection went straight out, uninspected.
//
// The hold is a set of PERSISTENT filters in the Base Filtering Engine, in a sublayer of its own. They are
// not the driver's and do not depend on it, so they stay in force across the stop, the driver replacement
// and even a reboot. They block every new outbound connection except:
//
//   - loopback, which is where the redirect delivers steered connections once the new agent is up;
//   - connections made by the agent binary itself, so the new agent can reach its Edge and arm — including
//     the direct DNS lookup it uses to find the Edge (edge_pin.go), which is why name resolution for
//     everything else stays inside the hold;
//   - DHCP, so a lease that falls due inside the window is not lost — and only the operating system's DHCP
//     client: UDP from the client port (68, or 546 for DHCPv6) to the server port (67, or 547), sent by
//     svchost.exe running the Dhcp service (its service SID). ★ NARROWED 2026-12-07 (fifth review, P2-7): the
//     exception used to be "UDP to remote port 67/547" alone, so any program could send to any host on those
//     ports while the endpoint was supposed to be closed.
//
// What places it: the installer, before the running version is taken down, on a fail-closed endpoint only.
// What lifts it: the new agent, as soon as its redirect is armed; the installer's rollback, if the change
// fails and the previous version comes back; uninstalling; and `dsse-steer --mode recover`.
//
// This file holds only the description of the filters, with no Windows API in it, so the shape — which
// layers, which exceptions, which keys a release must delete — is tested on every platform.
package failclosedhold

import "fmt"

// GUID is a Windows GUID in its in-memory layout.
type GUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

func (g GUID) String() string {
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.Data1, g.Data2, g.Data3,
		g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])
}

// Layers this hold works at: the ALE connect authorization for IPv4 and IPv6. Every new outbound TCP
// connection and the first datagram of every UDP flow pass through them.
var (
	LayerALEAuthConnectV4 = GUID{0xc38d57d1, 0x05a7, 0x4c33, [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	LayerALEAuthConnectV6 = GUID{0x4a72393b, 0x319f, 0x44bc, [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
)

// Condition fields.
var (
	CondFlags        = GUID{0x632ce23b, 0x5167, 0x435c, [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
	CondALEAppID     = GUID{0xd78e1e87, 0x8644, 0x4ea5, [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	CondIPRemotePort = GUID{0xc35a604d, 0xd22b, 0x4e1a, [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	CondIPProtocol   = GUID{0x3971ef2b, 0x623e, 0x4f9a, [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	CondIPLocalPort  = GUID{0x0c1ba1af, 0x5765, 0x453f, [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}
	CondALEUserID    = GUID{0xaf043a0a, 0xb34d, 0x4f86, [8]byte{0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66}}
)

// DhcpServiceSID is NT SERVICE\Dhcp. A service SID is derived from the service's name alone, so it is the same
// on every Windows machine; a Windows test checks it against LookupSID. The Dhcp service runs both the DHCPv4
// and the DHCPv6 client, with an unrestricted service SID, so its process token carries this SID.
const DhcpServiceSID = "S-1-5-80-2940520708-3855866260-481812779-327648279-1710889582"

// DhcpClientImage is the program the DHCP client runs in, relative to the Windows directory.
const DhcpClientImage = `System32\svchost.exe`

// UserMatchSDDL is the security descriptor an ALE_USER_ID condition matches against: it grants
// FWP_ACTRL_MATCH_FILTER (0x1, "CC") to sid and to nobody else.
func UserMatchSDDL(sid string) string { return "D:(A;;CC;;;" + sid + ")" }

// SubLayerKey is the hold's own sublayer. Fixed, so a release in a later process (or a later version) finds
// exactly what an earlier one placed, and so a verifier can name it.
var SubLayerKey = GUID{0x5f3c1d2e, 0x7a41, 0x4b8e, [8]byte{0x9d, 0x21, 0x44, 0x1e, 0x0c, 0x6a, 0x73, 0xb5}}

// SubLayerName is what `netsh wfp show filters` / `show state` prints for the sublayer.
const SubLayerName = "DsseFailClosedHold"

// Kind is what a filter does.
type Kind int

const (
	PermitLoopback Kind = iota
	PermitAgent
	PermitDHCP
	BlockAll
)

// Filter is one row of the hold.
type Filter struct {
	Key    GUID
	Name   string
	Layer  GUID
	Kind   Kind
	Weight uint8
	// For PermitDHCP: the server port (RemotePort: 67, or 547 for DHCPv6), the client port (LocalPort: 68, or
	// 546), the service whose SID the sending process must carry, and the image it must be.
	RemotePort uint16
	LocalPort  uint16
	ServiceSID string
	AppImage   string
}

// IsBlock reports whether this row refuses traffic (as opposed to admitting an exception).
func (f Filter) IsBlock() bool { return f.Kind == BlockAll }

// Filters is the whole hold: per IP version, three exceptions above one block. The exceptions carry the
// higher weights, so they are evaluated first inside the sublayer; anything that matches none of them falls
// through to the block.
func Filters() []Filter {
	return []Filter{
		{Key: key(1), Name: "DsseFailClosedHoldLoopbackV4", Layer: LayerALEAuthConnectV4, Kind: PermitLoopback, Weight: 15},
		{Key: key(2), Name: "DsseFailClosedHoldAgentV4", Layer: LayerALEAuthConnectV4, Kind: PermitAgent, Weight: 14},
		{Key: key(3), Name: "DsseFailClosedHoldDhcpV4", Layer: LayerALEAuthConnectV4, Kind: PermitDHCP, Weight: 13, RemotePort: 67, LocalPort: 68, ServiceSID: DhcpServiceSID, AppImage: DhcpClientImage},
		{Key: key(4), Name: "DsseFailClosedHoldBlockV4", Layer: LayerALEAuthConnectV4, Kind: BlockAll, Weight: 1},
		{Key: key(5), Name: "DsseFailClosedHoldLoopbackV6", Layer: LayerALEAuthConnectV6, Kind: PermitLoopback, Weight: 15},
		{Key: key(6), Name: "DsseFailClosedHoldAgentV6", Layer: LayerALEAuthConnectV6, Kind: PermitAgent, Weight: 14},
		{Key: key(7), Name: "DsseFailClosedHoldDhcpV6", Layer: LayerALEAuthConnectV6, Kind: PermitDHCP, Weight: 13, RemotePort: 547, LocalPort: 546, ServiceSID: DhcpServiceSID, AppImage: DhcpClientImage},
		{Key: key(8), Name: "DsseFailClosedHoldBlockV6", Layer: LayerALEAuthConnectV6, Kind: BlockAll, Weight: 1},
	}
}

// key derives the fixed filter keys from the sublayer key, differing only in the last byte.
func key(n byte) GUID {
	g := SubLayerKey
	g.Data4[7] = 0xb5 + n
	return g
}

// PinKey is the key of the installer's PIN: one extra row (a harmless loopback permit) placed with the hold by a
// ROLLBACK. While it is there the agent does not lift the hold (ReleaseUnlessPinned).
//
// ★ NINTH REVIEW, P1 (2026-12-07). The new version's service starts asynchronously, and the package does not wait
// for its redirect. A rollback placed the hold and then stopped the services — and a new agent that armed in
// between lifted the hold it had just been given, after which the rollback stopped it and the endpoint was left
// with neither. A rollback now places the hold PINNED, in one transaction; the agent's lift checks for the pin
// in its own transaction, so the two cannot interleave. The installer's after-failure step removes the pin once
// the rollback is over (keeping the hold unless steering is confirmed); an administrator's release, recover and
// uninstall remove everything.
var PinKey = key(9)

// PinFilter is the pin's row.
func PinFilter() Filter {
	return Filter{Key: PinKey, Name: "DsseFailClosedHoldPinnedByInstaller", Layer: LayerALEAuthConnectV4, Kind: PermitLoopback, Weight: 15}
}

// ReleaseShortcutName is the file name of the Start menu item that lifts the hold ("lift the DSSE block
// (administrators)"). In Japanese, as the operator asked for it: it is text shown to the person who uses it.
const ReleaseShortcutName = "DSSE の遮断を外す（管理者）.lnk"

// ReleaseKeys is every filter key a release deletes. It is derived from Filters, never listed separately: a
// second list is how a filter that was placed and never lifted would come about.
func ReleaseKeys() []GUID {
	var out []GUID
	for _, f := range Filters() {
		out = append(out, f.Key)
	}
	return append(out, PinKey)
}
