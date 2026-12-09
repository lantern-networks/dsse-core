//go:build windows

package failclosedhold

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Dhcp service SID is derived from the name, so the constant must equal what this machine says.
func TestDhcpServiceSIDIsNTServiceDhcp(t *testing.T) {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\Dhcp`)
	if err != nil {
		t.Skipf("cannot look up the Dhcp service SID here: %v", err)
	}
	if sid.String() != DhcpServiceSID {
		t.Fatalf("the Dhcp service SID is %s, the hold names %s", sid.String(), DhcpServiceSID)
	}
}

// The Base Filtering Engine accepts the exception rows as built — the DHCP row's five conditions included.
// Only the PERMIT rows are added, in a dynamic session and a test sublayer, so nothing on this machine is
// blocked and everything is gone when the session closes. Needs an elevated test run.
func TestTheEngineAcceptsTheExceptionRows(t *testing.T) {
	s := session0{flags: fwpmSessionFlagDynamic, display: displayData{name: u16("dsse failclosedhold test")}}
	h, err := openEngineSession(&s)
	if err != nil {
		t.Skipf("no filtering engine session (not elevated?): %v", err)
	}
	defer procFwpmEngineClose0.Call(uintptr(h))
	agentID, freeAgent, err := appIDFor(dhcpClientPath()) // any existing program stands in for the agent
	if err != nil {
		t.Fatal(err)
	}
	defer freeAgent()
	dhcpID, freeDhcp, err := appIDFor(dhcpClientPath())
	if err != nil {
		t.Fatal(err)
	}
	defer freeDhcp()

	testSub := SubLayerKey
	testSub.Data1 ^= 0xffffffff
	if r, _, _ := procFwpmTransactionBegin0.Call(uintptr(h), 0); r != 0 {
		t.Fatalf("FwpmTransactionBegin0: 0x%x", r)
	}
	defer procFwpmTransactionAbort0.Call(uintptr(h)) // nothing is committed
	sl := subLayer0{key: testSub, display: displayData{name: u16("DsseFailClosedHoldTest")}, weight: 1}
	if r, _, _ := procFwpmSubLayerAdd0.Call(uintptr(h), uintptr(unsafe.Pointer(&sl)), 0); r != 0 {
		t.Fatalf("FwpmSubLayerAdd0: 0x%x", r)
	}
	var permits []Filter
	for _, f := range Filters() {
		if f.IsBlock() {
			continue // never block anything on the machine running the tests
		}
		f.Key.Data1 ^= 0xffffffff
		permits = append(permits, f)
	}
	if err := addFilters(h, permits, testSub, 0, agentID, dhcpID); err != nil {
		t.Fatalf("the engine refused an exception row: %v", err)
	}
}

// ★ Fifth review, P1-4: Place replaces a previous hold inside ONE transaction — the old rows are deleted and
// the new ones added between the same begin and commit, and nothing lifts the hold before that. A failure to
// add aborts the transaction and the old rows stay.
func TestPlacingReplacesThePreviousHoldInOneTransaction(t *testing.T) {
	b, err := os.ReadFile("hold_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)\nfunc Place\(agentExe string\) error \{.*?\n\}\n`).Find(b)
	if body == nil {
		t.Fatal("Place not found")
	}
	if regexp.MustCompile(`\bRelease\(\)`).Match(body) {
		t.Error("Place lifts the hold in a separate call before adding the new one; a failure in between leaves the endpoint open")
	}
	order := regexp.MustCompile(`(?s)procFwpmTransactionBegin0.*?deleteFilters\(h\).*?addFilters\(h,.*?procFwpmTransactionCommit0`)
	if !order.Match(body) {
		t.Error("Place does not delete the old rows and add the new ones between one begin and one commit")
	}
	if !regexp.MustCompile(`(?s)if !committed \{\s*procFwpmTransactionAbort0`).Match(body) {
		t.Error("Place does not abort the transaction when it does not commit")
	}
}

// The DHCP row as built carries every narrowing the spec names: UDP, server port, client port, the DHCP
// client's program and the Dhcp service SID. The spec tests check the description; this checks what is sent to
// the engine.
func TestTheDHCPRowAsBuiltCarriesAllFiveConditions(t *testing.T) {
	dhcpID, free, err := appIDFor(dhcpClientPath())
	if err != nil {
		t.Fatal(err)
	}
	defer free()
	for _, f := range Filters() {
		if f.Kind != PermitDHCP {
			continue
		}
		conds, keep, action, err := rowConditions(f, nil, dhcpID)
		if err != nil {
			t.Fatal(err)
		}
		_ = keep
		if action != fwpActionPermit {
			t.Errorf("%s is not a permit", f.Name)
		}
		got := map[GUID]value0{}
		for _, c := range conds {
			if c.matchType != fwpMatchEqual {
				t.Errorf("%s: condition %s is not an equality match", f.Name, c.field)
			}
			got[c.field] = c.value
		}
		want := map[GUID]uint64{CondIPProtocol: ipProtoUDP, CondIPRemotePort: uint64(f.RemotePort), CondIPLocalPort: uint64(f.LocalPort)}
		for field, v := range want {
			if g, ok := got[field]; !ok || g.val != v {
				t.Errorf("%s: condition %s = %+v, want %d", f.Name, field, g, v)
			}
		}
		if g, ok := got[CondALEAppID]; !ok || g.typ != fwpByteBlobType || g.val != uint64(uintptr(unsafe.Pointer(dhcpID))) {
			t.Errorf("%s: not limited to the DHCP client's program", f.Name)
		}
		if g, ok := got[CondALEUserID]; !ok || g.typ != fwpSecurityDescriptorType || g.val == 0 {
			t.Errorf("%s: not limited to the Dhcp service SID", f.Name)
		}
		if len(conds) != 5 {
			t.Errorf("%s has %d conditions, want 5", f.Name, len(conds))
		}
	}
}

// ★ Ninth review, P1: the agent's lift checks for the pin and deletes the hold inside ONE transaction, so a
// rollback that pins the hold cannot have it lifted between its placement and the services stopping.
func TestTheAgentsLiftChecksThePinInsideItsTransaction(t *testing.T) {
	b, err := os.ReadFile("hold_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)\nfunc ReleaseUnlessPinned\(\).*?\n\}\n`).Find(b)
	if body == nil {
		t.Fatal("ReleaseUnlessPinned not found")
	}
	if !regexp.MustCompile(`(?s)procFwpmTransactionBegin0.*?if filterExists\(h, PinKey\) \{\s*return false, true, nil\s*\}.*?deleteFiltersFound\(h\).*?procFwpmTransactionCommit0`).Match(body) {
		t.Error("the lift does not check the pin before deleting, inside one begin/commit")
	}
	place := regexp.MustCompile(`(?s)\nfunc place\(agentExe string, pinned bool\) error \{.*?\n\}\n`).Find(b)
	if place == nil || !regexp.MustCompile(`(?s)if pinned \{\s*rows = append\(rows, PinFilter\(\)\)`).Match(place) {
		t.Error("a pinned placement does not add the pin in the same transaction as the hold")
	}
}

// F2/G1: the hold lock is exclusive: a second taker waits, and gets it once the first lets go.
func TestTheHoldLockIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fail-closed-hold", lockFileName)
	savedPath, savedVerify := lockPathFor, verifyLockPlace
	lockPathFor = func() string { return path }
	verifyLockPlace = func(string, string) error { return nil } // a temporary folder's ancestors are the user's
	defer func() { lockPathFor, verifyLockPlace = savedPath, savedVerify }()

	first, err := Lock(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(300 * time.Millisecond); err == nil {
		t.Fatal("a second taker got the lock while the first held it")
	}
	first()
	second, err := Lock(time.Second)
	if err != nil {
		t.Fatalf("the lock was not free after the first let go: %v", err)
	}
	second()
}

// ★ G1 (2026-12-07): the lock is a file in the administrator-only release tool folder, verified before it is
// used — not a named kernel object a standard user could create first and hold.
func TestTheHoldLockIsAnAdministratorsFileNotANamedObject(t *testing.T) {
	b, err := os.ReadFile("lock_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`windows\.(CreateMutex|OpenMutex|CreateEvent|CreateSemaphore)\(`).Match(b) {
		t.Error("the hold lock is a named kernel object again; a standard user can create one in Global first and hold it")
	}
	body := regexp.MustCompile(`(?s)\nfunc Lock\(timeout time\.Duration\).*?\n\}\n`).Find(b)
	if !regexp.MustCompile(`(?s)verifyLockPlace\(dir, ""\).*?CreateFile\(.*?verifyLockPlace\(dir, path\).*?LockFileEx\(`).Match(body) {
		t.Error("the lock's folder and file are not verified as an administrator's before the lock is taken")
	}
	if verifyLockPlace == nil || !strings.HasSuffix(LockPath(), filepath.Join("fail-closed-hold", "hold.lock")) {
		t.Errorf("the lock lives at %s, not in the release tool folder", LockPath())
	}
}
