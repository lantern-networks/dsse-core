//go:build windows

package failclosedhold

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	fwpuclnt                    = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0         = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0        = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0   = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0  = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0   = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmSubLayerAdd0        = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmSubLayerGetByKey0   = fwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procFwpmFilterAdd0          = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteByKey0  = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmFilterGetByKey0     = fwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFwpmGetAppIdFromFile    = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0         = fwpuclnt.NewProc("FwpmFreeMemory0")
)

const (
	rpcCAuthnWinNT = 0xFFFFFFFF

	fwpmFilterFlagPersistent   = 0x1
	fwpmSubLayerFlagPersistent = 0x1

	fwpActionBlock  = 0x1 | 0x1000
	fwpActionPermit = 0x2 | 0x1000

	fwpEmpty        = 0
	fwpUint8        = 1
	fwpUint16       = 2
	fwpUint32       = 3
	fwpByteBlobType = 12

	fwpSecurityDescriptorType = 14

	fwpMatchEqual       = 0
	fwpMatchFlagsAllSet = 6

	fwpConditionFlagIsLoopback = 0x1
	ipProtoUDP                 = 17

	fwpEAlreadyExists = 0x80320009
	fwpEFilterMissing = 0x80320003
	fwpESubLayerGone  = 0x80320007
)

type displayData struct {
	name        *uint16
	description *uint16
}

type byteBlob struct {
	size uint32
	_    uint32
	data *byte
}

type value0 struct {
	typ uint32
	_   uint32
	val uint64 // UINT8..UINT64 in place, or a pointer
}

type subLayer0 struct {
	key          GUID
	display      displayData
	flags        uint32
	_            uint32
	providerKey  *GUID
	providerData byteBlob
	weight       uint16
	_            [6]byte
}

type condition0 struct {
	field     GUID
	matchType uint32
	_         uint32
	value     value0
}

type action0 struct {
	typ  uint32
	guid GUID
}

type filter0 struct {
	key             GUID
	display         displayData
	flags           uint32
	_               uint32
	providerKey     *GUID
	providerData    byteBlob
	layer           GUID
	subLayer        GUID
	weight          value0
	numConditions   uint32
	_               uint32
	conditions      *condition0
	action          action0
	_               uint32
	rawContext      [16]byte
	reserved        *GUID
	filterID        uint64
	effectiveWeight value0
}

func init() {
	// The layouts above are the x64 FWPM structures. A wrong size is a filter that BFE reads garbage from,
	// so it is a panic at start rather than a misbehaving filter.
	if unsafe.Sizeof(filter0{}) != 200 || unsafe.Sizeof(condition0{}) != 40 || unsafe.Sizeof(subLayer0{}) != 72 {
		panic(fmt.Sprintf("failclosedhold: FWPM layout mismatch filter=%d condition=%d sublayer=%d",
			unsafe.Sizeof(filter0{}), unsafe.Sizeof(condition0{}), unsafe.Sizeof(subLayer0{})))
	}
}

func openEngine() (windows.Handle, error) { return openEngineSession(nil) }

// session0 is FWPM_SESSION0 (x64).
type session0 struct {
	key         GUID
	display     displayData
	flags       uint32
	txnWaitMsec uint32
	processID   uint32
	_           uint32
	sid         uintptr
	username    uintptr
	kernelMode  int32
	_           int32
}

const fwpmSessionFlagDynamic = 0x1

func openEngineSession(s *session0) (windows.Handle, error) {
	var h windows.Handle
	if r, _, _ := procFwpmEngineOpen0.Call(0, rpcCAuthnWinNT, 0, uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(&h))); r != 0 {
		return 0, fmt.Errorf("FwpmEngineOpen0: 0x%x", r)
	}
	return h, nil
}

func u16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

// appIDFor is FwpmGetAppIdFromFileName0: the form an ALE_APP_ID condition compares against.
func appIDFor(path string) (*byteBlob, func(), error) {
	var id *byteBlob
	if r, _, _ := procFwpmGetAppIdFromFile.Call(uintptr(unsafe.Pointer(u16(path))), uintptr(unsafe.Pointer(&id))); r != 0 {
		return nil, func() {}, fmt.Errorf("FwpmGetAppIdFromFileName0(%s): 0x%x", path, r)
	}
	return id, func() { procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&id))) }, nil
}

// dhcpClientPath is where the operating system's DHCP client runs from.
func dhcpClientPath() string {
	dir, err := windows.GetWindowsDirectory()
	if err != nil || dir == "" {
		dir = `C:\Windows`
	}
	return filepath.Join(dir, DhcpClientImage)
}

// rowConditions builds a row's conditions and action. keep holds what the conditions point into; it must stay
// alive until the row has been added.
func rowConditions(f Filter, agentID, dhcpID *byteBlob) ([]condition0, []any, uint32, error) {
	var conds []condition0
	var keep []any
	action := uint32(fwpActionPermit)
	switch f.Kind {
	case PermitLoopback:
		conds = []condition0{{field: CondFlags, matchType: fwpMatchFlagsAllSet, value: value0{typ: fwpUint32, val: fwpConditionFlagIsLoopback}}}
	case PermitAgent:
		conds = []condition0{{field: CondALEAppID, matchType: fwpMatchEqual, value: value0{typ: fwpByteBlobType, val: uint64(uintptr(unsafe.Pointer(agentID)))}}}
	case PermitDHCP:
		sd, err := windows.SecurityDescriptorFromString(UserMatchSDDL(f.ServiceSID))
		if err != nil {
			return nil, nil, 0, fmt.Errorf("failclosedhold: %s: security descriptor for %s: %w", f.Name, f.ServiceSID, err)
		}
		sdBlob := &byteBlob{size: sd.Length(), data: (*byte)(unsafe.Pointer(sd))}
		keep = append(keep, sd, sdBlob)
		conds = []condition0{
			{field: CondIPProtocol, matchType: fwpMatchEqual, value: value0{typ: fwpUint8, val: ipProtoUDP}},
			{field: CondIPRemotePort, matchType: fwpMatchEqual, value: value0{typ: fwpUint16, val: uint64(f.RemotePort)}},
			{field: CondIPLocalPort, matchType: fwpMatchEqual, value: value0{typ: fwpUint16, val: uint64(f.LocalPort)}},
			{field: CondALEAppID, matchType: fwpMatchEqual, value: value0{typ: fwpByteBlobType, val: uint64(uintptr(unsafe.Pointer(dhcpID)))}},
			{field: CondALEUserID, matchType: fwpMatchEqual, value: value0{typ: fwpSecurityDescriptorType, val: uint64(uintptr(unsafe.Pointer(sdBlob)))}},
		}
	case BlockAll:
		action = fwpActionBlock
	}
	return conds, keep, action, nil
}

// addFilters adds rows to subLayer inside the caller's transaction. agentID and dhcpID are the app IDs the
// agent and DHCP rows compare against.
func addFilters(h windows.Handle, rows []Filter, subLayer GUID, flags uint32, agentID, dhcpID *byteBlob) error {
	for _, f := range rows {
		conds, keep, action, err := rowConditions(f, agentID, dhcpID)
		if err != nil {
			return err
		}
		row := filter0{key: f.Key, display: displayData{name: u16(f.Name), description: u16("DSSE fail-closed hold")},
			flags: flags, layer: f.Layer, subLayer: subLayer,
			weight: value0{typ: fwpUint8, val: uint64(f.Weight)}, numConditions: uint32(len(conds)),
			action: action0{typ: action}}
		if len(conds) > 0 {
			row.conditions = &conds[0]
		}
		var id uint64
		r, _, _ := procFwpmFilterAdd0.Call(uintptr(h), uintptr(unsafe.Pointer(&row)), 0, uintptr(unsafe.Pointer(&id)))
		runtime.KeepAlive(conds)
		runtime.KeepAlive(keep)
		if r != 0 {
			return fmt.Errorf("failclosedhold: FwpmFilterAdd0(%s): 0x%x", f.Name, r)
		}
	}
	return nil
}

// Place installs the hold. agentExe is the full path of dsse-steer.exe (the one binary allowed out). Placing
// over an existing hold replaces it, so the agent path is always the current one.
//
// ★ ONE TRANSACTION (2026-12-07, fifth review, P1-4). Placing used to lift any existing hold first, in its own
// call, and then add the new rows in a second transaction. If the second step failed, the endpoint was left
// with no hold at all — open, in the middle of the window the hold exists for. The old rows are now deleted
// and the new ones added in the same transaction: either the new hold is in force, or the old one still is.
func Place(agentExe string) error { return place(agentExe, false) }

// PlacePinned places the hold with the installer's pin (PinKey): the agent will not lift it until the pin is
// removed (Unpin) or everything is released (Release). For a rollback.
func PlacePinned(agentExe string) error { return place(agentExe, true) }

func place(agentExe string, pinned bool) error {
	if agentExe == "" {
		return errors.New("failclosedhold: no agent path")
	}
	agentID, freeAgent, err := appIDFor(agentExe)
	if err != nil {
		return fmt.Errorf("failclosedhold: %w", err)
	}
	defer freeAgent()
	dhcpID, freeDhcp, err := appIDFor(dhcpClientPath())
	if err != nil {
		return fmt.Errorf("failclosedhold: %w", err)
	}
	defer freeDhcp()

	h, err := openEngine()
	if err != nil {
		return err
	}
	defer procFwpmEngineClose0.Call(uintptr(h))
	if r, _, _ := procFwpmTransactionBegin0.Call(uintptr(h), 0); r != 0 {
		return fmt.Errorf("failclosedhold: FwpmTransactionBegin0: 0x%x", r)
	}
	committed := false
	defer func() {
		if !committed {
			procFwpmTransactionAbort0.Call(uintptr(h))
		}
	}()

	sl := subLayer0{key: SubLayerKey, display: displayData{name: u16(SubLayerName),
		description: u16("DSSE: no traffic leaves a fail-closed endpoint while its agent is replaced")},
		flags: fwpmSubLayerFlagPersistent, weight: 0xFFF0}
	if r, _, _ := procFwpmSubLayerAdd0.Call(uintptr(h), uintptr(unsafe.Pointer(&sl)), 0); r != 0 && uint32(r) != fwpEAlreadyExists {
		return fmt.Errorf("failclosedhold: FwpmSubLayerAdd0: 0x%x", r)
	}
	if err := deleteFilters(h); err != nil {
		return fmt.Errorf("failclosedhold: replacing the previous hold: %w", err)
	}
	rows := Filters()
	if pinned {
		rows = append(rows, PinFilter())
	}
	if err := addFilters(h, rows, SubLayerKey, fwpmFilterFlagPersistent, agentID, dhcpID); err != nil {
		return err
	}
	if r, _, _ := procFwpmTransactionCommit0.Call(uintptr(h)); r != 0 {
		return fmt.Errorf("failclosedhold: FwpmTransactionCommit0: 0x%x", r)
	}
	committed = true
	return nil
}

// deleteFilters deletes every row of the hold that is there, inside the caller's transaction, and reports
// whether any was. A row that is already gone is not an error.
func deleteFilters(h windows.Handle) error {
	_, err := deleteFiltersFound(h)
	return err
}

func deleteFiltersFound(h windows.Handle) (bool, error) {
	found := false
	var errs []error
	for _, k := range ReleaseKeys() {
		k := k
		r, _, _ := procFwpmFilterDeleteByKey0.Call(uintptr(h), uintptr(unsafe.Pointer(&k)))
		switch {
		case r == 0:
			found = true
		case uint32(r) == fwpEFilterMissing:
		default:
			errs = append(errs, fmt.Errorf("FwpmFilterDeleteByKey0(%s): 0x%x", k, r))
		}
	}
	return found, errors.Join(errs...)
}

// Release lifts the hold. It reports whether anything was there. A hold that is already gone is not an error:
// every component that may lift it calls this, and only the first finds anything.
func Release() (bool, error) {
	h, err := openEngine()
	if err != nil {
		return false, err
	}
	defer procFwpmEngineClose0.Call(uintptr(h))
	found, ferr := deleteFiltersFound(h)
	var errs []error
	if ferr != nil {
		errs = append(errs, ferr)
	}
	sk := SubLayerKey
	r, _, _ := procFwpmSubLayerDeleteByKey.Call(uintptr(h), uintptr(unsafe.Pointer(&sk)))
	switch {
	case r == 0:
		found = true
	case uint32(r) == fwpESubLayerGone:
	default:
		errs = append(errs, fmt.Errorf("FwpmSubLayerDeleteByKey0: 0x%x", r))
	}
	if len(errs) == 0 {
		removeReleaseShortcut()
	}
	return found, errors.Join(errs...)
}

// Pinned reports whether the installer's pin is in place.
func Pinned() (bool, error) {
	h, err := openEngine()
	if err != nil {
		return false, err
	}
	defer procFwpmEngineClose0.Call(uintptr(h))
	there, known := filterState(h, PinKey)
	if !known {
		return true, errors.New("failclosedhold: the pin could not be read")
	}
	return there, nil
}

// filterState says whether a filter is there, and whether that is known: only FWP_E_FILTER_NOT_FOUND is "not there".
func filterState(h windows.Handle, k GUID) (there, known bool) {
	var p unsafe.Pointer
	r, _, _ := procFwpmFilterGetByKey0.Call(uintptr(h), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&p)))
	switch {
	case r == 0:
		procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&p)))
		return true, true
	case uint32(r) == fwpEFilterMissing:
		return false, true
	default:
		return false, false
	}
}

// filterExists is filterState read safely for a pin: a pin that cannot be read counts as there.
func filterExists(h windows.Handle, k GUID) bool {
	there, known := filterState(h, k)
	return there || !known
}

// Unpin removes the installer's pin and leaves the hold. A pin that is already gone is not an error.
func Unpin() (bool, error) {
	h, err := openEngine()
	if err != nil {
		return false, err
	}
	defer procFwpmEngineClose0.Call(uintptr(h))
	k := PinKey
	r, _, _ := procFwpmFilterDeleteByKey0.Call(uintptr(h), uintptr(unsafe.Pointer(&k)))
	switch {
	case r == 0:
		return true, nil
	case uint32(r) == fwpEFilterMissing:
		return false, nil
	default:
		return false, fmt.Errorf("FwpmFilterDeleteByKey0(pin): 0x%x", r)
	}
}

// ReleaseUnlessPinned is the agent's lift: in ONE transaction, it lifts the hold only if the installer's pin is
// not there. pinned reports that it was, and nothing was lifted.
func ReleaseUnlessPinned() (found, pinned bool, err error) {
	h, err := openEngine()
	if err != nil {
		return false, false, err
	}
	defer procFwpmEngineClose0.Call(uintptr(h))
	if r, _, _ := procFwpmTransactionBegin0.Call(uintptr(h), 0); r != 0 {
		return false, false, fmt.Errorf("FwpmTransactionBegin0: 0x%x", r)
	}
	committed := false
	defer func() {
		if !committed {
			procFwpmTransactionAbort0.Call(uintptr(h))
		}
	}()
	if filterExists(h, PinKey) {
		return false, true, nil
	}
	found, ferr := deleteFiltersFound(h)
	if ferr != nil {
		return found, false, ferr
	}
	sk := SubLayerKey
	r, _, _ := procFwpmSubLayerDeleteByKey.Call(uintptr(h), uintptr(unsafe.Pointer(&sk)))
	switch {
	case r == 0:
		found = true
	case uint32(r) == fwpESubLayerGone:
	default:
		return found, false, fmt.Errorf("FwpmSubLayerDeleteByKey0: 0x%x", r)
	}
	if r, _, _ := procFwpmTransactionCommit0.Call(uintptr(h)); r != 0 {
		return false, false, fmt.Errorf("FwpmTransactionCommit0: 0x%x", r)
	}
	committed = true
	removeReleaseShortcut()
	return found, false, nil
}

// ReleaseShortcutPath is the Start menu item an administrator lifts the hold from. It exists only while a hold
// does: the installer creates it with the hold (profileapply), and every release removes it.
func ReleaseShortcutPath() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs`, ReleaseShortcutName)
}

func removeReleaseShortcut() { _ = os.Remove(ReleaseShortcutPath()) }

// Present reports how many of the hold's filters are installed, and whether its sublayer is. The installer's
// pin is not one of them (see Pinned): ★ 2026-12-07, the afternoon lab printed "9/8".
func Present() (filters int, subLayer bool, err error) {
	h, err := openEngine()
	if err != nil {
		return 0, false, err
	}
	defer procFwpmEngineClose0.Call(uintptr(h))
	for _, f := range Filters() {
		// ★ TENTH REVIEW, R3: a row that cannot be read is an error, not a row that is not there.
		there, known := filterState(h, f.Key)
		if !known {
			return filters, false, fmt.Errorf("failclosedhold: the hold's row %s could not be read", f.Name)
		}
		if there {
			filters++
		}
	}
	sk := SubLayerKey
	var p unsafe.Pointer
	if r, _, _ := procFwpmSubLayerGetByKey0.Call(uintptr(h), uintptr(unsafe.Pointer(&sk)), uintptr(unsafe.Pointer(&p))); r == 0 {
		subLayer = true
		procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&p)))
	}
	return filters, subLayer, nil
}
