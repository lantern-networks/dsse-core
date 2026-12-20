//go:build windows

package failclosedhold

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// AppBlocker blocks the NEW outbound connections of named images (by ALE_APP_ID, the NT device path WFP
// classifies a connection under). It exists for one case: the agent is taking a signature exclusion away, and
// until the driver confirms a table without it, the driver may still let that path's connections out unsteered.
// Nothing that runs from that path may open a connection meanwhile.
//
// It never ends a process, drops a connection that is already open, or touches any other image. A filter change
// makes Windows re-authorize the connections that are already open (ALE re-authorization), so the rows match only
// a classification that is not a re-authorization.
//
// ★ What a filter cannot tell apart (measured 12-19, Windows 11): the driver's test for an established flow also
// reads the re-authorization REASON, because a new connection that another callout pended arrives as a
// re-authorization too (CLASSIFY_COMPLETION; CAPTIVE-DEADLINE.md, "Established flow evidence"). A userspace filter
// at ALE_AUTH_CONNECT cannot test that reason: BFE refuses FWPM_CONDITION_ALE_REAUTH_REASON there
// (FWP_E_CONDITION_NOT_FOUND). So a new connection from a blocked path that a third-party callout pended, and that
// completes after the block was placed, is not stopped by it. The DSSE driver never pends a connection; telling the
// two apart needs the driver, which is not changed here.
//
// Where the rows live depends on the endpoint's posture:
//   - fail-open (outliveAgent=false): a DYNAMIC WFP session. The rows go when the agent's process ends; so does the
//     driver's table (the driver disarms when the agent goes), so nothing is left to block.
//   - fail-closed (outliveAgent=true): a NON-DYNAMIC session. The driver keeps its table when the agent dies, so the
//     rows must outlive the agent too. They are not persistent: a reboot clears them, as it clears the driver's
//     table. The next agent finds them (AppBlocksInPlace) and lifts them when the driver confirms a table without
//     the path; an administrator's stop, dsse-steer --mode recover and the uninstall lift them (ReleaseAppBlocks).
//
// Every row's key is derived from its path, so any process can find or delete the rows for a path.
type AppBlocker struct {
	mu           sync.Mutex
	outliveAgent bool
	h            windows.Handle
	sub          GUID
	rows         map[string]string // lowercased NT path -> NT path
}

// AppBlockSubLayerWeight is the weight of the blocker's sublayer (the fail-closed hold's is 0xFFF0).
const AppBlockSubLayerWeight = 0xFFF8

// AppBlockName prefixes the name of every row (what `netsh wfp show filters` prints), so a verifier can count them.
const AppBlockName = "DsseWithdrawnExclusionBlock"

// AppBlockSubLayerKey is the sublayer of the rows that outlive the agent. Fixed, so a later process finds it.
var AppBlockSubLayerKey = GUID{0x8b1f4c62, 0x2d7e, 0x4a95, [8]byte{0xb3, 0x0c, 0x5e, 0x91, 0x47, 0xd2, 0x6a, 0x18}}

const (
	fwpUint32Type          = 3
	fwpMatchFlagsNoneSet   = 8
	fwpConditionFlagReauth = 0x4 // FWP_CONDITION_FLAG_IS_REAUTHORIZE
)

// appBlockRow is one row placed for a path: its layer, its name suffix, and how it reads FWPM_CONDITION_FLAGS.
type appBlockRow struct {
	layer      GUID
	suffix     string
	flagsMatch int // against FWP_CONDITION_FLAG_IS_REAUTHORIZE
}

// AppBlockRows are the rows placed for one path: per address family, every classification that is not a
// re-authorization. A re-authorization of an open connection (a policy change, which is what adding or deleting
// these rows is) matches neither, so a connection that is already open carries on.
var AppBlockRows = []appBlockRow{
	{LayerALEAuthConnectV4, "NewV4", fwpMatchFlagsNoneSet},
	{LayerALEAuthConnectV6, "NewV6", fwpMatchFlagsNoneSet},
}

// AppBlockKey is the key of row i for ntPath: derived from the lower-case path, so it is the same in every process.
func AppBlockKey(ntPath string, i int) GUID {
	sum := sha256.Sum256([]byte(fmt.Sprintf("dsse-withdrawn-exclusion-block|%d|%s", i, strings.ToLower(ntPath))))
	g := GUID{
		Data1: uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3]),
		Data2: uint16(sum[4])<<8 | uint16(sum[5]),
		Data3: (uint16(sum[6])<<8|uint16(sum[7]))&0x0FFF | 0x5000, // name-based
	}
	copy(g.Data4[:], sum[8:16])
	g.Data4[0] = g.Data4[0]&0x3F | 0x80
	return g
}

// NewAppBlocker makes a blocker. outliveAgent: the endpoint is fail-closed, so the rows must stay if the agent dies.
func NewAppBlocker(outliveAgent bool) *AppBlocker {
	return &AppBlocker{outliveAgent: outliveAgent, rows: map[string]string{}}
}

func newGUID() (GUID, error) {
	g, err := windows.GenerateGUID()
	if err != nil {
		return GUID{}, err
	}
	return GUID{Data1: g.Data1, Data2: g.Data2, Data3: g.Data3, Data4: g.Data4}, nil
}

// AppIDBlob is the ALE_APP_ID value WFP compares for an NT device path: the lower-case path in UTF-16 with its
// terminating NUL (what FwpmGetAppIdFromFileName0 returns for the same file).
func AppIDBlob(ntPath string) []uint16 {
	return append(utf16.Encode([]rune(strings.ToLower(ntPath))), 0)
}

// session opens the session and its sublayer on first use. Caller holds b.mu.
func (b *AppBlocker) session() (windows.Handle, error) {
	if b.h != 0 {
		return b.h, nil
	}
	var flags uint32
	if !b.outliveAgent {
		flags = fwpmSessionFlagDynamic
	}
	h, err := openEngineSession(&session0{flags: flags, display: displayData{name: u16(AppBlockName)}})
	if err != nil {
		return 0, err
	}
	sub := AppBlockSubLayerKey
	if !b.outliveAgent {
		// A dynamic session's sublayer goes with the session, so it must not be the shared one: rows another
		// process left in the shared sublayer would go with it, or keep it from going.
		if sub, err = newGUID(); err != nil {
			procFwpmEngineClose0.Call(uintptr(h))
			return 0, err
		}
	}
	sl := subLayer0{key: sub, display: displayData{name: u16(AppBlockName),
		description: u16("DSSE: an app whose signature exclusion the driver may still hold may not open a connection")},
		weight: AppBlockSubLayerWeight}
	if r, _, _ := procFwpmSubLayerAdd0.Call(uintptr(h), uintptr(unsafe.Pointer(&sl)), 0); r != 0 && uint32(r) != fwpEAlreadyExists {
		procFwpmEngineClose0.Call(uintptr(h))
		return 0, fmt.Errorf("FwpmSubLayerAdd0: 0x%x", r)
	}
	b.h, b.sub = h, sub
	return h, nil
}

// Block puts the rows for ntPath in place (both address families, one transaction). A row that is already there
// (this process placed it, or an earlier agent did) counts as placed.
func (b *AppBlocker) Block(ntPath string) error {
	k := strings.ToLower(ntPath)
	if k == "" {
		return errors.New("failclosedhold: no path to block")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.rows[k]; ok {
		return nil
	}
	h, err := b.session()
	if err != nil {
		return fmt.Errorf("failclosedhold: %w", err)
	}
	if r, _, _ := procFwpmTransactionBegin0.Call(uintptr(h), 0); r != 0 {
		return fmt.Errorf("failclosedhold: FwpmTransactionBegin0: 0x%x", r)
	}
	committed := false
	defer func() {
		if !committed {
			procFwpmTransactionAbort0.Call(uintptr(h))
		}
	}()
	id := AppIDBlob(ntPath)
	blob := &byteBlob{size: uint32(len(id) * 2), data: (*byte)(unsafe.Pointer(&id[0]))}
	for i, rs := range AppBlockRows {
		conds := []condition0{
			{field: CondALEAppID, matchType: fwpMatchEqual, value: value0{typ: fwpByteBlobType, val: uint64(uintptr(unsafe.Pointer(blob)))}},
			{field: CondFlags, matchType: uint32(rs.flagsMatch), value: value0{typ: fwpUint32Type, val: fwpConditionFlagReauth}},
		}
		row := filter0{key: AppBlockKey(ntPath, i), display: displayData{name: u16(AppBlockName + rs.suffix), description: u16(ntPath)},
			layer: rs.layer, subLayer: b.sub, weight: value0{typ: fwpUint8, val: 15},
			numConditions: uint32(len(conds)), conditions: &conds[0], action: action0{typ: fwpActionBlock}}
		var fid uint64
		r, _, _ := procFwpmFilterAdd0.Call(uintptr(h), uintptr(unsafe.Pointer(&row)), 0, uintptr(unsafe.Pointer(&fid)))
		runtime.KeepAlive(conds)
		runtime.KeepAlive(blob)
		runtime.KeepAlive(id)
		if r != 0 && uint32(r) != fwpEAlreadyExists {
			return fmt.Errorf("failclosedhold: FwpmFilterAdd0(block %s, %s): 0x%x", ntPath, rs.suffix, r)
		}
	}
	if r, _, _ := procFwpmTransactionCommit0.Call(uintptr(h)); r != 0 {
		return fmt.Errorf("failclosedhold: FwpmTransactionCommit0: 0x%x", r)
	}
	committed = true
	b.rows[k] = ntPath
	return nil
}

// Unblock takes the rows for ntPath away, whoever placed them. A row already gone is not an error. On failure the
// path stays recorded as blocked, so a later call tries again.
func (b *AppBlocker) Unblock(ntPath string) error {
	k := strings.ToLower(ntPath)
	b.mu.Lock()
	defer b.mu.Unlock()
	h, err := b.session()
	if err != nil {
		return fmt.Errorf("failclosedhold: unblock %s: %w", ntPath, err)
	}
	if err := deleteAppBlockRows(h, ntPath); err != nil {
		return fmt.Errorf("failclosedhold: unblock %s: %w", ntPath, err)
	}
	delete(b.rows, k)
	return nil
}

func deleteAppBlockRows(h windows.Handle, ntPath string) error {
	var errs []error
	for i := range AppBlockRows {
		fk := AppBlockKey(ntPath, i)
		r, _, _ := procFwpmFilterDeleteByKey0.Call(uintptr(h), uintptr(unsafe.Pointer(&fk)))
		if r != 0 && uint32(r) != fwpEFilterMissing {
			errs = append(errs, fmt.Errorf("FwpmFilterDeleteByKey0(%s): 0x%x", fk, r))
		}
	}
	return errors.Join(errs...)
}

// Close ends the session. Fail-open: that removes every row it placed. Fail-closed: the rows stay (see the type).
func (b *AppBlocker) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.h == 0 {
		return nil
	}
	r, _, _ := procFwpmEngineClose0.Call(uintptr(b.h))
	b.h, b.rows = 0, map[string]string{}
	if r != 0 {
		return fmt.Errorf("failclosedhold: FwpmEngineClose0: 0x%x", r)
	}
	return nil
}

var (
	procFwpmFilterCreateEnumHandle0  = fwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0              = fwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle0 = fwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
)

// AppBlockRow is one row found in place.
type AppBlockRow struct {
	Path  string // the NT path it blocks (its description)
	Name  string
	Layer GUID
}

// AppBlockRowsInPlace lists every row of any withdrawn-exclusion block in place now, whoever placed it. A row is
// one of ours when its name has the prefix AND its key is the one derived from the path it names.
func AppBlockRowsInPlace() ([]AppBlockRow, error) {
	h, err := openEngine()
	if err != nil {
		return nil, err
	}
	defer procFwpmEngineClose0.Call(uintptr(h))
	return appBlockRowsIn(h)
}

func appBlockRowsIn(h windows.Handle) ([]AppBlockRow, error) {
	var eh windows.Handle
	if r, _, _ := procFwpmFilterCreateEnumHandle0.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&eh))); r != 0 {
		return nil, fmt.Errorf("FwpmFilterCreateEnumHandle0: 0x%x", r)
	}
	defer procFwpmFilterDestroyEnumHandle0.Call(uintptr(h), uintptr(eh))
	var out []AppBlockRow
	for {
		var entries unsafe.Pointer
		var n uint32
		if r, _, _ := procFwpmFilterEnum0.Call(uintptr(h), uintptr(eh), 256, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&n))); r != 0 {
			return nil, fmt.Errorf("FwpmFilterEnum0: 0x%x", r)
		}
		if n == 0 {
			if entries != nil {
				procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&entries)))
			}
			return out, nil
		}
		for _, f := range unsafe.Slice((**filter0)(entries), n) {
			name := windows.UTF16PtrToString(f.display.name)
			if !strings.HasPrefix(name, AppBlockName) {
				continue
			}
			path := windows.UTF16PtrToString(f.display.description)
			for i := range AppBlockRows {
				if AppBlockKey(path, i) == f.key {
					out = append(out, AppBlockRow{Path: path, Name: name, Layer: f.layer})
					break
				}
			}
		}
		procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&entries)))
	}
}

// AppBlocksInPlace lists the paths that have a withdrawn-exclusion block in place now (sorted, one per path).
func AppBlocksInPlace() ([]string, error) {
	rows, err := AppBlockRowsInPlace()
	if err != nil {
		return nil, err
	}
	return pathsOf(rows), nil
}

func pathsOf(rows []AppBlockRow) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range rows {
		k := strings.ToLower(r.Path)
		if !seen[k] {
			seen[k] = true
			out = append(out, r.Path)
		}
	}
	sort.Strings(out)
	return out
}

// ReleaseAppBlocks lifts every withdrawn-exclusion block, whoever placed it, and the shared sublayer. It reports
// the paths it found. For an administrator's stop of the agent, dsse-steer --mode recover and the uninstall:
// none of them leaves anything that would need a block.
func ReleaseAppBlocks() ([]string, error) {
	h, err := openEngine()
	if err != nil {
		return nil, err
	}
	defer procFwpmEngineClose0.Call(uintptr(h))
	rows, err := appBlockRowsIn(h)
	if err != nil {
		return nil, err
	}
	paths := pathsOf(rows)
	var errs []error
	for _, p := range paths {
		if err := deleteAppBlockRows(h, p); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
		}
	}
	sk := AppBlockSubLayerKey
	if r, _, _ := procFwpmSubLayerDeleteByKey.Call(uintptr(h), uintptr(unsafe.Pointer(&sk))); r != 0 && uint32(r) != fwpESubLayerGone && len(errs) == 0 {
		errs = append(errs, fmt.Errorf("FwpmSubLayerDeleteByKey0(%s): 0x%x", AppBlockName, r))
	}
	return paths, errors.Join(errs...)
}
