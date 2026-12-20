//go:build windows

// capture_wfp_appid_windows.go — Phase 2 of Windows AppID parity (docs/windows_steer_exclusion_appid_parity_analysis.md):
// make SIGNATURE-based steer exclusions (subject:/thumbprint:/publisher:/signed:) actually ENFORCE on the
// production WFP kernel backend. The kernel callout can only match the connecting flow's ALE_APP_ID (image path),
// not verify Authenticode in-kernel. So userspace does the crypto: it enumerates running processes, verifies each
// image's signer identity against the active signature rules, and pushes the EXACT NT device paths of the matches
// into the driver's verified-exact-APP_ID table. The kernel then bypasses a flow whose APP_ID matches one exactly.
// Identity is owned by userspace (verified); enforcement is the kernel's (exact path) — the macOS-Team-ID model
// adapted to a kernel data plane.
package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32AppID                = syscall.NewLazyDLL("kernel32.dll")
	procCreateToolhelp32Snapshot = kernel32AppID.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = kernel32AppID.NewProc("Process32FirstW")
	procProcess32NextW           = kernel32AppID.NewProc("Process32NextW")
)

const (
	th32csSnapProcess     = 0x00000002
	processNameNative     = 0x00000001 // QueryFullProcessImageNameW: return the \Device\HarddiskVolumeN\... form
	invalidHandleValueU   = ^uintptr(0)
	exactAppResolveEvery  = 30 * time.Second // re-scan running processes for signature matches this often
	exactAppReverifyEvery = 5 * time.Minute  // drop the signature cache this often so a swapped binary is re-checked (TOCTOU bound)
)

type processEntry32 struct {
	Size            uint32
	Usage           uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [260]uint16
}

// enumPIDs returns the PIDs of all running processes (Toolhelp snapshot). Best-effort: empty on failure.
func enumPIDs() []uint32 {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == invalidHandleValueU {
		return nil
	}
	defer procCloseHandleK.Call(snap)
	var pe processEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var out []uint32
	if r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe))); r == 0 {
		return nil
	}
	for {
		if pe.ProcessID != 0 {
			out = append(out, pe.ProcessID)
		}
		if r, _, _ := procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe))); r == 0 {
			break
		}
	}
	return out
}

// processImagePathNT resolves a PID to its NT device-path image (\Device\HarddiskVolumeN\...), the same form WFP
// reports as ALE_APP_ID — so an exact compare in the kernel is apples-to-apples. "" if unavailable.
func processImagePathNT(pid uint32) string {
	if pid == 0 {
		return ""
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer procCloseHandleK.Call(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	ok, _, _ := procQueryFullProcessImageNameW.Call(h, processNameNative, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

// --- learn-on-steer -------------------------------------------------------------------------------------
//
// A periodic scan can only ever see processes that happen to be alive when it runs, which is why
// `signed:winget.exe` enforced nothing: winget lives about five seconds and the scan runs every thirty.
// A STEERED FLOW is a strictly better discovery signal — at that instant the process is guaranteed alive,
// and it is provably interesting because it is the exact thing the rule was supposed to prevent.

// steeredApp carries the two path forms of a process whose flow is being steered. Both are resolved INLINE on
// the flow path because the process may exit microseconds later; only the (millisecond) Authenticode check is
// deferred to the resolver goroutine.
type steeredApp struct{ win32, nt string }

// exactAppLearnCh is the resolver's inbox, published only while a resolver is running. nil => the hook below
// costs one atomic load and returns, so a deployment with no signature rules pays nothing.
var exactAppLearnCh atomic.Pointer[chan steeredApp]

func init() {
	noteSteeredPID = func(pid uint32) {
		// Check the RULE flag first, not just the inbox. The resolver publishes its channel on every WFP
		// deployment, so gating on the channel alone meant every steered flow resolved two process paths for
		// an inbox with nothing to match them against. Cheap, but pure waste, and the steer_mux comment
		// claiming this was a no-op without signature rules was simply not true as written.
		if !sigRulesActive.Load() || pid == 0 {
			return
		}
		chp := exactAppLearnCh.Load()
		if chp == nil {
			return
		}
		win32, ok := processImagePath(pid)
		if !ok || win32 == "" {
			return
		}
		nt := processImagePathNT(pid)
		if nt == "" {
			return
		}
		select {
		case *chp <- steeredApp{win32: win32, nt: nt}:
		default: // inbox full: drop it. The periodic scan is the backstop; a flow must never wait on this.
		}
	}
}

// --- the verified set -----------------------------------------------------------------------------------

// verifiedApp is one image userspace has verified against a signature-form exclusion. Both path forms are
// kept: Authenticode verification needs the Win32 path, the kernel compares the NT device path to ALE_APP_ID.
//
// stamp is the version of the file at the NT path when it was verified (stampOK=false: it could not be read).
// The driver bypasses by path alone, so the entry stands only for that version: see reconsiderImage.
type verifiedApp struct {
	win32    string
	nt       string
	lastSeen time.Time
	stamp    fileStamp
	stampOK  bool
}

// verifiedAppStore is the STICKY set of verified images. It deliberately does NOT track which processes are
// currently running. The previous implementation rebuilt the pushed set from live processes on every tick,
// so a verified path EVAPORATED the moment its process exited — meaning even a lucky catch bought nothing and
// the next launch of the same binary was steered again. Membership is a property of the IMAGE, not of any
// process, so it is retained until the rule set changes or re-verification rejects it.
type verifiedAppStore struct {
	mu   sync.Mutex
	apps map[string]verifiedApp // key: lowercased NT path
}

func newVerifiedAppStore() *verifiedAppStore {
	return &verifiedAppStore{apps: map[string]verifiedApp{}}
}

func (s *verifiedAppStore) add(a verifiedApp) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps[strings.ToLower(a.nt)] = a
}

func (s *verifiedAppStore) get(nt string) (verifiedApp, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[strings.ToLower(nt)]
	return a, ok
}

func (s *verifiedAppStore) remove(nt string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.apps, strings.ToLower(nt))
}

// touch refreshes recency without re-running the crypto, and reports whether the entry was already known.
func (s *verifiedAppStore) touch(nt string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(nt)
	a, ok := s.apps[key]
	if !ok {
		return false
	}
	a.lastSeen = now
	s.apps[key] = a
	return true
}

// keep drops the entries pred rejects. pred runs OUTSIDE the store lock (it does Authenticode work and takes
// the matcher's lock) to keep the two locks from ever nesting.
//
// It DELETES the rejected keys rather than replacing the map with the survivors, and that distinction is the
// whole point. Replacement discards anything added between the snapshot and the write — and the writers are
// real: the process-creation hold path and learn-on-steer both add() from other goroutines, while this runs
// on every rule change and every 5-minute re-verification, whose duration is N x WinVerifyTrust and can reach
// seconds with a cold CRL. A binary decided at process creation during a sweep would lose its entry moments
// after it was pushed to the kernel — the same "wiped 60ms after it reached the kernel" failure that was
// already fixed once, resurrected through a different door. Caught in the macOS-side review, not by a test.
//
// An entry added mid-sweep escapes this round of re-verification, which is correct: it was verified moments
// ago, and the next sweep covers it.
func (s *verifiedAppStore) keep(pred func(verifiedApp) bool) {
	s.mu.Lock()
	all := make([]verifiedApp, 0, len(s.apps))
	for _, a := range s.apps {
		all = append(all, a)
	}
	s.mu.Unlock()
	var rejected []string
	for _, a := range all {
		if !pred(a) {
			rejected = append(rejected, strings.ToLower(a.nt))
		}
	}
	if len(rejected) == 0 {
		return
	}
	s.mu.Lock()
	for _, k := range rejected {
		delete(s.apps, k)
	}
	s.mu.Unlock()
}

// sigRulesActive reports whether any signature-form rule is in force. Read on the flow path, so it must stay
// a single atomic load: without it every steered flow paid two OpenProcess calls to resolve paths for a
// learn-on-steer inbox that had nothing to match them against. The resolver is the only writer.
var sigRulesActive atomic.Bool

// list returns the NT paths to push, capped at wfpMaxExactApps by dropping the LEAST RECENTLY SEEN first (the
// kernel table is a fixed 16 entries), then sorted so an unchanged set compares equal and skips a re-push.
//
// Truncation is REPORTED, never silent. Past the cap some binary begins a cycle of hold -> steer -> relearn,
// and without a line saying so there is nothing to explain it — "no silent caps" is this codebase's own rule
// and it was being broken here. Raising the cap needs DSSE_MAX_EXACT_APPS and the Go mirror to move together
// with a POLICY_VERSION bump; the log comes first so the condition is at least visible.
func (s *verifiedAppStore) list() []string {
	s.mu.Lock()
	all := make([]verifiedApp, 0, len(s.apps))
	for _, a := range s.apps {
		all = append(all, a)
	}
	s.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].lastSeen.After(all[j].lastSeen) })
	if len(all) > wfpMaxExactApps {
		dropped := all[wfpMaxExactApps:]
		names := make([]string, 0, len(dropped))
		for _, a := range dropped {
			names = append(names, baseName(a.win32))
		}
		fmt.Fprintf(os.Stderr, "steer_capture: %d signature-verified app(s) exceed the kernel's %d-entry table; dropping the least recently seen: %s — they will be held and re-learned on each launch until the set shrinks\n",
			len(dropped), wfpMaxExactApps, strings.Join(names, ", "))
		all = all[:wfpMaxExactApps]
	}
	out := make([]string, 0, len(all))
	for _, a := range all {
		out = append(out, a.nt)
	}
	sort.Strings(out)
	return out
}

// verifyAgainstRules reports whether this image satisfies any signature-form rule. rb carries the Authenticode
// cache and the matcher; matchAppRule verifies and memoises the signature.
//
// win32 is the file the process runs now; createdNT is the NT path it was created with ("" when unknown). The two
// differ when the running image was renamed (a self-updating app renames itself and starts its new version under
// the old name). Measured 2026-12-15: WFP keeps classifying such a process's flows under the CREATION path (its
// ALE_APP_ID), which is also what processImagePathNT returns, so that is the key pushed to the driver. That key
// then bypasses every process created from that path, not just this one. So when the file now at the creation
// path is a different file from the one running, it must satisfy a rule on its own, or nothing is admitted:
// a rename must never lend an unverified file at the old path the running image's signature.
func verifyAgainstRules(rb *appBypass, sigRules []string, win32, createdNT string) bool {
	return matchedSignatureRule(rb, sigRules, win32, createdNT) != ""
}

// matchedSignatureRule is verifyAgainstRules naming the rule the image satisfies ("" when none does).
func matchedSignatureRule(rb *appBypass, sigRules []string, win32, createdNT string) string {
	if len(sigRules) == 0 || win32 == "" {
		return ""
	}
	lower := strings.ToLower(win32)
	base := strings.ToLower(baseName(win32))
	created := strings.ToLower(baseName(createdNT))
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rule := rb.firstMatchAs(sigRules, lower, base, created)
	if rule == "" || createdNT == "" {
		return rule
	}
	atCreation := creationPath(createdNT)
	same, exists := sameImageFile(win32, atCreation)
	if same || !exists {
		return rule
	}
	return rb.firstMatchAs(sigRules, strings.ToLower(atCreation), created, "")
}

func (b *appBypass) firstMatchAs(rules []string, lowerPath, base, createdBase string) string {
	for _, rule := range rules {
		if b.matchAppRuleAs(rule, lowerPath, base, createdBase) {
			return rule
		}
	}
	return ""
}

// creationPath is an NT path in a form CreateFile and Authenticode accept.
func creationPath(nt string) string { return `\\?\GLOBALROOT` + nt }

// sameImageFile reports whether two paths name the same version of the same file (fileStamp), and whether the
// second exists at all. Anything it cannot read counts as "a different file that exists", the side that asks for
// more verification, never less.
func sameImageFile(a, b string) (same, bExists bool) {
	stB, okB := fileStampOf(b)
	if !okB {
		return false, true
	}
	if stB.absent {
		return false, false
	}
	stA, okA := fileStampOf(a)
	return okA && !stA.absent && stA == stB, true
}

// runningImage is one live process as the periodic scan sees it: the file it runs now (win32) and the NT path it
// was created with (nt, the form WFP reports as ALE_APP_ID).
type runningImage struct{ win32, nt string }

// runningImages lists the live processes for scanRunningIntoStore. A variable so the tests can supply processes.
var runningImages = func() []runningImage {
	var out []runningImage
	for _, pid := range enumPIDs() {
		win32, ok := processImagePath(pid)
		if !ok || win32 == "" {
			continue
		}
		nt := processImagePathNT(pid)
		if nt == "" {
			continue
		}
		out = append(out, runningImage{win32: win32, nt: nt})
	}
	return out
}

// reconsiderImage is the one decision all three paths make for an image: keep it, withdraw it, or admit it.
//
// The driver bypasses by path alone, so an entry stands only for the version of the file it was verified on.
// The earlier verdict is reused only when the file now at the path is confirmed to be that same version
// (fileStamp: volume, file number and USN). Otherwise, including when that cannot be confirmed, the entry is
// taken out of the store AND out of the driver (withdraw pushes the table) before the file is judged again, and
// it goes back only if it passes. On the process-creation path this all happens before the held process is
// released, so a file put in place of a verified one never runs with the old bypass.
//
// It reports whether the image was (re)admitted; the caller then pushes the table. withdrawErr is what the
// withdrawal returned: non-nil when the driver did not confirm a table without the path (it may still bypass it;
// see withdrawnExclusionGuard, which blocks the path meanwhile).
func reconsiderImage(rb *appBypass, rules []string, store *verifiedAppStore, win32, nt string, now time.Time, withdraw func() error) (admitted bool, withdrawErr error) {
	if e, present := store.get(nt); present {
		st, ok := fileStampOf(creationPath(nt))
		if ok && e.stampOK && st == e.stamp {
			store.touch(nt, now) // the same file: refresh recency, skip the crypto
			return false, nil
		}
		store.remove(nt)
		if withdraw != nil {
			withdrawErr = withdraw()
		}
	}
	rule := matchedSignatureRule(rb, rules, win32, nt)
	if rule == "" {
		return false, withdrawErr
	}
	// R4-1: only a place nobody but the administrators can change may be excluded by path (exclusion_location).
	if loc := exclusionLocationOf(nt); !loc.ok {
		noteNotExcluded(nt, rule, loc)
		return false, withdrawErr
	}
	// Stamp the file the entry will stand for, and make sure the verdict is for that version: the second check
	// is answered from the signature cache only when the file has not changed since the first. A file whose stamp
	// cannot be read is not admitted: nothing could later tell it from a replacement. (Nothing at the path, as for
	// a running app that renamed itself, is a stamp: a file that appears there later is a change.)
	st, ok := fileStampOf(creationPath(nt))
	if !ok {
		noteNotExcluded(nt, rule, exclusionLocation{where: "cannot be confirmed",
			detail: "the version of the file (volume, file number, change journal) cannot be read, so a file put in its place could not be told apart"})
		return false, withdrawErr
	}
	if !verifyAgainstRules(rb, rules, win32, nt) {
		return false, withdrawErr
	}
	if st2, ok2 := fileStampOf(creationPath(nt)); !ok2 || st2 != st {
		return false, withdrawErr // changed while it was being judged; the next launch or flow judges it again
	}
	store.add(verifiedApp{win32: win32, nt: nt, lastSeen: now, stamp: st, stampOK: true})
	return true, withdrawErr
}

// notExcludedSeen keeps the "not excluded" line to once per file and rule while this agent runs.
var notExcludedSeen sync.Map

// noteNotExcluded says, once per file and rule, that a file a signature rule matched is not put in the table.
func noteNotExcluded(nt, rule string, why exclusionLocation) {
	if _, seen := notExcludedSeen.LoadOrStore(strings.ToLower(nt)+"\x00"+rule, true); seen {
		return
	}
	fmt.Printf("steer_capture: %s matches the signature exclusion %q but is NOT excluded: %s — on Windows a signature exclusion applies only to a file that nobody but administrators, SYSTEM and TrustedInstaller can change; its connections go to DSSE Edge\n",
		nt, rule, why)
}

// entryStands reports whether a table entry may stay: the file at its path is still the version it was verified
// on, and nobody but the administrators can change the place. Checked on every sweep for every entry, running or
// not (a file replaced after its app ended must not wait for the next launch, or for the 5-minute re-verification).
func entryStands(a verifiedApp) (bool, string) {
	st, ok := fileStampOf(creationPath(a.nt))
	switch {
	case !ok || !a.stampOK:
		return false, "the file there cannot be confirmed to be the one that was verified"
	case st != a.stamp:
		return false, fmt.Sprintf("the file there is not the one that was verified (volume %08x file %x USN %#x then; volume %08x file %x USN %#x now, absent=%v)",
			a.stamp.volume, a.stamp.id[:8], a.stamp.usn, st.volume, st.id[:8], st.usn, st.absent)
	}
	if loc := exclusionLocationOf(a.nt); !loc.ok {
		return false, "its place can now be changed: " + loc.String()
	}
	return true, ""
}

// scanRunningIntoStore puts the running processes through reconsiderImage. It is the backstop for the
// learn-on-steer path (and the way long-lived processes are picked up at startup). It returns the withdrawals
// the driver did not confirm (the guard has blocked those paths; the sweep's own write tries again).
func scanRunningIntoStore(rb *appBypass, sigRules []string, store *verifiedAppStore, now time.Time, withdraw func() error) error {
	if len(sigRules) == 0 {
		return nil
	}
	var errs []error
	for _, p := range runningImages() {
		if _, err := reconsiderImage(rb, sigRules, store, p.win32, p.nt, now, withdraw); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// learnFromSteeredFlow is the learn-on-steer decision for one steered flow's process. It reports whether the
// image was newly added (the caller then pushes the table), and the withdrawal's result.
func learnFromSteeredFlow(rb *appBypass, rules []string, store *verifiedAppStore, a steeredApp, now time.Time, withdraw func() error) (bool, error) {
	return reconsiderImage(rb, rules, store, a.win32, a.nt, now, withdraw)
}

// admitCreatedProcess is the process-creation decision for one new process (win32: the file it runs, nt: the NT
// path it was created with). It reports whether the image was newly added (the caller then pushes the table
// before releasing the held process). withdraw runs before the release too, and its result is returned.
func admitCreatedProcess(procRB *appBypass, rules []string, store *verifiedAppStore, win32, nt string, now time.Time, withdraw func() error) (bool, error) {
	return reconsiderImage(procRB, rules, store, win32, nt, now, withdraw)
}

// signatureRules filters an effective exclusion set down to the signature-based forms (the only ones this
// resolver enforces; substring rules are already pushed directly to the kernel as substrings).
func signatureRules(effective []string) []string {
	var out []string
	for _, r := range effective {
		if isSignatureRule(r) {
			out = append(out, strings.ToLower(strings.TrimSpace(r)))
		}
	}
	return out
}

// runExactAppResolver periodically resolves the verified exact-APP_ID bypass set and, when it changes, re-pushes
// the kernel policy so signature exclusions take effect on the WFP backend. effectiveRules() returns the current
// signature-form rules (recomputed each tick so a live exclusion-sync change is picked up). Stops with stop.
//
// startApplied: the driver confirmed the table the capture wrote when it armed (the first write after a restart).
func runExactAppResolver(stop <-chan struct{}, cfg captureConfig, effectiveRules func() []string, resolveEvery, reverifyEvery time.Duration,
	startApplied bool, writePolicy func() (bool, error)) {
	if cfg.verifiedExactApps == nil {
		return
	}
	if resolveEvery <= 0 {
		resolveEvery = exactAppResolveEvery
	}
	if reverifyEvery <= 0 {
		reverifyEvery = exactAppReverifyEvery
	}
	rb := newAppBypass(nil) // dedicated signature cache + matcher (no owner table needed)
	// The process-creation callback gets its OWN matcher. verifyAgainstRules holds the matcher's lock across
	// the Authenticode check, so sharing rb made a launch wait behind the sweep's scan of every running
	// process (and behind learn-on-steer) while the driver's hold ran out (12-14 lab, 0.5.2).
	procRB := newAppBypass(nil)
	store := newVerifiedAppStore()
	learn := make(chan steeredApp, 64)
	exactAppLearnCh.Store(&learn)
	defer exactAppLearnCh.Store(nil)

	// sortedRules keeps the change detection below from firing on mere ordering differences.
	sortedRules := func() []string {
		r := append([]string(nil), effectiveRules()...)
		sort.Strings(r)
		return r
	}

	pub := newResolverPublisher(cfg, store, writePolicy, startApplied)
	defer pub.close()
	publish := pub.publish
	sw := &exactAppSweeper{rb: rb, procRB: procRB, store: store, publish: publish, rules: sortedRules, reverifyEvery: reverifyEvery}
	sweep := sw.sweep

	// Process-creation notification: the only signal that arrives BEFORE the app's first flow. Events are
	// funnelled into the same inbox as learn-on-steer so there is one verification path, not two. A process
	// that exits before we resolve it still verifies, because the driver hands us the NT image path.
	// The driver holds the creating process until this callback returns, so everything here runs SYNCHRONOUSLY
	// and the release is deferred to the earliest possible moment. Async would defeat the point: the whole
	// reason to hold is that the verdict must be in the kernel's table before the process's first instruction.
	// Fast paths (already-known image, no signature rules, not ours) release in microseconds.
	go runProcEventWatcher(stop, func() uint32 {
		active := len(sortedRules()) > 0
		// Refresh here as well as in sweep: this runs on every long-poll (<=2s), whereas sweep is on the 30s
		// ticker, and a rule that arrives just after a sweep would otherwise leave learn-on-steer switched off
		// for most of a minute.
		sigRulesActive.Store(active)
		if !active {
			return 0 // no signature-form rule: never make a launch wait
		}
		return procHoldMs
	}, func(pid uint32, nt string, release func()) {
		defer release()
		received := monotonicNow()
		win32 := win32PathForProcEvent(pid, nt)
		if win32 == "" {
			return
		}
		// Prefer the NT path resolved from the LIVE process over the driver's string. Both name the same
		// image, but PS_CREATE_NOTIFY_INFO.ImageFileName can arrive in the `\??\C:\...` form while ALE_APP_ID
		// — what the kernel actually compares — is always `\Device\HarddiskVolumeN\...`. Pushing the former
		// stores a second key for one image: it never matches a flow, and it burns one of the sixteen slots.
		// Measured 2026-08-06: one curl invocation produced two entries this way.
		if live := processImagePathNT(pid); live != "" {
			nt = live
		} else if strings.HasPrefix(nt, `\??\`) {
			// The process is already gone and the driver gave the DOS form. Say so rather than push a key that
			// silently cannot match; learn-on-steer will still catch this image on its next flow.
			fmt.Printf("steer_capture: process-notify gave a DOS-form path for an exited process (%s); skipping the exact push, learn-on-steer will catch it\n", baseName(nt))
			return
		}
		if !decideLaunch(procRB, sortedRules(), store, pub, pid, win32, nt) {
			return // already enforced (release at once, no push), not covered by any signature rule, or refused
		}
		fmt.Println(processCreationDecisionLine(baseName(win32), monotonicNow().Sub(received), procHoldMs))
	})

	sweep(monotonicNow()) // immediate first resolve
	t := time.NewTicker(resolveEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			sweep(monotonicNow())
		case a := <-learn:
			learned, werr := learnFromSteeredFlow(rb, sortedRules(), store, a, monotonicNow(), publish)
			if werr != nil {
				fmt.Fprintf(os.Stderr, "steer_capture: learn-on-steer: %v\n", werr)
			}
			if learned {
				fmt.Printf("steer_capture: learned a signature-verified app from a steered flow -> %s (it was missing from the kernel's exact table; every later flow bypasses)\n", baseName(a.win32))
				_ = publish()
			}
		}
	}
}

// exactAppPublisher writes the verified exact-APP_ID table to the driver. It runs on the resolver loop AND on the
// process-creation callback's goroutine; one at a time. Its guard blocks the withdrawn paths the driver has not
// confirmed dropping.
type exactAppPublisher struct {
	mu      sync.Mutex
	store   *verifiedAppStore
	table   *atomic.Pointer[[]string] // what buildWFPPolicy serialises
	write   func() (bool, error)
	guard   *withdrawnExclusionGuard
	pending bool // the last write failed or was not applied: write again even if the table did not change
}

func newExactAppPublisher(store *verifiedAppStore, table *atomic.Pointer[[]string], write func() (bool, error), blocker pathBlocker,
	inherited []string, startApplied bool) *exactAppPublisher {
	// The driver may hold whatever the capture wrote when it started; the guard starts from that, and from the
	// blocks an earlier agent left. A block that stays (the start was not confirmed) makes the next sweep write.
	var initial []string
	if p := table.Load(); p != nil {
		initial = *p
	}
	g := newWithdrawnExclusionGuard(blocker, initial, inherited, startApplied)
	return &exactAppPublisher{store: store, table: table, write: write, guard: g, pending: g.hasBlocks()}
}

// publish writes the table when it changed (or the last write did not go through). It returns an error when the
// write failed, or when a withdrawn path may still be bypassed by the driver (that path is blocked meanwhile).
func (p *exactAppPublisher) publish() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	next := p.store.list()
	prev := p.table.Load()
	if prev != nil && sameStrings(*prev, next) && !p.pending {
		// R5-4: the driver took this table, but a block it made unnecessary may have failed to lift. Only the
		// lift is tried again; the table is not written again.
		p.guard.retryLifts(next)
		return nil
	}
	p.guard.beforeWrite(next) // R4-1: a path leaving the table is blocked BEFORE the table without it is written
	p.table.Store(&next)
	applied, err := p.write()
	pending := p.guard.afterWrite(next, applied, err)
	if err != nil {
		p.pending = true
		fmt.Fprintf(os.Stderr, "wfp: re-push verified exact-app bypass: %v%s\n", err, p.guard.pendingSummary())
		return errors.Join(err, pending)
	}
	p.pending = !applied
	if !applied {
		return pending // capture closed or intentionally disarmed; resume uses the latest table
	}
	fmt.Printf("steer_capture: verified exact-app bypass updated -> %d signature-verified app path(s) enforced on the WFP backend\n", len(next))
	return pending
}

func (p *exactAppPublisher) close() { p.guard.close() }

// decideLaunch is the process-creation decision for one held process, made before it is let run. It reports
// whether the image was admitted (the table is then pushed). When it was not, and the driver may still exclude
// its path (a withdrawal not yet confirmed, in this call or earlier), the path must be blocked before the process
// runs. If the block cannot be placed, the process is still let run (R4-1 addendum: the callback holds only a
// process ID, and the driver's hold may already have run out, so "not yet running" cannot be known); that is said,
// and the sweep tries the block again.
func decideLaunch(procRB *appBypass, rules []string, store *verifiedAppStore, pub *exactAppPublisher, pid uint32, win32, nt string) bool {
	admitted, werr := admitCreatedProcess(procRB, rules, store, win32, nt, monotonicNow(), pub.publish)
	if admitted {
		_ = pub.publish() // pushes the exact-APP_ID table BEFORE the deferred release lets the process run
		return true
	}
	stale, blocked := pub.guard.guardLaunch(nt, store.list)
	switch {
	case stale && !blocked:
		fmt.Fprintf(os.Stderr, "steer_capture: ★ %s (pid %d) is NOT protected: the driver may still exclude its path from steering and the block could not be placed (withdrawal: %v); the next sweep tries the withdrawal and the block again\n", baseName(win32), pid, werr)
	case stale:
		fmt.Printf("steer_capture: %s (pid %d) runs with its new connections blocked: the driver has not yet taken the table without its exclusion\n", baseName(win32), pid)
	}
	return false
}

// newResolverPublisher makes the resolver's publisher: its blocker outlives this agent on a fail-closed endpoint
// (the driver keeps its table when the agent dies), and it starts from the blocks an earlier agent left.
func newResolverPublisher(cfg captureConfig, store *verifiedAppStore, writePolicy func() (bool, error), startApplied bool) *exactAppPublisher {
	inherited, err := pathBlocksLeftBehind()
	if err != nil {
		fmt.Fprintf(os.Stderr, "steer_capture: ★ could not read the withdrawn-exclusion blocks an earlier agent may have left (%v); any that are there stay until dsse-steer --mode recover, an administrator's stop of the service or the uninstall\n", err)
	} else if len(inherited) > 0 {
		fmt.Printf("steer_capture: an earlier agent left %d withdrawn-exclusion block(s) (%s); each lifts once the driver has taken a table without its path\n", len(inherited), baseNames(inherited))
	}
	return newExactAppPublisher(store, cfg.verifiedExactApps, writePolicy, newPathBlocker(!cfg.disarmOnAgentExit), inherited, startApplied)
}

// exactAppSweeper is the resolver's periodic sweep (every resolveEvery).
type exactAppSweeper struct {
	rb, procRB    *appBypass
	store         *verifiedAppStore
	publish       func() error
	rules         func() []string // sorted
	reverifyEvery time.Duration
	lastRules     []string
	lastReverify  time.Time
}

func (w *exactAppSweeper) sweep(now time.Time) {
	rules := w.rules()
	sigRulesActive.Store(len(rules) > 0) // gates the flow-path hook and the process-creation hold
	// Every entry, every sweep, running or not: the same file, in a place only administrators can change. One that
	// fails is withdrawn (the publish below blocks its path before the table without it is written); a running
	// process from it is judged again by the scan.
	w.store.keep(func(a verifiedApp) bool {
		ok, why := entryStands(a)
		if !ok {
			fmt.Printf("steer_capture: withdrawing the signature exclusion of %s: %s\n", a.nt, why)
		}
		return ok
	})
	if !sameStrings(rules, w.lastRules) {
		// A rule changed. RE-VERIFY rather than reset: dropping everything would also discard entries that
		// still satisfy rules which did not change — including one learned from a flow moments earlier,
		// which is exactly what happened the first time this was tested (an unrelated rule was added and
		// wiped a just-learned entry 60ms after it was pushed). Re-verification handles both directions:
		// an added rule keeps existing entries, a removed one drops whatever no longer matches.
		w.store.keep(func(a verifiedApp) bool { return verifyAgainstRules(w.rb, rules, a.win32, a.nt) })
		w.lastRules = rules
	}
	if now.Sub(w.lastReverify) >= w.reverifyEvery {
		w.rb.mu.Lock()
		w.rb.sigCache = map[string]sigResult{}
		w.rb.mu.Unlock()
		w.procRB.mu.Lock() // the process-creation matcher's cache is bounded the same way
		w.procRB.sigCache = map[string]sigResult{}
		w.procRB.mu.Unlock()
		// Bound TOCTOU: a binary swapped on disk must lose its bypass. Re-verify what is held rather than
		// dropping it — an app that merely is not running right now must KEEP its entry, because that
		// evaporation is precisely the defect this store exists to fix.
		w.store.keep(func(a verifiedApp) bool { return verifyAgainstRules(w.rb, rules, a.win32, a.nt) })
		w.lastReverify = now
	}
	if err := scanRunningIntoStore(w.rb, rules, w.store, now, w.publish); err != nil {
		fmt.Fprintf(os.Stderr, "steer_capture: sweep: %v\n", err)
	}
	_ = w.publish() // also the retry of a failed write; the guard logs what stays blocked
}

// monotonicNow is time.Now wrapped for clarity (the resolver only diffs durations, never wall-clock).
func monotonicNow() time.Time { return time.Now() }
