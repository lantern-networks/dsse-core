//go:build windows

package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// TestALiveReplacedFileCannotConnectWhileTheDriverKeepsItsExclusion runs the real resolver (process-creation
// holds, Authenticode, file stamps, the WFP block) against the real driver, in the driver's observe-only mode so
// that nothing on this PC is redirected: the driver records each connection it WOULD steer to DSSE Edge and lets
// the others go. A connection it does not record was bypassed under an exclusion.
//
//  1. A signed copy of curl is excluded with signed:, launched, and connects to TEST-NET: not recorded (excluded).
//  2. It ends, the same file is overwritten with an unsigned one, and the next table write fails (the driver
//     keeps its old table). Launched twice: each connect is refused at once, and neither is recorded, i.e. at
//     that first connection the driver still bypassed the path under the old exclusion.
//  3. The writes go through again: the block lifts, and the next launch's connection is recorded (it would be
//     steered to DSSE Edge).
//
// Opt-in: DSSE_R31_LIVETEST=1, elevated, the DSSE driver loaded, no DSSE agent running. DSSE_R31_LOG names a file
// to keep the resolver's log in.
func TestALiveReplacedFileCannotConnectWhileTheDriverKeepsItsExclusion(t *testing.T) {
	if os.Getenv("DSSE_R31_LIVETEST") != "1" {
		t.Skip("set DSSE_R31_LIVETEST=1 to run against the loaded DSSE driver")
	}
	owner, err := armPolicyOwner(true) // if this test dies, the driver drops the policy
	if err != nil {
		t.Fatalf("the DSSE driver is needed: %v", err)
	}
	defer syscall.CloseHandle(owner)
	defer removePolicy()

	logPath := os.Getenv("DSSE_R31_LOG")
	if logPath == "" {
		logPath = filepath.Join(t.TempDir(), "resolver.log")
	}
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = logFile, logFile
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()
	note := func(format string, a ...any) {
		fmt.Fprintf(logFile, "%s TEST: %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, a...))
	}

	dir := t.TempDir()
	probe := filepath.Join(dir, "dsse-r31-probe.exe")
	signed, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(probe, signed, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, ok := fileStampOf(probe); !ok {
		t.Skip("no change journal on the temp volume")
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	table := &atomic.Pointer[[]string]{}
	empty := []string{}
	table.Store(&empty)
	cfg := captureConfig{localPort: uint16(ln.Addr().(*net.TCPAddr).Port), verifiedExactApps: table, disarmOnAgentExit: true}

	var failing atomic.Bool
	var driverTable atomic.Pointer[[]string] // what the driver was last given
	write := func() (bool, error) {
		if failing.Load() {
			note("table write fails (injected before the IOCTL; the driver keeps its table)")
			return false, errors.New("injected: the table write did not reach the driver")
		}
		pol, err := buildWFPPolicy(cfg)
		if err != nil {
			return false, err
		}
		pol.ObserveOnly = 1
		h, err := openWFPDevice()
		if err != nil {
			return false, err
		}
		defer syscall.CloseHandle(h)
		var ret uint32
		if err := syscall.DeviceIoControl(h, ioctlWFPSetPolicy, (*byte)(unsafe.Pointer(&pol)), uint32(unsafe.Sizeof(pol)), nil, 0, &ret, nil); err != nil {
			return false, err
		}
		cur := append([]string(nil), *table.Load()...)
		driverTable.Store(&cur)
		note("table written to the driver: %v", cur)
		return true, nil
	}
	if _, err := write(); err != nil {
		t.Fatal(err)
	}
	drainObservations() // start from an empty record

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		runExactAppResolver(stop, cfg, func() []string { return signatureRules([]string{"signed:dsse-r31-probe.exe"}) },
			2*time.Second, time.Hour, true, write)
	}()
	defer func() { close(stop); <-done }()
	time.Sleep(3 * time.Second) // the first sweep and the process-notify watcher

	type result struct {
		pid      int
		exit     int
		took     time.Duration
		recorded bool
		bypassed uint32
	}
	launch := func(label string) result {
		before := bypassCount(t)
		start := time.Now()
		cmd := exec.Command(probe, "-sS", "--connect-timeout", "4", "http://192.0.2.1:9/")
		_ = cmd.Start()
		err := cmd.Wait()
		r := result{pid: cmd.Process.Pid, took: time.Since(start), bypassed: bypassCount(t) - before}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			r.exit = ee.ExitCode()
		}
		for _, o := range drainObservations() {
			if int(o.ProcessId) == r.pid && o.RemotePort == 9 {
				r.recorded = true
			}
		}
		held := false
		if d := driverTable.Load(); d != nil {
			for _, p := range *d {
				if strings.EqualFold(baseName(p), "dsse-r31-probe.exe") {
					held = true
				}
			}
		}
		note("%s: pid %d curl exit %d after %v; recorded by the driver as would-be-steered: %v; driver bypass count +%d; driver's table holds the probe: %v",
			label, r.pid, r.exit, r.took.Round(time.Millisecond), r.recorded, r.bypassed, held)
		return r
	}

	// 1. The signed file: excluded.
	r1 := launch("signed launch")
	if r1.exit != 28 || r1.recorded {
		t.Fatalf("the signed probe: exit %d, recorded %v; want 28 (left directly) and not recorded (excluded)", r1.exit, r1.recorded)
	}

	// 2. Replaced with an unsigned file; the writes fail.
	unsigned := append([]byte(nil), signed...)
	unsigned[0x1000] ^= 0xff
	if err := os.WriteFile(probe, unsigned, 0o755); err != nil {
		t.Fatal(err)
	}
	failing.Store(true)
	note("the probe was overwritten with an unsigned file; table writes now fail")
	for i := 1; i <= 2; i++ {
		r := launch(fmt.Sprintf("unsigned launch %d (writes failing)", i))
		if r.exit != 7 || r.took > 2*time.Second {
			t.Fatalf("unsigned launch %d: exit %d after %v; want 7 (refused) at once", i, r.exit, r.took)
		}
		if r.recorded {
			t.Fatalf("unsigned launch %d was recorded as would-be-steered: the driver no longer held the exclusion, so this does not show the case", i)
		}
	}

	// 3. The writes go through again.
	failing.Store(false)
	note("table writes go through again")
	deadline := time.Now().Add(15 * time.Second)
	for !logHas(logPath, "lifted the block on") {
		if time.Now().After(deadline) {
			t.Fatal("the block was not lifted after the writes went through")
		}
		time.Sleep(200 * time.Millisecond)
	}
	r4 := launch("unsigned launch after the retry")
	if r4.exit != 28 || !r4.recorded {
		t.Fatalf("after the retry: exit %d, recorded %v; want it recorded as steered to DSSE Edge", r4.exit, r4.recorded)
	}
	os.Stdout, os.Stderr = stdout, stderr
	t.Logf("resolver log: %s", logPath)
}

func logHas(path, s string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.Contains(sc.Text(), s) {
			return true
		}
	}
	return false
}

// wfpObservation mirrors DSSE_OBSERVATION.
type wfpObservation struct {
	Family     uint32
	ProcessId  uint32
	RemoteAddr [16]byte
	RemotePort uint16
	_          uint16
}

var ioctlWFPGetObservations = wfpCtlCode(0x803)

func drainObservations() []wfpObservation {
	h, err := openWFPDevice()
	if err != nil {
		return nil
	}
	defer syscall.CloseHandle(h)
	rec := int(unsafe.Sizeof(wfpObservation{}))
	buf := make([]byte, 4+256*rec)
	var ret uint32
	if err := syscall.DeviceIoControl(h, ioctlWFPGetObservations, nil, 0, &buf[0], uint32(len(buf)), &ret, nil); err != nil || ret < 4 {
		return nil
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	var out []wfpObservation
	for i := 0; i < int(n) && 4+(i+1)*rec <= len(buf); i++ {
		out = append(out, *(*wfpObservation)(unsafe.Pointer(&buf[4+i*rec])))
	}
	return out
}

// bypassCount is the driver's BypassAppOrDest counter (DSSE_STATS, the seventh field).
func bypassCount(t *testing.T) uint32 {
	h, err := openWFPDevice()
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint32, 64)
	var ret uint32
	if err := syscall.DeviceIoControl(h, ioctlWFPGetStats, nil, 0, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*4), &ret, nil); err != nil {
		t.Fatal(err)
	}
	return buf[6]
}
