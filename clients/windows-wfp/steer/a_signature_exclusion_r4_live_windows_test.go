//go:build windows

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/lantern-networks/dsse-core/clients/windows-wfp/failclosedhold"
)

// R4-1 live tests (12-19), against the real driver in its observe-only mode (nothing on this PC is redirected:
// the driver records each connection it WOULD steer to DSSE Edge and lets every connection go). A connection the
// driver does not record, while its bypass counter rises, went out under an exclusion.
//
// The agent is a child test process (TestHelperR41Agent) running the real resolver with the real place check,
// the real Authenticode check and the real WFP blocks, fail-closed: the driver keeps the agent's table when the
// agent dies, and the blocks outlive it. The parent drives it through files in its folder: rules.txt (the
// signature rules), fail (table writes fail before the IOCTL while it exists), stop (end cleanly).
//
// Opt-in: DSSE_R41_LIVETEST=1, elevated, the DSSE driver loaded, no DSSE agent running. DSSE_R41_EVIDENCE names a
// folder to keep the logs in. Live test 4 talks to tcpbin.com:4242 (a public TCP echo service).

func r41Live(t *testing.T) string {
	t.Helper()
	if os.Getenv("DSSE_R41_LIVETEST") != "1" {
		t.Skip("set DSSE_R41_LIVETEST=1 to run against the loaded DSSE driver")
	}
	needElevated(t)
	ev := os.Getenv("DSSE_R41_EVIDENCE")
	if ev == "" {
		ev = t.TempDir()
	}
	d := filepath.Join(ev, strings.ReplaceAll(t.Name(), "/", "_"))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if paths, err := failclosedhold.ReleaseAppBlocks(); err != nil || len(paths) > 0 {
			t.Logf("cleanup: lifted blocks %v (%v)", paths, err)
		}
		removePolicy()
	})
	return d
}

func evNote(dir, format string, a ...any) {
	f, err := os.OpenFile(filepath.Join(dir, "test.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, a...))
}

func rnd() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// copyCurl copies System32\curl.exe (signed by Microsoft) to path.
func copyCurl(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return b
}

func icaclsOut(p string) string {
	out, _ := exec.Command("icacls", p).CombinedOutput()
	return string(out)
}

// liveAgent is the child agent.
type liveAgent struct {
	dir string
	cmd *exec.Cmd
}

func writeRules(dir string, rules ...string) {
	_ = os.WriteFile(filepath.Join(dir, "rules.txt"), []byte(strings.Join(rules, "\n")), 0o644)
}

func setFlag(dir, name string, on bool) {
	p := filepath.Join(dir, name)
	if on {
		_ = os.WriteFile(p, nil, 0o644)
	} else {
		_ = os.Remove(p)
	}
}

func startAgent(t *testing.T, dir string) *liveAgent {
	t.Helper()
	setFlag(dir, "stop", false)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperR41Agent$", "-test.timeout=30m")
	cmd.Env = append(os.Environ(), "DSSE_R41_AGENT_DIR="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	a := &liveAgent{dir: dir, cmd: cmd}
	// Whatever happens to the test, the agent does not outlive it (one that did kept writing tables and broke
	// the next run).
	t.Cleanup(func() {
		if a.cmd.ProcessState == nil {
			setFlag(dir, "stop", true)
			done := make(chan struct{})
			go func() { _ = a.cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				_ = a.cmd.Process.Kill()
			}
		}
	})
	a.waitLog(t, fmt.Sprintf("agent %d resolving", cmd.Process.Pid), 20*time.Second)
	return a
}

// waitLog waits for a line containing s in the agent's log written after the agent started.
func (a *liveAgent) waitLog(t *testing.T, s string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if a.logCount(s) > 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("the agent did not log %q within %v (log: %s)", s, d, filepath.Join(a.dir, "agent.log"))
}

func (a *liveAgent) logCount(s string) int {
	f, err := os.Open(filepath.Join(a.dir, "agent.log"))
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if strings.Contains(sc.Text(), s) {
			n++
		}
	}
	return n
}

// waitNew waits for one more line containing s than there were.
func (a *liveAgent) waitNew(t *testing.T, s string, before int, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if a.logCount(s) > before {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("no new %q within %v", s, d)
}

func (a *liveAgent) stop(t *testing.T) {
	t.Helper()
	setFlag(a.dir, "stop", true)
	done := make(chan error, 1)
	go func() { done <- a.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		_ = a.cmd.Process.Kill()
		t.Fatal("the agent did not stop")
	}
}

// kill ends the agent as a crash would: TerminateProcess, no clean-up of any kind.
func (a *liveAgent) kill(t *testing.T) {
	t.Helper()
	if err := a.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = a.cmd.Wait()
}

// TestHelperR41Agent is not a test: it is the agent the live tests run as a child process.
func TestHelperR41Agent(t *testing.T) {
	dir := os.Getenv("DSSE_R41_AGENT_DIR")
	if dir == "" {
		t.Skip("run by the R4-1 live tests as a child process")
	}
	exclusionLocationOf = realExclusionLocation
	logf, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = logf, logf
	note := func(format string, a ...any) {
		fmt.Fprintf(logf, "%s AGENT: %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, a...))
	}
	owner, err := armPolicyOwner(false) // fail-closed: the driver keeps the policy if this process dies
	if err != nil {
		note("the DSSE driver is needed: %v", err)
		os.Exit(2)
	}
	defer syscall.CloseHandle(owner)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	table := &atomic.Pointer[[]string]{}
	empty := []string{}
	table.Store(&empty)
	cfg := captureConfig{localPort: uint16(ln.Addr().(*net.TCPAddr).Port), verifiedExactApps: table, disarmOnAgentExit: false}
	exists := func(n string) bool { _, err := os.Stat(filepath.Join(dir, n)); return err == nil }
	write := func() (bool, error) {
		if exists("fail") {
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
		note("table written to the driver: %v", *table.Load())
		return true, nil
	}
	// As newWFPCapture: the capture's first write, then the resolver, told whether that write was taken.
	applied, werr := write()
	note("agent %d first write: applied=%v err=%v", os.Getpid(), applied, werr)
	rules := func() []string {
		b, _ := os.ReadFile(filepath.Join(dir, "rules.txt"))
		var out []string
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				out = append(out, l)
			}
		}
		return signatureRules(out)
	}
	stop := make(chan struct{})
	go func() {
		for !exists("stop") {
			time.Sleep(200 * time.Millisecond)
		}
		close(stop)
	}()
	note("agent %d resolving", os.Getpid())
	runExactAppResolver(stop, cfg, rules, 2*time.Second, time.Hour, applied && werr == nil, write)
	note("agent %d stopped", os.Getpid())
	os.Exit(0)
}

type liveLaunch struct {
	exit     int
	took     time.Duration
	recorded bool
	bypassed uint32
}

// launchTo runs the probe against TEST-NET (never answers): exit 7 = refused at once, 28 = it left and timed out.
func launchTo(t *testing.T, dir, label, probe string) liveLaunch {
	t.Helper()
	before := bypassCount(t)
	drainObservations()
	start := time.Now()
	cmd := exec.Command(probe, "-sS", "--connect-timeout", "4", "http://192.0.2.1:9/")
	_ = cmd.Start()
	err := cmd.Wait()
	r := liveLaunch{took: time.Since(start), bypassed: bypassCount(t) - before}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		r.exit = ee.ExitCode()
	}
	for _, o := range drainObservations() {
		if int(o.ProcessId) == cmd.Process.Pid && o.RemotePort == 9 {
			r.recorded = true
		}
	}
	evNote(dir, "%s: %s pid %d curl exit %d after %v; recorded by the driver as would-be-steered: %v; driver bypass count +%d",
		label, probe, cmd.Process.Pid, r.exit, r.took.Round(time.Millisecond), r.recorded, r.bypassed)
	return r
}

// installerLike leaves a folder under Program Files as an installer running as SYSTEM does: owned by
// Administrators, permissions inherited. A folder a person makes, even elevated, is theirs (see the place tests).
func installerLike(t *testing.T, dir string) {
	t.Helper()
	for _, args := range [][]string{{dir, "/setowner", "*S-1-5-32-544", "/T", "/C"}, {dir, "/reset", "/T", "/C"}} {
		if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
			t.Fatalf("icacls %v: %v %s", args, err, out)
		}
	}
}

func pfLiveDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(os.Getenv("ProgramFiles"), "dsse-r41-live-"+rnd())
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// Live test 1: a signed program in the user's folder is not excluded; the same file copied by an administrator
// into a new folder under Program Files is, once that folder is as an installer leaves it.
func TestLive1AUserFolderIsNotExcludedAndProgramFilesIs(t *testing.T) {
	ev := r41Live(t)
	agentDir := filepath.Join(ev, "agent")
	_ = os.MkdirAll(agentDir, 0o755)
	writeRules(agentDir, "signed:dsse-r41-probe.exe")
	a := startAgent(t, agentDir)
	defer a.stop(t)

	user := filepath.Join(os.Getenv("LOCALAPPDATA"), "dsse-r41-live-"+rnd(), "dsse-r41-probe.exe")
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(user)) })
	copyCurl(t, user)
	pfDir := pfLiveDir(t)
	pf := filepath.Join(pfDir, "dsse-r41-probe.exe")
	copyCurl(t, pf) // copied, not moved: a move would carry the user folder's permissions along

	for _, p := range []string{`C:\`, os.Getenv("ProgramFiles"), filepath.Dir(user), user, pfDir, pf} {
		evNote(ev, "icacls %s\n%s", p, icaclsOut(p))
	}
	launchTo(t, ev, "user folder (first launch)", user)
	r := launchTo(t, ev, "user folder", user)
	if r.recorded != true || r.exit != 28 {
		t.Fatalf("the user-folder copy: %+v, want recorded (steered to DSSE Edge), not excluded", r)
	}
	// As copied by this administrator: the folder is owned by, and grants full control to, the person's own account.
	r = launchTo(t, ev, "Program Files, as the administrator copied it", pf)
	if r.recorded != true {
		t.Fatalf("the copy the person owns: %+v, want recorded (the person's account can change it)", r)
	}
	installerLike(t, pfDir)
	evNote(ev, "after installerLike: icacls %s\n%s\nicacls %s\n%s", pfDir, icaclsOut(pfDir), pf, icaclsOut(pf))
	r = launchTo(t, ev, "Program Files, as an installer leaves it", pf)
	if r.recorded || r.exit != 28 || r.bypassed == 0 {
		t.Fatalf("the Program Files copy: %+v, want excluded (not recorded, bypass count up)", r)
	}
	evNote(ev, "agent log: %s", filepath.Join(agentDir, "agent.log"))
}

// rowsFor counts the IPv4 and IPv6 block rows in place for nt.
func rowsFor(t *testing.T, nt string) (v4, v6 int) {
	t.Helper()
	rows, err := failclosedhold.AppBlockRowsInPlace()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if strings.EqualFold(r.Path, nt) {
			switch r.Layer {
			case failclosedhold.LayerALEAuthConnectV4:
				v4++
			case failclosedhold.LayerALEAuthConnectV6:
				v6++
			}
		}
	}
	return v4, v6
}

// Live test 3 (addendum order): fail-closed, the agent dies with a withdrawal unconfirmed.
func TestLive3ABlockOutlivesACrashedAgentAndTheNextLiftsIt(t *testing.T) {
	ev := r41Live(t)
	agentDir := filepath.Join(ev, "agent")
	_ = os.MkdirAll(agentDir, 0o755)
	pfDir := pfLiveDir(t)
	probe := filepath.Join(pfDir, "dsse-r41-probe.exe")
	signed := copyCurl(t, probe)
	installerLike(t, pfDir)
	nt := ntOf(t, probe)
	writeRules(agentDir, "signed:dsse-r41-probe.exe")

	// 1. Excluded and launched; it ends.
	usn := func(when string) {
		out, _ := exec.Command("fsutil", "usn", "readdata", probe).CombinedOutput()
		evNote(ev, "fsutil usn readdata (%s):\n%s", when, out)
	}
	usn("before the agent starts")
	a := startAgent(t, agentDir)
	defer usn("at the end")
	launchTo(t, ev, "1. signed launch (its first: the decision may come after the driver's hold ran out)", probe)
	a.waitLog(t, "table written to the driver: ["+nt+"]", 10*time.Second)
	r := launchTo(t, ev, "1. signed launch, in the table", probe)
	usn("after the launches")
	if r.recorded || r.exit != 28 || r.bypassed == 0 {
		t.Fatalf("1: %+v, want excluded", r)
	}

	// 2. Writes fail first; then the file is overwritten with an unsigned one.
	setFlag(agentDir, "fail", true)
	unsigned := append([]byte(nil), signed...)
	unsigned[0x1000] ^= 0xff
	if err := os.WriteFile(probe, unsigned, 0o755); err != nil {
		t.Fatal(err)
	}
	evNote(ev, "2. writes now fail; %s overwritten with an unsigned file", probe)

	// 3. The next sweep: the block before the write, the write fails, the driver keeps the old table.
	a.waitLog(t, "★ blocking new connections from "+nt, 10*time.Second)
	a.waitLog(t, "table write fails", 10*time.Second)
	v4, v6 := rowsFor(t, nt)
	evNote(ev, "3. block rows for %s: IPv4 %d, IPv6 %d; the agent's last accepted table held it (log), every write since failed", nt, v4, v6)
	if v4 != 1 || v6 != 1 {
		t.Fatalf("3: rows IPv4 %d IPv6 %d, want 1 and 1", v4, v6)
	}

	// 4. The agent dies.
	a.kill(t)
	evNote(ev, "4. the agent (pid %d) was killed", a.cmd.Process.Pid)
	if v4, v6 := rowsFor(t, nt); v4 != 1 || v6 != 1 {
		t.Fatalf("4: after the kill the rows are IPv4 %d IPv6 %d", v4, v6)
	}

	// 5. With no agent running, the overwritten file is launched.
	r = launchTo(t, ev, "5. unsigned launch, no agent", probe)
	if r.exit != 7 || r.took > 2*time.Second || r.recorded {
		t.Fatalf("5: %+v, want refused at once (exit 7), not recorded", r)
	}
	if r.bypassed == 0 {
		t.Fatalf("5: the driver did not bypass it, so it no longer held the old exclusion: this run does not show the case")
	}

	// 6. A new agent, writes working, the rules unchanged: its first write lifts the block.
	setFlag(agentDir, "fail", false)
	b := startAgent(t, agentDir)
	defer b.stop(t)
	b.waitLog(t, "lifted the block an earlier agent left on "+nt, 10*time.Second)
	if v4, v6 := rowsFor(t, nt); v4+v6 != 0 {
		t.Fatalf("6: rows left after the lift: IPv4 %d IPv6 %d", v4, v6)
	}
	r = launchTo(t, ev, "6. unsigned launch after the restart", probe)
	if !r.recorded || r.exit != 28 {
		t.Fatalf("6: %+v, want recorded as would-be-steered", r)
	}
}

// The app of live test 4 is a copy of Windows PowerShell (signed by Microsoft): curl's telnet mode cannot hold a
// two-way exchange on Windows (it reads its input to the end first).

// echoScript holds one TCP connection to tcpbin's echo service and sends a line every second until the stop file
// exists. It prints "OK n" for each echo that came back on that same connection, and "LOST ..." if it ends.
const echoScript = `$ErrorActionPreference='Stop'; try { $c=New-Object Net.Sockets.TcpClient; $c.Connect('tcpbin.com',4242); ` +
	`$s=$c.GetStream(); $s.ReadTimeout=8000; $w=New-Object IO.StreamWriter($s); $w.AutoFlush=$true; $r=New-Object IO.StreamReader($s); ` +
	`"CONNECTED " + $c.Client.LocalEndPoint + " -> " + $c.Client.RemoteEndPoint; $i=0; ` +
	`while (-not (Test-Path $env:R41_STOP)) { $i++; $w.WriteLine("dsse-r41-$i"); $l=$r.ReadLine(); if ($l -ne "dsse-r41-$i") { "LOST got '$l'"; exit 1 }; "OK $i"; Start-Sleep -Milliseconds 1000 } ` +
	`"STOPPED"; $c.Close() } catch { "LOST " + $_.Exception.Message; exit 1 }`

// connectScript makes one new connection to TEST-NET (never answers): exit 7 refused, 28 timed out (it left).
const connectScript = `try { $c=New-Object Net.Sockets.TcpClient; $a=$c.BeginConnect('192.0.2.1',9,$null,$null); ` +
	`if (-not $a.AsyncWaitHandle.WaitOne(4000)) { 'TIMEOUT'; exit 28 }; $c.EndConnect($a); 'CONNECTED'; exit 0 } ` +
	`catch { 'REFUSED ' + $_.Exception.InnerException.SocketErrorCode; exit 7 }`

type echoConn struct {
	cmd  *exec.Cmd
	stop string
	mu   sync.Mutex
	oks  int
	lost string
	done chan struct{}
}

func openEcho(t *testing.T, ev, app, name string) *echoConn {
	t.Helper()
	c := &echoConn{stop: filepath.Join(ev, name+".stop"), done: make(chan struct{})}
	_ = os.Remove(c.stop)
	c.cmd = exec.Command(app, "-NoProfile", "-NonInteractive", "-Command", echoScript)
	c.cmd.Env = append(os.Environ(), "R41_STOP="+c.stop)
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(c.done)
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			evNote(ev, "%s (pid %d): %s", name, c.cmd.Process.Pid, l)
			c.mu.Lock()
			switch {
			case strings.HasPrefix(l, "OK "):
				c.oks++
			case strings.HasPrefix(l, "LOST"):
				c.lost = l
			}
			c.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = os.WriteFile(c.stop, nil, 0o644)
		select {
		case <-c.done:
		case <-time.After(10 * time.Second):
			_ = c.cmd.Process.Kill()
		}
		_ = c.cmd.Wait()
	})
	return c
}

// state is the echoes so far and whether the connection was lost.
func (c *echoConn) state() (int, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.oks, c.lost
}

// carriesOn watches for d: the echoes must keep coming on the same connection.
func (c *echoConn) carriesOn(d time.Duration) (gained int, lost string) {
	before, _ := c.state()
	time.Sleep(d)
	after, lost := c.state()
	return after - before, lost
}

// newConnection makes one new connection from app; it is refused at once by a block, or it leaves (and times out).
func newConnection(t *testing.T, ev, label, app string) liveLaunch {
	t.Helper()
	before := bypassCount(t)
	drainObservations()
	start := time.Now()
	cmd := exec.Command(app, "-NoProfile", "-NonInteractive", "-Command", connectScript)
	out, err := cmd.Output()
	r := liveLaunch{took: time.Since(start), bypassed: bypassCount(t) - before}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		r.exit = ee.ExitCode()
	}
	for _, o := range drainObservations() {
		if int(o.ProcessId) == cmd.Process.Pid && o.RemotePort == 9 {
			r.recorded = true
		}
	}
	evNote(ev, "%s: pid %d said %q, exit %d after %v; recorded by the driver as would-be-steered: %v; driver bypass count +%d",
		label, cmd.Process.Pid, strings.TrimSpace(string(out)), r.exit, r.took.Round(time.Millisecond), r.recorded, r.bypassed)
	return r
}

// Live test 4 (addendum): fail-closed, an open connection carries on while its app is blocked and after; only new
// connections are refused. Then the same with writes that succeed (the short block during the write).
func TestLive4AnOpenConnectionCarriesOn(t *testing.T) {
	ev := r41Live(t)
	agentDir := filepath.Join(ev, "agent")
	_ = os.MkdirAll(agentDir, 0o755)
	pfDir := pfLiveDir(t)
	app := filepath.Join(pfDir, "dsse-r41-conn.exe")
	b, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(app, b, 0o755); err != nil {
		t.Fatal(err)
	}
	installerLike(t, pfDir)
	nt := ntOf(t, app)
	rule := "signed:dsse-r41-conn.exe"
	writeRules(agentDir, rule)
	a := startAgent(t, agentDir)
	defer a.stop(t)

	// 1. Excluded (the first launch may be decided after the driver's hold ran out; the second is in the table).
	newConnection(t, ev, "1. first launch", app)
	a.waitLog(t, "table written to the driver: ["+nt+"]", 15*time.Second)
	if r := newConnection(t, ev, "1. a launch in the table", app); r.recorded || r.bypassed == 0 {
		t.Fatalf("1: %+v, want excluded", r)
	}

	// 2. One connection to the outside, talking every second.
	c1 := openEcho(t, ev, app, "connection-1")
	if n, lost := c1.carriesOn(4 * time.Second); n < 2 || lost != "" {
		t.Fatalf("2: connection 1 is not talking (%d echoes, %q)", n, lost)
	}

	// 3. Writes fail, then the exclusion is taken out of the rules: the block goes in.
	setFlag(agentDir, "fail", true)
	writeRules(agentDir)
	a.waitLog(t, "★ blocking new connections from "+nt, 15*time.Second)
	v4, v6 := rowsFor(t, nt)
	evNote(ev, "3. the rule was removed with writes failing: block rows IPv4 %d IPv6 %d", v4, v6)
	if v4 != 1 || v6 != 1 {
		t.Fatalf("3: rows %d %d", v4, v6)
	}

	// 4. While blocked: connection 1 carries on; a new connection from the app is refused.
	n, lost := c1.carriesOn(10 * time.Second)
	evNote(ev, "4. during the block, connection 1: %d more echoes, lost=%q", n, lost)
	if n < 7 || lost != "" {
		t.Fatalf("4: the open connection did not carry on during the block (%d echoes, %q)", n, lost)
	}
	if r := newConnection(t, ev, "4. a new connection from the same app during the block", app); r.exit != 7 || r.took > 3*time.Second {
		t.Fatalf("4: the new connection: %+v, want refused at once", r)
	}

	// 5. Writes go through: the block lifts; connection 1 carries on; a new connection would be steered.
	lifted := a.logCount("lifted the block on " + nt)
	setFlag(agentDir, "fail", false)
	a.waitNew(t, "lifted the block on "+nt, lifted, 15*time.Second)
	n, lost = c1.carriesOn(5 * time.Second)
	evNote(ev, "5. after the lift, connection 1: %d more echoes, lost=%q", n, lost)
	if n < 3 || lost != "" {
		t.Fatalf("5: the open connection did not carry on after the lift (%d, %q)", n, lost)
	}
	if r := newConnection(t, ev, "5. a new connection after the lift", app); !r.recorded || r.exit != 28 {
		t.Fatalf("5: %+v, want recorded as would-be-steered", r)
	}

	// 6. Writes working: the exclusion back, a second connection, the exclusion out again (block, write, lift).
	writes := a.logCount("table written to the driver: [" + nt + "]")
	writeRules(agentDir, rule)
	c2 := openEcho(t, ev, app, "connection-2")
	a.waitNew(t, "table written to the driver: ["+nt+"]", writes, 15*time.Second)
	if n, lost := c2.carriesOn(3 * time.Second); n < 1 || lost != "" {
		t.Fatalf("6: connection 2 is not talking (%d, %q)", n, lost)
	}
	evNote(ev, "6. the exclusion is back (the scan admitted the running app) and connection 2 is talking")
	blocks := a.logCount("★ blocking new connections from " + nt)
	lifted = a.logCount("lifted the block on " + nt)
	writeRules(agentDir)
	a.waitNew(t, "★ blocking new connections from "+nt, blocks, 15*time.Second)
	a.waitNew(t, "lifted the block on "+nt, lifted, 15*time.Second)
	n2, lost2 := c2.carriesOn(5 * time.Second)
	n1, lost1 := c1.carriesOn(1 * time.Second)
	evNote(ev, "6. the exclusion out with writes working: connection 2 %d more echoes (lost=%q), connection 1 %d more (lost=%q)", n2, lost2, n1, lost1)
	if n2 < 3 || lost2 != "" || lost1 != "" {
		t.Fatalf("6: an open connection did not carry on across the short block (c2 %d %q, c1 %q)", n2, lost2, lost1)
	}
}
