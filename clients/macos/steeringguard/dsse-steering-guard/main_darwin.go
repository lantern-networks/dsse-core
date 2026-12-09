//go:build darwin

// Command dsse-steering-guard (macOS) — keeps a Mac that fails closed closed while its network extension is
// gone. See package steeringguard for why it exists and what it decides.
//
//	dsse-steering-guard --serve     run (what the LaunchDaemon invokes)
//	dsse-steering-guard --status    whether the rules are in place, and how many unexpected stops it has seen
//	dsse-steering-guard --release   take the rules out and give back the filter's reference (the uninstaller)
//	dsse-steering-guard --version
//
// It runs as root because the packet filter answers only root. Its only input is the extension's connection,
// on a socket in a directory only root can enter; a connection that is not root's is closed unread.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lantern-networks/dsse-core/clients/macos/steeringguard"
	"github.com/lantern-networks/dsse-core/durablefile"
	"golang.org/x/sys/unix"
)

var (
	buildVersion = "0.0.0-dev"
	buildCommit  = "unknown"
)

const (
	pfctl = "/sbin/pfctl"
	// approvalDirectory is where `dsse-steering off` and `dsse-uninstall` leave root's approval while they run
	// (DsseAdministratorApproval in the agent).
	approvalDirectory = "/Library/Application Support/Dsse/admin-approval"
	approvalLifetime  = 120 * time.Second
)

func main() {
	serve := flag.Bool("serve", false, "run (the LaunchDaemon entry point)")
	agentLabel := flag.String("agent-label", "", "the agent app's login item, kept in every signed-in session (empty: not kept)")
	status := flag.Bool("status", false, "say whether the rules are in place")
	release := flag.Bool("release", false, "take the rules out and give back the packet filter's reference")
	version := flag.Bool("version", false, "print the build")
	clearHold := flag.Bool("clear-upgrade-hold", false, "forget an upgrade's hold and leave the rules as they are (the package's preinstall, when the upgrade does not go ahead on a Mac that was closed before it)")
	holdFor := flag.String("hold-for-upgrade", "", "close this Mac now and hold it closed until an extension of this version carries its traffic (the package's preinstall)")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.LUTC)
	log.SetPrefix("dsse-steering-guard: ")

	switch {
	case *version:
		fmt.Println(versionLine())
	case *status:
		os.Exit(printStatus())
	case *release:
		if err := newFilter(nil).releaseNow(); err != nil {
			fmt.Fprintf(os.Stderr, "dsse-steering-guard: %v\n", err)
			os.Exit(1)
		}
		// The product is leaving: an upgrade it was holding for will not come.
		if err := (upgradeHold{path: steeringguard.UpgradeHoldPath}).Clear(); err != nil {
			fmt.Fprintf(os.Stderr, "dsse-steering-guard: could not clear the upgrade's hold: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("dsse-steering-guard: the rules are out")
	case *clearHold:
		if err := (upgradeHold{path: steeringguard.UpgradeHoldPath}).Clear(); err != nil {
			fmt.Fprintf(os.Stderr, "dsse-steering-guard: could not clear the upgrade's hold: %v\n", err)
			os.Exit(1)
		}
	case *holdFor != "":
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "dsse-steering-guard: runs as root: the packet filter answers only root")
			os.Exit(1)
		}
		if err := holdForUpgrade(newFilter(nil), upgradeHold{path: steeringguard.UpgradeHoldPath}, *holdFor); err != nil {
			fmt.Fprintf(os.Stderr, "dsse-steering-guard: this Mac is NOT held closed for the upgrade: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("dsse-steering-guard: closed, and held until version %s carries this Mac's traffic\n", *holdFor)
	case *serve:
		if os.Geteuid() != 0 {
			log.Fatal("runs as root: the packet filter answers only root")
		}
		run(*agentLabel)
	default:
		flag.Usage()
		os.Exit(2)
	}
}

// holdForUpgrade closes this Mac and writes down the version an upgrade installs, in one run that then ends: the
// rules and the hold stay, and the guard the package starts adopts both (steeringguard.New) and keeps the Mac
// closed until an extension of that version carries its traffic.
//
// ★★★ THE PACKAGE ASKED THE GUARD ALREADY INSTALLED TO DO THIS, AND WENT ON WHATEVER IT ANSWERED (2026-12-07,
// review). The published 0.5.0 has no guard, an early candidate's guard does not read the request, and a guard
// that could not close or could not write the hold said so only to its own log. In each case the extension was
// replaced with nothing holding the Mac, and a Mac that fails closed let new connections out uninspected while
// it was (measured before the guard existed: two, in under a second). So the package carries this guard and
// runs it itself, before it stops anything, and does not begin replacing the extension unless this returns nil.
//
// It returns nil only when the rules are in the packet filter and the hold reads back as written. The rules
// send what they refuse to the loopback interface and no further (no refusal ports: nothing of this run stays
// to hold them), which is what a guard leaves behind when it stops.
func holdForUpgrade(f *filter, hold upgradeHold, version string) error {
	version = strings.TrimSpace(version)
	if version == "" {
		return errors.New("no version to hold for")
	}
	// The hold first: rules without it are opened by the extension about to be replaced, which still says it steers.
	if err := hold.Save(version); err != nil {
		return fmt.Errorf("the hold could not be written: %w", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// What this run changes is put back when it fails: the hold, the rules it loaded, and the reference that
	// keeps the packet filter on IF THIS RUN TOOK IT. A reference an earlier guard holds is that guard's to give
	// back; one taken here and left behind keeps a packet filter that was off switched on, with whatever other
	// rules the Mac has, after an upgrade that did not happen.
	_, statErr := os.Stat(f.token)
	heldTheFilterBefore := statErr == nil
	wasClosed, _ := f.Closed()
	loaded := false
	fail := func(err error) error {
		if cerr := hold.Clear(); cerr != nil {
			log.Printf("the hold could not be cleared after failing to close (%v)", cerr)
		}
		if loaded && !wasClosed {
			if terr := f.takeTheRulesOut(); terr != nil {
				log.Printf("the rules this run loaded could not be taken out again (%v)", terr)
			}
		}
		if !heldTheFilterBefore {
			if raw, rerr := os.ReadFile(f.token); rerr == nil {
				if gerr := f.giveBack(strings.TrimSpace(string(raw))); gerr != nil {
					log.Printf("the packet filter's reference this run took could not be given back (%v)", gerr)
				}
			}
		}
		return err
	}
	if held, err := hold.Load(); err != nil || held != version {
		return fail(fmt.Errorf("the hold does not read back as written (%q, %v)", held, err))
	}
	// ★ THE RULES HAVE TO BE CONSULTED, FOR WHAT LEAVES THIS MAC — ASKED BEFORE ANYTHING IS LOADED (2026-12-07, sixth
	// and seventh reviews). The running guard can only say when the main ruleset does not read its anchor. Here
	// it is a refusal: until now the extension was carrying this Mac's traffic, the upgrade is what takes that
	// away for a moment, and it must not begin on rules nothing reads. Only the main ruleset this guard can
	// vouch for is accepted (MainRulesetSendsEveryPacketToTheAnchor).
	main, err := pfShow("-s", "rules")
	if err != nil || !steeringguard.MainRulesetSendsEveryPacketToTheAnchor(main) {
		return fail(fmt.Errorf("the packet filter's main ruleset is not one the guard can vouch for (%v): its first rule must be "+
			"`anchor \"com.apple/*\" all`, as in the /etc/pf.conf macOS ships. A ruleset that calls that anchor only "+
			"for some packets, or after other rules, may let connections past the guard's rules, so the upgrade "+
			"does not begin on it. Restore that line as the first rule in /etc/pf.conf, load it "+
			"(sudo pfctl -f /etc/pf.conf), and run the upgrade again", err))
	}
	// And on every interface this Mac sends on: one the packet filter is told to skip is evaluated by nothing.
	interfaces, err := pfShow("-s", "Interfaces", "-v")
	if err != nil {
		return fail(fmt.Errorf("the interfaces the packet filter skips could not be read: %w", err))
	}
	if skipped := steeringguard.InterfacesThePacketFilterSkips(interfaces); len(skipped) > 0 {
		return fail(fmt.Errorf("the packet filter is set to skip %s (`set skip on` in /etc/pf.conf): what leaves this Mac on "+
			"an interface it skips is not evaluated by any rule, the guard's included, so the upgrade does not begin. "+
			"Remove the interface from `set skip on` (the loopback may stay), load the file (sudo pfctl -f /etc/pf.conf), "+
			"and run the upgrade again", strings.Join(skipped, ", ")))
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		addrs = nil
	}
	if err := f.load(steeringguard.Rules(steeringguard.LocalAddresses(addrs), steeringguard.RefusalPorts{})); err != nil {
		return fail(fmt.Errorf("the rules could not be loaded: %w", err))
	}
	loaded = true
	if err := f.holdTheFilterOn(); err != nil {
		return fail(fmt.Errorf("the packet filter could not be kept on: %w", err))
	}
	// Every rule that closes the Mac, read back from the anchor — not "some rule is there" (tenth review).
	shown, err := pfShow("-a", steeringguard.Anchor, "-s", "rules")
	if err == nil {
		err = steeringguard.AnchorRefusesNewConnections(shown)
	}
	if err != nil {
		return fail(fmt.Errorf("the rules are not in the packet filter after loading them (%v)", err))
	}
	if info, err := pfShow("-s", "info"); err != nil || !steeringguard.FilterEnabled(info) {
		return fail(fmt.Errorf("the packet filter is not on after asking for it (%v)", err))
	}
	return nil
}

// buildIdentity is the build the guard is, in the updater's form (version+source), which the package build reads back
// from both before it packages them (build_macos_ne_pkg.sh).
func buildIdentity() string { return buildVersion + "+" + buildCommit }

func versionLine() string { return "dsse-steering-guard " + buildIdentity() }

func run(agentLabel string) {
	log.Printf("%s starting", buildIdentity())
	if agentLabel != "" {
		go keepTheAgent(agentLabel, time.Now())
	}
	// The refusal ports first: rules an earlier run left are pointed at them below, and what they send must reach
	// this guard's own listeners, never another program's.
	refusers := steeringguard.NewRefusers(net.Listen, log.Printf)
	refusers.Hold()
	pf := newFilter(refusers)
	// Leaving, the guard takes its redirects out of rules it keeps in place: nothing holds its ports once it is
	// gone, and what the rules refuse goes to the loopback interface and no further until a guard holds them
	// again. launchd stops it with SIGTERM (an upgrade, an unload).
	leave := make(chan os.Signal, 1)
	signal.Notify(leave, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		s := <-leave
		pf.withdraw()
		log.Printf("stopping (%v)", s)
		os.Exit(0)
	}()
	// New adopts what an earlier run left and points it at this run's ports — before the extension can be heard.
	g := steeringguard.New(steeringguard.Options{
		PF:       pf,
		Logf:     log.Printf,
		Approval: administratorIsTurningSteeringOff,
		Stopped:  recordUnexpectedStop,
		Hold:     upgradeHold{path: steeringguard.UpgradeHoldPath},
	})
	listener, err := listen()
	if err != nil {
		pf.withdraw()
		log.Fatalf("cannot listen for the extension: %v", err)
	}
	go func() {
		for range time.Tick(time.Second) {
			g.Tick()
		}
	}()
	err = g.Serve(listener, peerIsRoot)
	pf.withdraw()
	log.Fatalf("stopped listening: %v", err)
}

// keepTheAgent puts the agent app's login item back in a signed-in session it was taken out of (see
// steeringguard/agent.go). Only an administrator stops DSSE; `launchctl bootout` in one's own session is not that.
func keepTheAgent(label string, started time.Time) {
	plist := "/Library/LaunchAgents/" + label + ".plist"
	lastFailure := map[int]string{}
	for range time.Tick(30 * time.Second) {
		if _, err := os.Stat(plist); err != nil {
			continue // being removed or replaced
		}
		out, err := exec.Command("/bin/ps", "-axo", "uid=,etime=,comm=").Output()
		if err != nil {
			continue
		}
		for _, s := range steeringguard.SignedInSessions(string(out)) {
			target := fmt.Sprintf("gui/%d/%s", s.UID, label)
			loaded := exec.Command("/bin/launchctl", "print", target).Run() == nil
			if !steeringguard.RestoresTheAgent(loaded, s.Age, time.Since(started)) {
				delete(lastFailure, s.UID)
				continue
			}
			// A person may also have disabled it in their own domain, which outlasts a logout.
			_ = exec.Command("/bin/launchctl", "enable", target).Run()
			if out, err := exec.Command("/bin/launchctl", "bootstrap", fmt.Sprintf("gui/%d", s.UID), plist).CombinedOutput(); err != nil {
				failure := fmt.Sprintf("%v: %s", err, lastLine(string(out)))
				if lastFailure[s.UID] != failure {
					log.Printf("the agent app is not loaded in session %d and could not be put back (%s)", s.UID, failure)
					lastFailure[s.UID] = failure
				}
				continue
			}
			delete(lastFailure, s.UID)
			log.Printf("put the agent app back in session %d: its login item had been taken out", s.UID)
		}
	}
}

func listen() (net.Listener, error) {
	dir := steeringguard.SocketDirectory
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || st.Uid != 0 {
		return nil, fmt.Errorf("%s is not a directory root owns", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Remove(steeringguard.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", steeringguard.SocketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(steeringguard.SocketPath, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func peerIsRoot(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Xucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil || credErr != nil || cred == nil {
		return false
	}
	return cred.Uid == 0
}

// administratorIsTurningSteeringOff reads the approval `dsse-steering off` or `dsse-uninstall` leaves while it
// runs: a file root made in a directory only root can write, made moments ago. It opens the filter, so it is
// read as strictly as the agent reads it (DsseAdministratorApproval.rootApproved).
func administratorIsTurningSteeringOff() bool {
	rootOnly := func(path string, dir bool) (os.FileInfo, bool) {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return nil, false
		}
		if dir != info.IsDir() || (!dir && !info.Mode().IsRegular()) {
			return nil, false
		}
		return info, true
	}
	if _, ok := rootOnly(approvalDirectory, true); !ok {
		return false
	}
	for _, command := range []string{"disable", "uninstall"} {
		info, ok := rootOnly(filepath.Join(approvalDirectory, command), false)
		if !ok {
			continue
		}
		age := time.Since(info.ModTime())
		if age >= -5*time.Second && age <= approvalLifetime {
			return true
		}
	}
	return false
}

// upgradeHold keeps the version an upgrade installs in a root-only file under /var/run, emptied at a restart as
// the packet filter's rules are.
type upgradeHold struct{ path string }

func (h upgradeHold) Load() (string, error) {
	raw, err := os.ReadFile(h.path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// Since is when the hold was written: the file's own time.
func (h upgradeHold) Since() (time.Time, error) {
	info, err := os.Stat(h.path)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

func (h upgradeHold) Save(version string) error {
	if err := os.MkdirAll(filepath.Dir(h.path), 0o700); err != nil {
		return err
	}
	return durablefile.Write(h.path, []byte(version+"\n"), 0o600)
}

func (h upgradeHold) Clear() error {
	if err := os.Remove(h.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

type unexpectedStops struct {
	Count  int       `json:"count"`
	LastAt time.Time `json:"last_at"`
}

func recordUnexpectedStop(at time.Time) {
	var record unexpectedStops
	if data, err := os.ReadFile(steeringguard.UnexpectedStopsPath); err == nil {
		_ = json.Unmarshal(data, &record)
	}
	record.Count++
	record.LastAt = at.UTC()
	data, _ := json.Marshal(record)
	if err := os.MkdirAll(filepath.Dir(steeringguard.UnexpectedStopsPath), 0o755); err != nil {
		log.Printf("could not record the unexpected stop: %v", err)
		return
	}
	if err := durablefile.Write(steeringguard.UnexpectedStopsPath, append(data, '\n'), 0o644); err != nil {
		log.Printf("could not record the unexpected stop: %v", err)
	}
}

// filter is the packet filter, through pfctl. It remembers the rules it last loaded, so that Refresh reloads
// them only when this Mac's addresses or the refusal ports it holds have changed — or, for rules an earlier run
// left, when they name another run's refusal ports.
type filter struct {
	mu       sync.Mutex
	refusers *steeringguard.Refusers
	loaded   string
	// leaving is set once the guard has withdrawn its redirects to go: nothing loads them again after that.
	leaving bool
	// token is where the reference `pfctl -E` handed back is kept while the guard holds the filter on.
	token string
	// lingering is the state count Release last waited for; the wait is said once, when it starts.
	lingering int
	// missing says the rules were last found out of the anchor; it is said once, when they go.
	missing bool
	// off says the filter was last found switched off under rules in place; it is said once, when it goes off.
	off bool
}

func newFilter(refusers *steeringguard.Refusers) *filter {
	return &filter{refusers: refusers, token: steeringguard.TokenPath}
}

var errLeaving = errors.New("the guard is stopping")

func (f *filter) currentRules() (string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	return steeringguard.Rules(steeringguard.LocalAddresses(addrs), f.refusers.Hold()), nil
}

// withdraw is the guard leaving: rules in place stay in place — a Mac closed stays closed — but send nothing to
// the refusal ports, which nothing will hold once this process is gone. What they refuse meanwhile goes to the
// loopback interface and no further; the next run points them at its own ports.
func (f *filter) withdraw() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.leaving = true
	closed, err := f.Closed()
	if err != nil {
		log.Printf("★ leaving without knowing whether the rules are in place (%v)", err)
		return
	}
	if !closed {
		return
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		addrs = nil
	}
	if err := f.load(steeringguard.Rules(steeringguard.LocalAddresses(addrs), steeringguard.RefusalPorts{})); err != nil {
		log.Printf("★ leaving with the rules still sending refused connections to this run's refusal ports (%v)", err)
		return
	}
	log.Printf("leaving: the rules stay in place and send new connections to the loopback interface and no further, " +
		"instead of to this run's refusal ports")
}

func (f *filter) load(rules string) error {
	if _, err := pf(rules, "-a", steeringguard.Anchor, "-f", "-"); err != nil {
		return err
	}
	f.loaded = rules
	return nil
}

// pf runs pfctl and answers everything it printed; a test replaces it. For commands whose answer is read as a
// whole (`-E` prints its token among its messages) or not read at all.
var pf = func(stdin string, args ...string) (string, error) {
	out, said, err := runPfctl(pfctl, stdin, args...)
	if err != nil {
		return out + said, fmt.Errorf("pfctl %s: %v: %s", strings.Join(args, " "), err, lastLine(out+said))
	}
	return out + said, nil
}

// pfShow runs a pfctl command that SHOWS something (`-s …`) and answers what it showed — its standard output and
// nothing else; a test replaces it.
//
// ★★ WHAT PFCTL SAYS BESIDE ITS ANSWER IS NOT PART OF THE ANSWER (2026-12-07, ninth review). pfctl writes
// diagnostics to its standard error whenever it runs — on macOS, every time, "No ALTQ support in kernel" and
// "ALTQ related functions disabled" — and the two streams were read as one. A check that reads the FIRST rule of
// the main ruleset then read a diagnostic, and refused the upgrade of a Mac whose ruleset was exactly right; no
// change an administrator could make to the ruleset would have helped. The diagnostics are kept for the error.
var pfShow = func(args ...string) (string, error) { return showWith(pfctl, args...) }

// showWith is pfShow for the pfctl at path.
func showWith(path string, args ...string) (string, error) {
	out, said, err := runPfctl(path, "", args...)
	if err != nil {
		return out, fmt.Errorf("pfctl %s: %v: %s", strings.Join(args, " "), err, lastLine(said))
	}
	return out, nil
}

// runPfctl runs the program at path and answers its standard output and its standard error apart.
func runPfctl(path, stdin string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.Command(path, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, said strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &said
	err = cmd.Run()
	return out.String(), said.String(), err
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

func (f *filter) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.leaving {
		return errLeaving
	}
	rules, err := f.currentRules()
	if err != nil {
		return err
	}
	if err := f.load(rules); err != nil {
		return err
	}
	f.lingering = 0
	if err := f.holdTheFilterOn(); err != nil {
		return err
	}
	if rules, err := pfShow("-s", "rules"); err != nil || !steeringguard.MainRulesetEvaluatesTheAnchor(rules) {
		log.Printf("★ the main ruleset does not evaluate the anchors under com.apple (it was replaced?): " +
			"the guard's rules are loaded and NOT consulted — this Mac is not closed")
	}
	if nat, err := pfShow("-s", "nat"); err != nil || !steeringguard.MainRulesetRedirectsThroughTheAnchor(nat) {
		log.Printf("★ the main ruleset does not redirect through the anchors under com.apple (it was replaced?): " +
			"refused connections wait and retry instead of failing at once")
	}
	return nil
}

// Effective says whether rules in this guard's anchor are consulted for what leaves this Mac: the main ruleset is
// the form the guard vouches for and the packet filter skips no interface but the loopback. Close loads the
// rules whatever the main ruleset says, and says so with a ★ when it is not; a caller that must KNOW the Mac is
// closed before it acts on it (the guard answering an extension that cannot carry) asks this.
func (f *filter) Effective() error {
	// The anchor first: rules the main ruleset would consult are no use if they are not there (tenth review).
	shown, err := pfShow("-a", steeringguard.Anchor, "-s", "rules")
	if err != nil {
		return err
	}
	if err := steeringguard.AnchorRefusesNewConnections(shown); err != nil {
		return err
	}
	main, err := pfShow("-s", "rules")
	if err != nil {
		return err
	}
	if !steeringguard.MainRulesetSendsEveryPacketToTheAnchor(main) {
		return errors.New("the main ruleset's first rule is not `anchor \"com.apple/*\" all`: the guard's rules may not be consulted")
	}
	interfaces, err := pfShow("-s", "Interfaces", "-v")
	if err != nil {
		return err
	}
	if skipped := steeringguard.InterfacesThePacketFilterSkips(interfaces); len(skipped) > 0 {
		return fmt.Errorf("the packet filter skips %s: nothing is evaluated on it", strings.Join(skipped, ", "))
	}
	if info, err := pfShow("-s", "info"); err != nil || !steeringguard.FilterEnabled(info) {
		return fmt.Errorf("the packet filter is not on (%v)", err)
	}
	return nil
}

// holdTheFilterOn takes a reference that keeps the filter on (`pfctl -E`), unless the guard holds one already and
// the filter is on — a reference kept from before (Release had not given it back) that someone switched the
// filter off under is taken again.
func (f *filter) holdTheFilterOn() error {
	if _, err := os.Stat(f.token); err == nil {
		if info, err := pfShow("-s", "info"); err == nil && steeringguard.FilterEnabled(info) {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out, err := pf("", "-E")
	if err != nil {
		return err
	}
	token, err := steeringguard.EnableToken(out)
	if err != nil {
		return err
	}
	if err := os.WriteFile(f.token, []byte(token+"\n"), 0o600); err != nil {
		// Held but not written down: give it back now rather than leave a reference no one can return.
		_, _ = pf("", "-X", token)
		return err
	}
	return nil
}

func (f *filter) Refresh() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.leaving {
		return errLeaving
	}
	rules, err := f.currentRules()
	if err != nil {
		return err
	}
	// ★ WHAT WAS LOADED IS NOT WHAT IS THERE (tenth review, 2026-12-07). The rules this run loaded are compared
	// with the ones it would load now — and with the anchor as the packet filter shows it, because a filter
	// reconfigured under the guard can empty the anchor while the guard's memory of it stays the same. Read
	// every round while the Mac is held closed; an answer that cannot be read is not taken for "in place".
	shown, serr := pfShow("-a", steeringguard.Anchor, "-s", "rules")
	gone := serr != nil || steeringguard.AnchorRefusesNewConnections(shown) != nil
	if rules == f.loaded && !gone {
		f.missing = false
		return f.keepTheFilterOn()
	}
	if err := f.load(rules); err != nil {
		return err
	}
	if gone {
		if !f.missing {
			log.Printf("★ the rules were not in the anchor (%v): loaded again", firstError(serr, steeringguard.AnchorRefusesNewConnections(shown)))
		}
		f.missing = true
		return f.holdTheFilterOn()
	}
	log.Printf("the rules were brought up to date: this Mac's own addresses, or the refusal ports this run holds, changed")
	return f.keepTheFilterOn()
}

// keepTheFilterOn is the round's other half (eleventh review, 2026-12-07): rules in the anchor do nothing while
// the filter is off, and a packet filter reconfigured under the guard can switch it off and keep the rules. Taken
// on again the way Close takes it; a failure is the round's, and the next round tries again.
func (f *filter) keepTheFilterOn() error {
	info, err := pfShow("-s", "info")
	if err == nil && steeringguard.FilterEnabled(info) {
		f.off = false
		return nil
	}
	if !f.off {
		log.Printf("★ the packet filter was off (or could not be read: %v) with the rules in place: taking it on again", err)
	}
	f.off = true
	return f.holdTheFilterOn()
}

func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// Open takes out the anchor's filter rules, its redirects and its table, naming each — never the filter's state
// table, whose states are what keep a connection the rules refused on the loopback interface once they are out.
// The filter stays on: Release gives it back.
func (f *filter) Open() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.takeTheRulesOut()
}

func (f *filter) takeTheRulesOut() error {
	for _, what := range []string{"rules", "nat", "Tables"} {
		if _, err := pf("", "-a", steeringguard.Anchor, "-F", what); err != nil {
			return err
		}
	}
	f.loaded = ""
	return nil
}

// Release gives back the reference that keeps the filter on once the rules are out and the filter holds no
// state: a connection the rules refused goes on to the loopback interface by its state, and only while the
// filter is on. Any state at all counts — the filter does not say which rule made one.
func (f *filter) Release() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := os.ReadFile(f.token)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if closed, err := f.Closed(); err != nil || closed {
		return err
	}
	info, err := pfShow("-s", "info")
	if err != nil {
		return err
	}
	if n, err := steeringguard.StateCount(info); err != nil {
		return err
	} else if n > 0 {
		if n != f.lingering {
			if f.lingering == 0 {
				log.Printf("the rules are out; the packet filter stays on while it holds states (%d), any of which may "+
					"carry a connection the rules refused", n)
			}
			f.lingering = n
		}
		return nil
	}
	f.lingering = 0
	return f.giveBack(strings.TrimSpace(string(raw)))
}

func (f *filter) giveBack(token string) error {
	if _, err := pf("", "-X", token); err != nil {
		// A reference the filter no longer knows is not one to keep trying to return.
		log.Printf("giving back the packet filter's reference: %v", err)
	} else {
		log.Printf("gave back the packet filter: it holds no state")
	}
	return os.Remove(f.token)
}

// releaseNow is the uninstaller's: the rules out and the reference given back at once — the product is going,
// and what it refused goes with it.
func (f *filter) releaseNow() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.takeTheRulesOut(); err != nil {
		return err
	}
	raw, err := os.ReadFile(f.token)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.giveBack(strings.TrimSpace(string(raw)))
}

func (*filter) Closed() (bool, error) {
	out, err := pfShow("-a", steeringguard.Anchor, "-s", "rules")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "block ") || strings.Contains(line, "route-to") {
			return true, nil
		}
	}
	return false, nil
}

func printStatus() int {
	f := newFilter(nil)
	closed, err := f.Closed()
	if err != nil {
		fmt.Printf("rules: unknown (%v)\n", err)
	} else if closed {
		fmt.Println("rules: in place — new TCP connections and UDP 443 from sockets not owned by root are refused")
	} else {
		fmt.Println("rules: not in place")
		if _, terr := os.Stat(f.token); terr == nil {
			fmt.Println("packet filter: kept on until it holds no state that may carry a connection the rules refused")
		}
	}
	if held, herr := (upgradeHold{path: steeringguard.UpgradeHoldPath}).Load(); herr == nil && held != "" {
		fmt.Printf("upgrade: held closed until version %s carries this Mac's traffic\n", held)
	}
	if rules, err := pfShow("-s", "rules"); err == nil {
		fmt.Printf("main ruleset evaluates the com.apple anchors: %v\n", steeringguard.MainRulesetEvaluatesTheAnchor(rules))
	}
	if nat, err := pfShow("-s", "nat"); err == nil {
		fmt.Printf("main ruleset redirects through the com.apple anchors: %v\n", steeringguard.MainRulesetRedirectsThroughTheAnchor(nat))
	}
	var record unexpectedStops
	if data, err := os.ReadFile(steeringguard.UnexpectedStopsPath); err == nil && json.Unmarshal(data, &record) == nil {
		fmt.Printf("unexpected stops: %d (last %s)\n", record.Count, record.LastAt.Format(time.RFC3339))
	} else {
		fmt.Println("unexpected stops: 0")
	}
	if err != nil {
		return 1
	}
	return 0
}
