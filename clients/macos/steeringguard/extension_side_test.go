package steeringguard

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The guard hears only what the extension says, and the extension is Swift: these hold the two sides together
// and check that the extension says it at the moments the guard's decisions assume.

func extensionSource(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "macos-network-extension", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestTheExtensionSaysWhatTheGuardReads(t *testing.T) {
	client := extensionSource(t, "Sources/DsseAppProxyProviderSkeleton/DsseSteeringGuardClient.swift")
	for _, want := range []string{
		`"` + SocketPath + `"`,
		`"steering fail_open=\(failOpen)"`,
		`"steering fail_open=\(failOpen) version=\(version)"`,
		`"standing_aside"`,
		`"stopping reason=\(reason)"`,
		// A write to a guard that went away must not end the extension with SIGPIPE.
		"SO_NOSIGPIPE",
	} {
		if !strings.Contains(client, want) {
			t.Errorf("the extension's side lacks %s", want)
		}
	}
	for _, line := range []string{"steering fail_open=true", "steering fail_open=false", "standing_aside", "stopping reason=10",
		"steering fail_open=false version=0.5.1+20261205035942"} {
		if _, err := ParseLine(line); err != nil {
			t.Errorf("the guard cannot read %q: %v", line, err)
		}
	}
}

// after returns the text after the first occurrence of marker, up to n bytes.
func after(t *testing.T, text, marker string, n int) string {
	t.Helper()
	i := strings.Index(text, marker)
	if i < 0 {
		t.Fatalf("no %q", marker)
	}
	rest := text[i+len(marker):]
	if len(rest) > n {
		rest = rest[:n]
	}
	return rest
}

func before(t *testing.T, text, first, second string) {
	t.Helper()
	i, j := strings.Index(text, first), strings.Index(text, second)
	if i < 0 || j < 0 || i > j {
		t.Fatalf("%q does not come before %q", first, second)
	}
}

func TestTheExtensionTellsTheGuardAtEachTurn(t *testing.T) {
	provider := extensionSource(t, "Sources/DsseAppProxyProviderSkeleton/DsseAppProxyProvider.swift")

	// Stopping is said first and synchronously: the process may end as soon as stopProxy returns.
	stop := after(t, provider, "override func stopProxy(with reason: NEProviderStopReason", 800)
	before(t, stop, "steeringGuard.sayNow(.stopping(reason: reason.rawValue))", "_regionControllerEpoch += 1")

	// Carrying is said once the flows are diverted — the settings applied — and not on their failure.
	settings := after(t, provider, "setTunnelNetworkSettings(settings) { error in", 1400)
	before(t, settings, "completionHandler(error)", "transparent_network_settings_applied")
	before(t, settings, "transparent_network_settings_applied", "steeringGuard.say(carrying)")
	before(t, settings, "steeringGuard.say(carrying)", "completionHandler(nil)")
	// Read whatever the line's indentation: the statement may move into a function of its own (it did, 2026-12-06,
	// when a first enrolment that succeeds late began steering through the same path as a start).
	carrying := regexp.MustCompile(`let carrying = DsseSteeringGuardClient\.State\.steering\(failOpen: failOpenArmed,\s+version: DsseDeviceHeartbeat\.agentVersion\(\)\)`)
	at := carrying.FindStringIndex(provider)
	if at == nil {
		t.Fatal("carrying is not said with the device's fail-open posture and the extension's version")
	}
	if armed := strings.Index(provider, "failOpenArmed = failOpenPosture.armed"); armed < 0 || armed > at[0] {
		t.Fatal("the posture is decided after carrying is said with it")
	}

	// Standing aside on purpose is said where the extension decides it.
	aside := after(t, provider, "guard let identityArrival = resolveDeviceIdentityForStartup(agentConfigPath: validatedAgentConfigPath) else {", 400)
	before(t, aside, "steeringGuard.say(.standingAside)", "completionHandler(nil)")
}

// The package holds the Mac itself, with the guard it carries, for the version the new extension will say it runs
// (agentVersion: "<short>+<build>"), or the hold would never end but by an administrator. It stops the guard
// already installed first, and does NOT tell that guard the upgrade is beginning: told, it closed at once — also
// when the package then refused the upgrade, which left a Mac nothing was changed on closed for about two seconds
// (walked on a real Mac, 2026-12-07; the tenth review found this test still asking for the old line).
func TestThePackageHoldsForTheVersionTheNewExtensionSays(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "macos-network-extension", "packaging", "build_macos_ne_pkg.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	pre := after(t, script, `cat > "$scripts/preinstall" <<'PRE'`, len(script))
	pre = pre[:strings.Index(pre, "\nPRE\n")]
	hold := `"$DSSE_OWN_GUARD" -hold-for-upgrade "$AGENT_VERSION"`
	if !strings.Contains(pre, hold) {
		t.Fatalf("the preinstall does not hold with %q", hold)
	}
	before(t, pre, `launchctl bootout system "$DSSE_INSTALLED_GUARD_PLIST"`, hold)
	for _, told := range []string{"upgrading to=", SocketPath, "nc -U"} {
		if strings.Contains(pre, told) {
			t.Fatalf("the preinstall still tells the installed guard the upgrade begins (%q)", told)
		}
	}
	if !strings.Contains(pre, `AGENT_VERSION="__AGENT_VERSION__"`) ||
		!strings.Contains(script, `-e "s|__AGENT_VERSION__|${version}+${build}|g"`) {
		t.Fatal("the version the preinstall names is not the package's <version>+<build>")
	}
	heartbeat := extensionSource(t, "Sources/DsseAppProxyProviderSkeleton/DsseDeviceHeartbeat.swift")
	if !strings.Contains(heartbeat, `case (false, false): return "\(short)+\(build)"`) {
		t.Fatal("the extension no longer says its version as <short>+<build>; the hold would wait for a version it never hears")
	}
}
