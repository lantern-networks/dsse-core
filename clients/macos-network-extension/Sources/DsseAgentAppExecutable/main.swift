import AppKit
import DsseAppProxyProviderSkeleton
import DsseNetworkExtensionContract
import Foundation
import Security
@preconcurrency import NetworkExtension
import OSLog
import SystemExtensions

// --version answers the INSTALLER's question: what version does the bundle I have just laid down install?
//
// ★ It exists so that ONE function produces both strings. The installer stashes the rollback package under
// this value and the updater later looks material up under the version the LIVE extension recorded — and both
// come from DsseDeviceHeartbeat.agentVersion(). Two shell expressions reading CFBundleShortVersionString and
// CFBundleVersion in a postinstall script would agree until the day the composition changed, and the symptom
// would be ErrNoMaterial on every device forever: an updater refusing every update while looking correct, on a
// fleet where all the code is present and running.
//
// ★ FIRST, before any other top-level statement. Running the raw binary once crashed here
// (`bundleProxyForCurrentProcess is nil`) because AppKit-touching initializers ran before the check — the
// same trap the Windows agent's --version avoids by sitting immediately after flag.Parse(), ahead of the log
// redirect and the posture banner. A --version that can fail for reasons unrelated to the version is one the
// installer's stash step inherits, and the stash failing silently is a device that refuses every update.
//
// It is deliberately NOT the updater's source of truth. Running the installed binary reports the ON-DISK
// version, which is the right answer for the installer and the wrong one for the gate — they differ on exactly
// the machine the distinction was drawn for, a system extension whose replacement lands on the next
// activation. The gate reads what the running extension wrote; see DsseRuntimeMarker.
if CommandLine.arguments.contains("--version") {
    print(DsseDeviceHeartbeat.agentVersion())
    exit(0)
}

// --interception-root-trusted <file.pem> answers the INSTALLER's other question: does this Mac, machine-wide, take
// this certificate as an anchor for TLS? Exit 0 when it does, 1 when it does not or the file cannot be read. It
// is the extension's own judgement (DsseInterceptionRootTrust.heldMachineWide), asked through the app so that the
// file command-line tools read is first written by the rule the extension then keeps it by. Before AppKit, like
// --version, and for the same reason.
if let flag = CommandLine.arguments.firstIndex(of: "--interception-root-trusted") {
    let path = CommandLine.arguments.indices.contains(flag + 1) ? CommandLine.arguments[flag + 1] : ""
    exit(DsseInterceptionRootTrust.heldMachineWide(pemFile: path) ? 0 : 1)
}


// The system extension's bundle id is the container app's bundle id with the
// ".networkextension" suffix. Deriving it at runtime — instead of hardcoding —
// keeps this OSS-sanitized source (example.dsse.agent) and any downstream build
// with a different container id (e.g. a privately-branded distribution) both
// correct WITHOUT a build-time string substitution. The activation request target
// then always matches the embedded extension's actual Info.plist bundle id, so a
// container/extension id mismatch can no longer silently fail activation (which
// otherwise leaves the proxy unstarted and all traffic un-steered).
private func dsseResolveSystemExtensionBundleID() -> String {
    let fallback = "example.dsse.agent.networkextension"
    guard let containerBundleID = Bundle.main.bundleIdentifier, !containerBundleID.isEmpty else {
        return fallback
    }
    return "\(containerBundleID).networkextension"
}

private let dsseSystemExtensionBundleID = dsseResolveSystemExtensionBundleID()
private let dsseAgentConfigPath = "/Library/Application Support/Dsse/agent_config.json"
private let dsseTransparentProxyManagerDescription = "Dsse Transparent Proxy"
private let dsseDNSProxyManagerDescription = DsseNetworkConfigurationRemoval.savedDNSProxyName
private let runtimeGateRestartPollSeconds = 1
private let runtimeGateRestartMaxPolls = 8
private let activationLogger = Logger(
    subsystem: DsseRuntimeLogSubsystem.name,
    category: "system-extension-activation"
)

private func log(_ message: String) {
    activationLogger.notice("\(message, privacy: .public)")
    NSLog("DsseAgent: %@", message)
    FileHandle.standardError.write(Data("DsseAgent: \(message)\n".utf8))
}

// ★ THE PERSON AT THE KEYBOARD CANNOT QUIT THIS APP (2026-11-25, found on a real Mac by a standard user). The status
// menu had "quit", and a user who is not an administrator pressed it: the app ended, so that session stopped
// receiving step-up pages until the next login, and the watchdog that restarts the tunnel when its provider dies
// went with it. The label also read as "DSSE is off". Steering itself is turned off only by an administrator
// (`dsse-steering off`, `dsse-uninstall`), which run their own short-lived copy of this binary and end it here.
// Every deliberate end goes through this function; anything else asking the app to quit is refused unless the
// session is ending, and the login item (KeepAlive, SuccessfulExit false) starts it again if it is killed.
@MainActor
final class DsseAgentAppDelegate: NSObject, NSApplicationDelegate {
    static var endingOnPurpose = false
    private var sessionEnding = false
    private var powerOffObserver: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        powerOffObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated { DsseAgentAppDelegate.shared.sessionEnding = true }
        }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let reasonDescriptor = NSAppleEventManager.shared().currentAppleEvent?
            .attributeDescriptor(forKeyword: AEKeyword(DsseAgentAppQuitPolicy.quitReasonKeyword))
        let reason = reasonDescriptor.map { $0.typeCodeValue != 0 ? $0.typeCodeValue : $0.enumCodeValue }
        if DsseAgentAppQuitPolicy.allowsTermination(onPurpose: Self.endingOnPurpose, sessionEnding: sessionEnding,
                                                    quitReason: reason) {
            return .terminateNow
        }
        log("quit_refused — this app opens step-up pages and restarts the tunnel; it ends only when the session ends or an administrator removes or turns off steering")
        return .terminateCancel
    }

    static let shared = DsseAgentAppDelegate()
}

@MainActor
private func terminateOnPurpose() {
    DsseAgentAppDelegate.endingOnPurpose = true
    NSApplication.shared.terminate(nil)
}

private func nonsecretErrorDetail(_ error: Error) -> String {
    let nsError = error as NSError
    return "domain=\(nsError.domain) code=\(nsError.code)"
}

final class DsseNetworkExtensionManagerConfigurator: @unchecked Sendable {
    private var statusObserver: NSObjectProtocol?
    // Phase 2a in-app watchdog. An App Proxy / TransparentProxy provider has NO OS keepalive: if its process
    // dies, macOS does NOT relaunch it, so the tunnel silently stays down and all traffic goes un-steered. Once
    // the tunnel has connected at least once (armed), an UNEXPECTED drop to disconnected/invalid while the config
    // is still enabled means the provider died — re-issue startVPNTunnel to bring it back. This is NOT an
    // on-demand rule (the OS never forces/holds a connection, so it cannot fail-close). The critical guard is in
    // watchdogHandleUnexpectedStop: it reloads preferences and restarts ONLY while isEnabled is still true, so an
    // operator/watchdog `--disable` is never resurrected. Restarts are capped to avoid a crash-loop hot restart.
    private var watchdogArmed = false
    private var startWasAttempted = false
    private var startRetries = 0
    private var watchdogRestartAttempts = 0
    private var lastWatchdogRestart = Date.distantPast
    private var reconcileTimer: Timer?

    deinit {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        reconcileTimer?.invalidate()
    }

    // ★ AND EVERY 30 SECONDS, NOT ONLY ON A CHANGE (2026-11-25, measured on a real Mac). The watchdog waits for a
    // change of status. After the extension was turned off in System Settings and on again, the restart sent while
    // it was off changed nothing, no change ever came, and the Mac stayed unsteered with the extension back on.
    // See DsseTunnelReconcile.
    // A start alone is not enough after the extension was turned off and on: measured on the real Mac, the
    // session manager accepted startVPNTunnel on the configuration it already had and never started a session,
    // while saving the configuration again and starting it (what a fresh start of the app does) worked at once.
    // So the configuration is saved again first — but only one that still exists: a configuration the uninstaller
    // removed is never re-created from here, because a proxy configuration with no extension to carry it captures
    // every flow and cannot be undone once the app is gone.
    private func startReconcilingEvery30Seconds(manager: NETransparentProxyManager) {
        guard reconcileTimer == nil else { return }
        reconcileTimer = Timer.scheduledTimer(withTimeInterval: DsseTunnelReconcile.interval, repeats: true) { [weak self] _ in
            self?.reconcileOnce()
        }
    }

    @MainActor private func recreateAMissingConfigurationIfSafe() {
        guard !DsseTunnelReconcile.steeringBeingTurnedOff() else { return }
        requestDelegate.checkThisVersionIsEnabled { [self] enabled in
            guard DsseTunnelReconcile.recreatesAMissingConfiguration(
                thisExtensionEnabled: enabled == true,
                steeringBeingTurnedOff: DsseTunnelReconcile.steeringBeingTurnedOff()) else { return }
            log("reconcile: the configuration is gone (macOS removes it when the extension is turned off) and this version of the extension is enabled — configuring again")
            configure { _ in }
        }
    }

    private func reconcileOnce() {
        NETransparentProxyManager.loadAllFromPreferences { managers, loadError in
            guard loadError == nil else { return }
            let existing = (managers ?? []).first { manager in
                (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == dsseSystemExtensionBundleID
            }
            guard let manager = existing else {
                // Gone: the uninstaller removed it, or macOS removed it when the extension was turned off.
                DispatchQueue.main.async { MainActor.assumeIsolated { self.recreateAMissingConfigurationIfSafe() } }
                return
            }
            let status = manager.connection.status
            guard DsseTunnelReconcile.startsTheTunnel(configurationEnabled: manager.isEnabled, status: status) else { return }
            log("reconcile: the tunnel is \(Self.connectionStatusName(status)) while its configuration is enabled — saving the configuration again and starting it")
            manager.saveToPreferences { saveError in
                if let saveError {
                    log("reconcile: saving the configuration failed (\(nonsecretErrorDetail(saveError))); trying again in 30s")
                    return
                }
                manager.loadFromPreferences { reloadError in
                    if let reloadError {
                        log("reconcile: reloading the configuration failed (\(nonsecretErrorDetail(reloadError))); trying again in 30s")
                        return
                    }
                    self.startRuntimeGate(manager: manager) { _ in }
                }
            }
        }
    }

    func configure(completion: @escaping @Sendable (Error?) -> Void) {
        log("loading NETransparentProxyManager preferences")
        NETransparentProxyManager.loadAllFromPreferences { managers, error in
            if let error {
                log("NETransparentProxyManager load failed: \(nonsecretErrorDetail(error))")
                completion(error)
                return
            }

            let manager = Self.manager(from: managers ?? [])
            let providerProtocol = Self.providerProtocol(from: manager)
            providerProtocol.providerBundleIdentifier = dsseSystemExtensionBundleID
            providerProtocol.serverAddress = dsseTransparentProxyManagerDescription
            providerProtocol.providerConfiguration = [
                "agent_config_path": dsseAgentConfigPath
            ]

            manager.localizedDescription = dsseTransparentProxyManagerDescription
            manager.protocolConfiguration = providerProtocol
            manager.isEnabled = true

            log("saving NETransparentProxyManager preferences with provider bundle \(dsseSystemExtensionBundleID)")
            manager.saveToPreferences { saveError in
                if let saveError {
                    log("NETransparentProxyManager save failed: \(nonsecretErrorDetail(saveError))")
                    completion(saveError)
                    return
                }
                log("NETransparentProxyManager saved and enabled; loading preferences before startVPNTunnel")
                manager.loadFromPreferences { loadError in
                    if let loadError {
                        log("NETransparentProxyManager post-save load failed: \(nonsecretErrorDetail(loadError))")
                        completion(loadError)
                        return
                    }
                    self.setDNSProxy(enabled: true) { dnsError in
                        // The flows are steered either way; a DNS proxy that could not be saved is logged and
                        // retried at the next launch, and the device's DNS stays where it was meanwhile.
                        log("DNS proxy enable completed error=\(dnsError.map { nonsecretErrorDetail($0) } ?? "none")")
                    }
                    self.startRuntimeGate(manager: manager, completion: completion)
                }
            }
        }
    }

    /// Remove the transparent-proxy configuration ENTIRELY (uninstall), as opposed to `disable` which only
    /// clears `isEnabled` and leaves the configuration in Network settings.
    ///
    /// Uninstall must remove it. A configuration left behind points at an app and a system extension that are
    /// about to be deleted; the machine is then carrying a proxy config whose provider can never load. Windows
    /// has the same hazard and handles it explicitly (`dsse_steer --mode recover` on MSI uninstall), and this
    /// session watched a live Mac lose all connectivity when the NE could not carry traffic — leaving the
    /// config installed at uninstall time is that failure, made permanent.
    func remove(completion: @escaping @Sendable (Error?) -> Void) {
        removeDNSProxy { dnsError in
            if let dnsError {
                log("DNS proxy removal failed: \(nonsecretErrorDetail(dnsError))")
                completion(dnsError)
                return
            }
            self.removeTransparentProxy(completion: completion)
        }
    }

    private func removeTransparentProxy(completion: @escaping @Sendable (Error?) -> Void) {
        log("loading NETransparentProxyManager preferences for removal")
        NETransparentProxyManager.loadAllFromPreferences { managers, error in
            if let error {
                log("NETransparentProxyManager remove load failed: \(nonsecretErrorDetail(error))")
                completion(error)
                return
            }
            let matched = (managers ?? []).first { manager in
                guard let providerProtocol = manager.protocolConfiguration as? NETunnelProviderProtocol else {
                    return false
                }
                return providerProtocol.providerBundleIdentifier == dsseSystemExtensionBundleID
            }
            guard let manager = matched else {
                log("no managed Dsse transparent proxy configuration present; nothing to remove")
                completion(nil)
                return
            }
            // Stop first: removing a live tunnel's configuration leaves the provider running against a config
            // that no longer exists.
            switch manager.connection.status {
            case .connected, .connecting, .reasserting:
                log("stopping Dsse transparent proxy tunnel before removal")
                manager.connection.stopVPNTunnel()
            default:
                break
            }
            manager.removeFromPreferences { removeError in
                if let removeError {
                    log("NETransparentProxyManager removeFromPreferences failed: \(DsseNetworkConfigurationRemoval.chain(removeError))")
                    if DsseNetworkConfigurationRemoval.saysTheConfigurationIsAlreadyGone(removeError) {
                        // Gone already (macOS removes it when the extension is turned off). Nothing captures flows.
                        log("NETransparentProxyManager configuration is already gone (macOS removed it); nothing left to remove")
                        completion(nil)
                        return
                    }
                    completion(removeError)
                    return
                }
                log("NETransparentProxyManager configuration REMOVED (traffic returns to the normal path)")
                completion(nil)
            }
        }
    }

    // Emergency disable path used by the connectivity watchdog (and by an operator)
    // to turn the transparent proxy off without the GUI. Reuses this app's
    // NetworkExtension management entitlement. Idempotent: a no-op if no managed
    // configuration is present. NOTE: this only clears isEnabled — for uninstall use `remove` above.
    func disable(completion: @escaping @Sendable (Error?) -> Void) {
        setDNSProxy(enabled: false) { dnsError in
            log("DNS proxy disable completed error=\(dnsError.map { nonsecretErrorDetail($0) } ?? "none")")
            self.disableTransparentProxy { proxyError in
                completion(proxyError ?? dnsError)
            }
        }
    }

    /// Turn steering back on after `--disable`, from the command line, and say whether it came up.
    ///
    /// `--disable` had no opposite. The resident app does nothing when it is opened again, so the only way back
    /// was to quit it and launch it — which nothing on the Mac says.
    ///
    /// It enables the configuration that is already installed and starts it; it installs nothing. The start is
    /// submitted again while the tunnel has not connected, for the same reason the resident app retries one.
    func enable(completion: @escaping @Sendable (Error?) -> Void) {
        NETransparentProxyManager.loadAllFromPreferences { managers, error in
            if let error {
                completion(error)
                return
            }
            let matched = (managers ?? []).first { manager in
                (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == dsseSystemExtensionBundleID
            }
            guard let manager = matched else {
                log("no Dsse transparent proxy configuration is installed; open the app (or install the package) first")
                completion(NSError(domain: "DsseAgent", code: 1))
                return
            }
            manager.isEnabled = true
            manager.saveToPreferences { saveError in
                if let saveError {
                    completion(saveError)
                    return
                }
                manager.loadFromPreferences { loadError in
                    if let loadError {
                        completion(loadError)
                        return
                    }
                    self.setDNSProxy(enabled: true) { dnsError in
                        log("DNS proxy enable completed error=\(dnsError.map { nonsecretErrorDetail($0) } ?? "none")")
                        DispatchQueue.main.async {
                            self.startUntilConnected(manager: manager, attempt: 1, dnsError: dnsError, completion: completion)
                        }
                    }
                }
            }
        }
    }

    private func startUntilConnected(manager: NETransparentProxyManager, attempt: Int, dnsError: Error?,
                                     completion: @escaping @Sendable (Error?) -> Void) {
        switch manager.connection.status {
        case .connected:
            completion(dnsError)
            return
        case .disconnected, .invalid:
            if attempt > 10 {
                log("enable: the tunnel did not connect after \(attempt - 1) attempts")
                completion(NSError(domain: "DsseAgent", code: 2))
                return
            }
            submitStartVPNTunnel(manager: manager) { _ in }
        default:
            break   // connecting / reasserting / disconnecting: wait
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(3)) {
            self.startUntilConnected(manager: manager, attempt: attempt + 1, dnsError: dnsError, completion: completion)
        }
    }

    // The Mac's DNS goes to the Edge through the extension's DNS proxy provider while steering is on. It is
    // enabled and disabled with the transparent proxy, and removed with it.
    func setDNSProxy(enabled requested: Bool, completion: @escaping @Sendable (Error?) -> Void) {
        // The provider carries DNS only on macOS 15 and later. A DNS proxy the system hands queries to and the
        // provider cannot carry does not fall back to the Mac's resolvers — the queries are dropped. So on
        // earlier systems it is never enabled, and one an earlier build enabled is turned off.
        var enabled = requested
        if #unavailable(macOS 15.0) {
            if requested { log("DNS proxy: not enabled on this macOS (needs 15 or later); name lookups stay with the Mac's resolvers") }
            enabled = false
        }
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { loadError in
            if let loadError {
                completion(loadError)
                return
            }
            // Nothing to turn off unless DSSE's configuration is saved: the unsaved one macOS hands back when none
            // is would otherwise be saved here, disabled. See DsseNetworkConfigurationRemoval.
            if !enabled && !DsseNetworkConfigurationRemoval.isTheSavedDNSProxy(named: manager.localizedDescription) {
                completion(nil)
                return
            }
            let providerProtocol = (manager.providerProtocol as? NEDNSProxyProviderProtocol) ?? NEDNSProxyProviderProtocol()
            providerProtocol.providerBundleIdentifier = dsseSystemExtensionBundleID
            manager.providerProtocol = providerProtocol
            manager.localizedDescription = dsseDNSProxyManagerDescription
            manager.isEnabled = enabled
            manager.saveToPreferences { saveError in
                completion(saveError)
            }
        }
    }

    private func removeDNSProxy(completion: @escaping @Sendable (Error?) -> Void) {
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { loadError in
            if let loadError {
                completion(loadError)
                return
            }
            // ★ ONLY THE CONFIGURATION DSSE SAVED. With none saved, macOS hands back an unsaved configuration named
            // after the app, provider protocol included, and removing that fails. See DsseNetworkConfigurationRemoval.
            guard DsseNetworkConfigurationRemoval.isTheSavedDNSProxy(named: manager.localizedDescription) else {
                log("no Dsse DNS proxy configuration saved (loaded name=\(manager.localizedDescription ?? "none")); nothing to remove")
                completion(nil)
                return
            }
            manager.removeFromPreferences { removeError in
                guard let removeError else {
                    log("DNS proxy configuration REMOVED (DNS returns to the system resolvers)")
                    completion(nil)
                    return
                }
                // macOS removes this configuration itself when the extension is turned off in System Settings.
                // See DsseNetworkConfigurationRemoval.
                log("DNS proxy removal failed: \(DsseNetworkConfigurationRemoval.chain(removeError)); checking whether it is already gone")
                if DsseNetworkConfigurationRemoval.saysTheConfigurationIsAlreadyGone(removeError) {
                    log("DNS proxy configuration is already gone (macOS removed it); nothing left to remove")
                    completion(nil)
                    return
                }
                manager.loadFromPreferences { reloadError in
                    if reloadError == nil,
                       !DsseNetworkConfigurationRemoval.isTheSavedDNSProxy(named: manager.localizedDescription) {
                        log("DNS proxy configuration is already gone (not in the saved configurations); nothing left to remove")
                        completion(nil)
                        return
                    }
                    completion(removeError)
                }
            }
        }
    }

    private func disableTransparentProxy(completion: @escaping @Sendable (Error?) -> Void) {
        log("loading NETransparentProxyManager preferences for disable")
        NETransparentProxyManager.loadAllFromPreferences { managers, error in
            if let error {
                log("NETransparentProxyManager disable load failed: \(nonsecretErrorDetail(error))")
                completion(error)
                return
            }
            let matched = (managers ?? []).first { manager in
                guard let providerProtocol = manager.protocolConfiguration as? NETunnelProviderProtocol else {
                    return false
                }
                return providerProtocol.providerBundleIdentifier == dsseSystemExtensionBundleID
            }
            guard let manager = matched else {
                log("no managed Dsse transparent proxy configuration present; nothing to disable")
                completion(nil)
                return
            }
            switch manager.connection.status {
            case .connected, .connecting, .reasserting:
                log("stopping Dsse transparent proxy tunnel before disable")
                manager.connection.stopVPNTunnel()
            default:
                break
            }
            manager.isEnabled = false
            manager.saveToPreferences { saveError in
                if let saveError {
                    log("NETransparentProxyManager disable save failed: \(nonsecretErrorDetail(saveError))")
                    completion(saveError)
                    return
                }
                log("NETransparentProxyManager disabled and saved")
                completion(nil)
            }
        }
    }

    private func startRuntimeGate(manager: NETransparentProxyManager, completion: @escaping @Sendable (Error?) -> Void) {
        log("NEVPNStatusDidChange status=\(Self.connectionStatusName(manager.connection.status))")
        // The reconcile comes back here with the configuration it saved again; watch that one, once.
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager.connection,
            queue: .main
        ) { [weak self] _ in
            let status = manager.connection.status
            log("NEVPNStatusDidChange status=\(Self.connectionStatusName(status))")
            guard let self else { return }
            switch status {
            case .connected:
                // Healthy: arm the watchdog and clear the crash-loop counter.
                self.watchdogArmed = true
                self.watchdogRestartAttempts = 0
            case .connecting:
                self.startWasAttempted = true
            case .disconnected, .invalid:
                // Only after a successful connect — never during the initial configure/start sequence.
                if self.watchdogArmed {
                    self.watchdogHandleUnexpectedStop(manager: manager)
                } else if self.startWasAttempted {
                    self.retryAStartThatDidNotTake(manager: manager)
                }
            default:
                break
            }
        }

        restartRuntimeGateIfNeeded(manager: manager, completion: completion)
        startReconcilingEvery30Seconds(manager: manager)
    }

    // ★ A START THAT DID NOT TAKE IS TRIED AGAIN. A tunnel that goes connecting -> disconnected without ever
    // connecting was refused by the system — measured on a real Mac when the start was submitted while the
    // system extension was still coming up (NEAgentErrorDomain 2). Nothing retried it: the app stayed resident,
    // the proxy stayed down, and every connection left the Mac directly with nothing on screen. The watchdog
    // above does not cover it because it arms only after a first connect.
    //
    // Like the watchdog it reloads preferences first and does nothing when isEnabled is false, so a `--disable`
    // is never undone, and it stops after a few attempts.
    private func retryAStartThatDidNotTake(manager: NETransparentProxyManager) {
        guard startRetries < 6 else {
            log("start retry: the tunnel did not start after \(startRetries) attempts — leaving it down; this Mac is NOT steered")
            return
        }
        startRetries += 1
        let attempt = startRetries
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(3)) { [weak self] in
            manager.loadFromPreferences { loadError in
                guard let self, loadError == nil, manager.isEnabled, !self.watchdogArmed else { return }
                switch manager.connection.status {
                case .disconnected, .invalid:
                    log("start retry: the tunnel went down before it ever connected — attempt \(attempt) via startVPNTunnel")
                    DispatchQueue.main.async { self.submitStartVPNTunnel(manager: manager) { _ in } }
                default:
                    break
                }
            }
        }
    }

    // Restart the provider after an UNEXPECTED stop, but only if it is still supposed to be running. Reloading
    // preferences first is the critical guard: an operator/watchdog `--disable` (a separate process) sets
    // isEnabled=false in the saved preferences, and we MUST respect that — never resurrect a deliberately
    // disabled tunnel (the on-demand resurrection trap that bricked egress). Restarts are capped per window so a
    // genuinely crash-looping provider backs off instead of hot-restarting forever; region failover + lab
    // fail-open keep the machine usable while the provider comes back.
    private func watchdogHandleUnexpectedStop(manager: NETransparentProxyManager) {
        manager.loadFromPreferences { [weak self] loadError in
            guard let self else { return }
            if let loadError {
                log("watchdog: preference reload failed (\(nonsecretErrorDetail(loadError))); not restarting")
                return
            }
            guard manager.isEnabled else {
                log("watchdog: tunnel stopped and isEnabled=false (intentional disable) — not restarting")
                return
            }
            guard DsseTunnelReconcile.restartsAfterAnUnexpectedStop(
                configurationEnabled: manager.isEnabled,
                steeringBeingTurnedOff: DsseTunnelReconcile.steeringBeingTurnedOff()) else {
                log("watchdog: tunnel stopped while an administrator is turning steering off — not restarting")
                return
            }
            let now = Date()
            if now.timeIntervalSince(self.lastWatchdogRestart) > 120 {
                self.watchdogRestartAttempts = 0
            }
            guard self.watchdogRestartAttempts < 5 else {
                log("watchdog: restart cap reached in window — backing off (provider crash-looping?)")
                return
            }
            self.watchdogRestartAttempts += 1
            self.lastWatchdogRestart = now
            log("watchdog: provider stopped unexpectedly while enabled — restart attempt \(self.watchdogRestartAttempts) via startVPNTunnel")
            // ★ AT ONCE (2026-12-01). It waited 3 s, which was half of the ~6 s a Mac went unsteered after its
            // extension died (measured 2026-11-25); with the root guard closing the Mac meanwhile, it is now half of
            // the time the Mac cannot reach the network. The wait kept a restart from slipping in between an
            // administrator's stop and the configuration being saved disabled; the approval `dsse-steering off`
            // and `dsse-uninstall` leave while they run says that without waiting (checked above).
            DispatchQueue.main.async {
                self.submitStartVPNTunnel(manager: manager) { _ in }
            }
        }
    }

    private func restartRuntimeGateIfNeeded(
        manager: NETransparentProxyManager,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        switch manager.connection.status {
        case .connected, .connecting, .reasserting:
            // ★ A RUNNING TUNNEL IS LEFT RUNNING (2026-11-25, measured on a real Mac). This used to stop and start
            // it on every start of the app — each login, each install, each time launchd starts the app again —
            // and for about 1.3 s each time the Mac was not steered: a page fetched in that window came back with
            // the site's own certificate. A person could open that window at will by stopping their own copy of the
            // app. It is restarted only when the installer asked for it and it has not come up since.
            let requestedAt = DsseTunnelRestartPolicy.restartRequestedAt()
            guard DsseTunnelRestartPolicy.restartsARunningTunnel(connectedSince: manager.connection.connectedDate,
                                                                 restartRequestedAt: requestedAt) else {
                log("NE runtime gate already \(Self.connectionStatusName(manager.connection.status)); not restarting it (no restart requested since it came up)")
                if manager.connection.status == .connected {
                    // The status observer arms the watchdog on a change to connected; this tunnel was connected
                    // before anyone was watching, so arm it here.
                    watchdogArmed = true
                } else {
                    startWasAttempted = true
                }
                completion(nil)
                return
            }
            log("NE runtime gate reload requested by the installer; stopping existing tunnel before startVPNTunnel")
            manager.connection.stopVPNTunnel()
            waitForRuntimeGateStop(
                manager: manager,
                remainingPolls: runtimeGateRestartMaxPolls,
                completion: completion
            )
        case .disconnecting:
            log("NE runtime gate already disconnecting; waiting before startVPNTunnel")
            waitForRuntimeGateStop(
                manager: manager,
                remainingPolls: runtimeGateRestartMaxPolls,
                completion: completion
            )
        case .invalid, .disconnected:
            submitStartVPNTunnel(manager: manager, completion: completion)
        @unknown default:
            submitStartVPNTunnel(manager: manager, completion: completion)
        }
    }

    private func waitForRuntimeGateStop(
        manager: NETransparentProxyManager,
        remainingPolls: Int,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        let status = manager.connection.status
        switch status {
        case .invalid, .disconnected:
            log("NE runtime gate restart proceeding after status=\(Self.connectionStatusName(status))")
            submitStartVPNTunnel(manager: manager, completion: completion)
        default:
            guard remainingPolls > 0 else {
                log("NE runtime gate restart timeout; proceeding with startVPNTunnel after status=\(Self.connectionStatusName(status))")
                submitStartVPNTunnel(manager: manager, completion: completion)
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(runtimeGateRestartPollSeconds)) {
                self.waitForRuntimeGateStop(
                    manager: manager,
                    remainingPolls: remainingPolls - 1,
                    completion: completion
                )
            }
        }
    }

    private func submitStartVPNTunnel(
        manager: NETransparentProxyManager,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        let startOptions: [String: NSObject] = [
            "agent_config_path": dsseAgentConfigPath as NSString
        ]
        log("starting NE runtime gate with startVPNTunnel")
        do {
            try manager.connection.startVPNTunnel(options: startOptions)
            log("startVPNTunnel submitted; waiting for NEVPNStatusDidChange")
            completion(nil)
        } catch {
            log("NETransparentProxyManager startVPNTunnel failed: \(nonsecretErrorDetail(error))")
            completion(error)
        }
    }

    private static func manager(from managers: [NETransparentProxyManager]) -> NETransparentProxyManager {
        managers.first { manager in
            guard let providerProtocol = manager.protocolConfiguration as? NETunnelProviderProtocol else {
                return false
            }
            return providerProtocol.providerBundleIdentifier == dsseSystemExtensionBundleID
        } ?? NETransparentProxyManager()
    }

    private static func providerProtocol(from manager: NETransparentProxyManager) -> NETunnelProviderProtocol {
        if let providerProtocol = manager.protocolConfiguration as? NETunnelProviderProtocol {
            return providerProtocol
        }
        return NETunnelProviderProtocol()
    }

    private static func connectionStatusName(_ status: NEVPNStatus) -> String {
        switch status {
        case .invalid:
            return "invalid"
        case .disconnected:
            return "disconnected"
        case .connecting:
            return "connecting"
        case .connected:
            return "connected"
        case .reasserting:
            return "reasserting"
        case .disconnecting:
            return "disconnecting"
        @unknown default:
            return "unknown"
        }
    }
}

final class DsseSystemExtensionRequestDelegate: NSObject, OSSystemExtensionRequestDelegate {
    private let managerConfigurator = DsseNetworkExtensionManagerConfigurator()
    /// Set for a deactivation (uninstall) request. The completion handler is shared between activation and
    /// deactivation, and its activation path RE-CONFIGURES the NE manager — which on an uninstall would put the
    /// transparent-proxy configuration straight back after we just removed it. This flag keeps them apart.
    private var isUninstalling = false
    private var activeExtensionIsAlreadyThisOne = false
    private var activationAttempts = 0
    private static let activationAttemptLimit = 3
    /// Properties requests in flight, each with what to do with its answer (nil: the request failed). Their
    /// completion arrives through the same delegate methods as an activation's, and must not be read as one.
    private var propertiesRequestIDs = Set<ObjectIdentifier>()
    private var propertiesAnswers: [ObjectIdentifier: (Bool?) -> Void] = [:]
    private var waitingSinceLogged = false

    /// Ask macOS whether the extension this app carries is the one enabled. A properties request activates nothing.
    func checkThisVersionIsEnabled(_ answer: @escaping (Bool?) -> Void) {
        let request = OSSystemExtensionRequest.propertiesRequest(
            forExtensionWithIdentifier: dsseSystemExtensionBundleID,
            queue: .main
        )
        request.delegate = self
        propertiesRequestIDs.insert(ObjectIdentifier(request))
        propertiesAnswers[ObjectIdentifier(request)] = answer
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    /// For a copy of the app that is not at the console: ask until this version is enabled, then configure this
    /// session. The console session's copy asks for activation.
    func waitForActivationByTheConsoleSession() {
        checkThisVersionIsEnabled { [self] enabled in
            let carried = Self.embeddedExtensionVersion()
            if enabled == true {
                log("the extension \(carried.short)/\(carried.build) is enabled (activated from the console session); configuring this session")
                configureNetworkExtensionManagerThenStayResident(reason: "activated_by_the_console_session")
                return
            }
            if enabled == nil {
                log("asking which extension is installed failed; asking again in 10s")
            } else if !waitingSinceLogged {
                waitingSinceLogged = true
                log("waiting for the console session to activate the extension \(carried.short)/\(carried.build); checking every 10s")
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(10)) {
                requestDelegate.waitForActivationByTheConsoleSession()
            }
        }
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        guard let answer = propertiesAnswers.removeValue(forKey: ObjectIdentifier(request)) else { return }
        let installed = properties.map {
            DsseExtensionActivationRole.Installed(shortVersion: $0.bundleShortVersion, build: $0.bundleVersion,
                                                  enabled: $0.isEnabled, uninstalling: $0.isUninstalling)
        }
        let carried = Self.embeddedExtensionVersion()
        answer(DsseExtensionActivationRole.thisVersionIsEnabled(installed, shortVersion: carried.short, build: carried.build))
    }

    /// The version of the extension inside this app, which is the version this session should be steered by.
    private static func embeddedExtensionVersion() -> (short: String, build: String) {
        let url = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/SystemExtensions/\(dsseSystemExtensionBundleID).systemextension")
        let info = Bundle(url: url)?.infoDictionary
        return (info?["CFBundleShortVersionString"] as? String ?? "", info?["CFBundleVersion"] as? String ?? "")
    }

    func submitActivationRequest() {
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: dsseSystemExtensionBundleID,
            queue: .main
        )
        request.delegate = self

        log("submitting System Extension activation request for \(dsseSystemExtensionBundleID)")
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    /// Ask the system to unload and remove the embedded System Extension (uninstall).
    ///
    /// Deleting the .app alone does NOT remove an activated system extension — it stays registered and the OS
    /// keeps trying to run a provider whose bundle is gone. Only the containing app can request deactivation,
    /// which is why this has to live here and be invoked BEFORE the app is deleted.
    func submitDeactivationRequest() {
        let request = OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: dsseSystemExtensionBundleID,
            queue: .main
        )
        request.delegate = self
        isUninstalling = true
        log("submitting System Extension DEACTIVATION request for \(dsseSystemExtensionBundleID)")
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        log("System Extension activation is waiting for user approval")
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension replacement: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        if existing.bundleVersion == replacement.bundleVersion
            && existing.bundleShortVersion == replacement.bundleShortVersion {
            // Every launch of this app asks for activation. Replacing an extension with itself stops and
            // restarts a healthy provider — a gap in steering on every login — and the start submitted right
            // after it is the one the system refuses. The running extension is already this one.
            log("the active System Extension is already \(existing.bundleShortVersion)/\(existing.bundleVersion); not replacing it")
            activeExtensionIsAlreadyThisOne = true
            return .cancel
        }
        log("replacing existing System Extension \(existing.bundleVersion) with \(replacement.bundleVersion)")
        return .replace
    }

    func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        if propertiesRequestIDs.remove(ObjectIdentifier(request)) != nil {
            // Its answer arrived in foundProperties; one that finished without an answer is answered "unknown".
            propertiesAnswers.removeValue(forKey: ObjectIdentifier(request))?(nil)
            return
        }
        if isUninstalling {
            // Deactivation completed. Do NOT reconfigure the NE manager here — that is the activation path and
            // would reinstate the transparent-proxy configuration we are uninstalling. Just exit.
            log("System Extension DEACTIVATION completed result=\(result.rawValue) willCompleteAfterReboot=\(result == .willCompleteAfterReboot)")
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(1)) {
                terminateOnPurpose()
            }
            return
        }
        log("System Extension activation request lifecycle completed with result \(result.rawValue); registration visibility not asserted by callback")
        log("activation result classification rawValue=\(result.rawValue) completed=\(result == .completed) willCompleteAfterReboot=\(result == .willCompleteAfterReboot)")
        configureNetworkExtensionManagerThenStayResident(reason: "activation_completed")
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let nsError = error as NSError
        log("System Extension request failed: \(error.localizedDescription)")
        log("failure detail domain=\(nsError.domain) code=\(nsError.code) uninstalling=\(isUninstalling)")
        if isUninstalling {
            // The containing app is the only code that can retry deactivation. Return a failure to the
            // uninstaller so it keeps the app installed instead of stranding the registered extension.
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(1)) {
                exit(4)
            }
            return
        }
        if propertiesRequestIDs.remove(ObjectIdentifier(request)) != nil {
            log("asking which extension is installed failed (domain=\(nsError.domain) code=\(nsError.code))")
            propertiesAnswers.removeValue(forKey: ObjectIdentifier(request))?(nil)
            return
        }
        if activeExtensionIsAlreadyThisOne {
            // The request was cancelled by this app, above, because there was nothing to replace.
            activeExtensionIsAlreadyThisOne = false
            configureNetworkExtensionManagerThenStayResident(reason: "already_active")
            return
        }
        // ★ TRIED AGAIN, AND THE APP STAYS (2026-11-25, measured on a real Mac). A copy whose request failed used
        // to end itself on purpose, so launchd did not start it again and that session had no step-up pages until
        // its next login. Requests from two sessions collided that way (code 4); only the console session asks
        // now (DsseExtensionActivationRole), and a failure of its own is tried again on this schedule.
        if activationAttempts < Self.activationAttemptLimit {
            activationAttempts += 1
            let delay = 5 * activationAttempts
            log("activation will be tried again in \(delay)s (attempt \(activationAttempts + 1) of \(Self.activationAttemptLimit + 1))")
            // The process's one request delegate (this object), reached through its main-actor global.
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(delay)) {
                requestDelegate.submitActivationRequest()
            }
            return
        }
        log("activation failed \(activationAttempts + 1) times; staying resident for step-up pages without configuring the tunnel (it is configured at the next start of this app)")
    }

    private func configureNetworkExtensionManagerThenStayResident(reason: String) {
        managerConfigurator.configure { _ in
            // Do NOT terminate on success. The app stays resident (accessory, no dock icon) so it can observe the
            // provider's step-up Darwin notification and open the browser — the NE provider is root with no
            // window server and cannot. (Re-launch via `open -a` just re-activates this resident instance.)
            log("NE manager configured (\(reason)); staying resident to serve OOB step-up browser hand-off")
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
app.delegate = DsseAgentAppDelegate.shared

// Menu-bar status item + native notification for the OOB step-up ceremony (task #7). Built now so the menu-bar
// surface exists before any step-up arrives.
StepUpStatusController.shared.install()

// Retained for the whole process lifetime: OSSystemExtensionRequest.delegate is
// weak, and the configurators must outlive their async preference callbacks.
let requestDelegate = DsseSystemExtensionRequestDelegate()
let disableConfigurator = DsseNetworkExtensionManagerConfigurator()

// ★★★ THE EXIT MUST NOT BE RUN AS ROOT, AND MUST SAY SO (2026-08-29, measured on this Mac). The
// transparent-proxy configuration lives in the CONSOLE USER's Network Extension preferences; a root process
// is shown an empty list and cannot tell "there is none" from "I cannot see it". The shipped uninstaller ran
// this binary as root, was told "nothing to disable / error=none", and would then have deactivated the
// extension and deleted the app — stranding a configuration that captures every flow with no provider to
// carry it and no remaining way to remove it. See DsseNetworkConfigurationScope.
for scopedCommand in ["--uninstall", "--disable", "--enable"] where CommandLine.arguments.contains(scopedCommand) {
    var consoleStat = stat()
    let consoleOwner: uid_t? = stat("/dev/console", &consoleStat) == 0 ? consoleStat.st_uid : nil
    if let refusal = DsseNetworkConfigurationScope.refusalWhenNotTheConsoleUser(
        effectiveUID: geteuid(),
        command: scopedCommand,
        appExecutablePath: CommandLine.arguments.first ?? "/Applications/LanternDsseAgent.app/Contents/MacOS/LanternDsseAgent",
        consoleUID: DsseNetworkConfigurationScope.consoleUID(statOwnerOfDevConsole: consoleOwner)) {
        log(refusal)
        FileHandle.standardError.write(Data((refusal + "\n").utf8))
        exit(2)
    }
}

// ★ TURNING STEERING OFF NEEDS AN ADMINISTRATOR. `--disable` and `--uninstall` take this device out from under
// its organization's policy, and both ran for anyone logged in. Now: an approval root left moments ago (the
// uninstaller and the steering switch, which are run with sudo), or an administrator's authentication in the
// system's own dialog. `--enable` needs neither.
private func administratorAuthenticated(prompt: String) -> Bool {
    var ref: AuthorizationRef?
    guard AuthorizationCreate(nil, nil, [], &ref) == errAuthorizationSuccess, let ref else { return false }
    defer { AuthorizationFree(ref, [.destroyRights]) }
    return kAuthorizationRightExecute.withCString { name in
        var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
        return withUnsafeMutablePointer(to: &item) { itemPointer in
            var rights = AuthorizationRights(count: 1, items: itemPointer)
            return prompt.withCString { promptPointer in
                var promptItem = AuthorizationItem(name: kAuthorizationEnvironmentPrompt, valueLength: strlen(promptPointer),
                                                   value: UnsafeMutableRawPointer(mutating: promptPointer), flags: 0)
                return withUnsafeMutablePointer(to: &promptItem) { promptItemPointer in
                    var environment = AuthorizationEnvironment(count: 1, items: promptItemPointer)
                    let flags: AuthorizationFlags = [.interactionAllowed, .extendRights, .destroyRights]
                    return AuthorizationCopyRights(ref, &rights, &environment, flags, nil) == errAuthorizationSuccess
                }
            }
        }
    }
}

for guarded in ["--uninstall", "--disable"] where CommandLine.arguments.contains(guarded) {
    if DsseAdministratorApproval.rootApproved(command: guarded) {
        log("\(guarded): approved by root")
    } else if administratorAuthenticated(prompt: "Lantern DSSE: an administrator must approve turning this Mac's steering off.") {
        log("\(guarded): approved by an administrator's authentication")
    } else {
        let refusal = "\(guarded) REFUSED: turning this Mac's steering off needs an administrator. "
            + "Run it with sudo:  sudo \"/Library/Application Support/Dsse/bin/dsse-steering\" off   "
            + "(or, to remove the agent:  sudo \"/Library/Application Support/Dsse/bin/dsse-uninstall\")"
        log(refusal)
        exit(7)
    }
}

if CommandLine.arguments.contains("--uninstall") {
    // Full teardown, in this order: REMOVE the transparent-proxy configuration, then ask the system to
    // deactivate the extension. Order matters — only the containing app can do either, so both must happen
    // while the .app still exists. Deleting the app first strands an activated extension and a proxy config
    // whose provider can never load.
    log("DsseAgent --uninstall invoked; removing transparent proxy configuration and deactivating the extension")
    DispatchQueue.main.async {
        disableConfigurator.remove { error in
            log("configuration removal completed error=\(error.map { nonsecretErrorDetail($0) } ?? "none")")
            // ★ DEACTIVATE ONLY IF THE CONFIGURATION IS ACTUALLY GONE. Deactivating after a failed removal is
            // the same stranded state by a different route: the config stays, its provider can never load
            // again, and every flow it captures dies. Leave the extension running and let the operator retry.
            guard error == nil else {
                log("uninstall REFUSING to deactivate the extension: the transparent proxy configuration is "
                    + "still installed, and an extension deactivated under a live configuration takes this "
                    + "machine's network with it. Fix the removal and run the uninstaller again.")
                DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(1)) { exit(3) }
                return
            }
            // Hop to main before touching requestDelegate: this completion is @Sendable / nonisolated, and the
            // delegate (like the OSSystemExtensionRequest queue it uses) is main-actor isolated.
            DispatchQueue.main.async {
                requestDelegate.submitDeactivationRequest()
            }
        }
    }
} else if CommandLine.arguments.contains("--disable") {
    log("DsseAgent --disable invoked; disabling transparent proxy without GUI")
    DispatchQueue.main.async {
        disableConfigurator.disable { error in
            log("disable completed error=\(error.map { nonsecretErrorDetail($0) } ?? "none")")
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(2)) {
                if error != nil { exit(5) }
                terminateOnPurpose()
            }
        }
    }
} else if CommandLine.arguments.contains("--enable") {
    log("DsseAgent --enable invoked; enabling the installed transparent proxy and DNS proxy")
    DispatchQueue.main.async {
        disableConfigurator.enable { error in
            log("enable completed error=\(error.map { nonsecretErrorDetail($0) } ?? "none")")
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(1)) {
                if error != nil { exit(6) }
                terminateOnPurpose()
            }
        }
    }
} else {
    // ★ ONE COPY ASKS FOR ACTIVATION: THE ONE AT THE CONSOLE (2026-11-25). See DsseExtensionActivationRole.
    var consoleStat = stat()
    let consoleOwner: uid_t? = stat("/dev/console", &consoleStat) == 0 ? consoleStat.st_uid : nil
    switch DsseExtensionActivationRole.role(processUID: getuid(), consoleUID: consoleOwner) {
    case .requestsActivation:
        log("DsseAgent launch observed at the console; preparing System Extension activation request")
        DispatchQueue.main.async {
            requestDelegate.submitActivationRequest()
        }
    case .waitsForTheConsoleSession:
        log("DsseAgent launch observed in a session that is not at the console; activation is the console session's — waiting for it")
        DispatchQueue.main.async {
            requestDelegate.waitForActivationByTheConsoleSession()
        }
    }
}

// Step-up hand-off: the NE provider (root, no window server) can't open a browser, so on an egress
// authenticate/reauth flow, it writes a root-owned, user-readable session record.
// This notification contains no URL; each GUI reads only its own validated records.
private final class AuthHandoffDelivery: @unchecked Sendable {
    private let queue = DispatchQueue(label: "jp.co.lantern-networks.dsse.auth-ui-recovery")
    private let admission = DispatchSemaphore(value: 1)
    private var gate = DsseAuthUIReplayGate()
    func replay() {
        guard admission.wait(timeout: .now()) == .success else { return }
        queue.async { [self] in
            defer { admission.signal() }
            for request in DsseAuthHandoff.pending() {
                guard gate.admit(id: request.id, result: request.result, uptime: ProcessInfo.processInfo.systemUptime) else { continue }
                if let result = request.result {
                    StepUpStatusController.shared.presentAuthResult(id: request.id, result: result)
                } else if let url = URL(string: request.url) {
                    StepUpStatusController.shared.presentStepUp(url: url)
                }
            }
        }
    }
}
private let authHandoffDelivery = AuthHandoffDelivery()
private func replayAuthHandoff() { authHandoffDelivery.replay() }
CFNotificationCenterAddObserver(
    CFNotificationCenterGetDarwinNotifyCenter(),
    nil,
    { _, _, _, _, _ in
        replayAuthHandoff()
    },
    "jp.co.lantern-networks.dsse.stepup" as CFString,
    nil,
    .deliverImmediately)
// Darwin notifications are not queued while the GUI is absent. The root NE's
// session-bound records are the recovery source when the app is relaunched.
replayAuthHandoff()
// Recover a missed notification while the GUI remains running. Protected files,
// signature/origin checks and OS-session binding remain the admission boundary.
let authHandoffCatchUpTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in
    replayAuthHandoff()
    replayWarnHandoff()
}

// Warn-stage hand-off (S3, learning lifecycle): a Warn-staged East-West rule ALLOWS the flow but the provider
// writes a root-owned, originating-login-only notice and fires a payload-free Darwin notification. Non-holding —
// nothing is opened or blocked. The controller coalesces the same resource within this login session.
private func replayWarnHandoff() {
    for notice in DsseAuthHandoff.pendingWarn() {
        StepUpStatusController.shared.presentWarnNotice(destination: notice.destination, service: notice.service)
    }
}
CFNotificationCenterAddObserver(
    CFNotificationCenterGetDarwinNotifyCenter(),
    nil,
    { _, _, _, _, _ in
        replayWarnHandoff()
    },
    "jp.co.lantern-networks.dsse.warn" as CFString,
    nil,
    .deliverImmediately)
replayWarnHandoff()

app.run()
