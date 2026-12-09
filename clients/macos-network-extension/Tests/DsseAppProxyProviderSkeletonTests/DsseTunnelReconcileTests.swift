import NetworkExtension
import XCTest
@testable import DsseAppProxyProviderSkeleton

/// A tunnel that is down while its configuration is enabled is started again, on a timer as well as on a change.
final class DsseTunnelReconcileTests: XCTestCase {
    func testADownTunnelWhoseConfigurationIsEnabledIsStarted() {
        XCTAssertTrue(DsseTunnelReconcile.startsTheTunnel(configurationEnabled: true, status: .disconnected))
        XCTAssertTrue(DsseTunnelReconcile.startsTheTunnel(configurationEnabled: true, status: .invalid))
    }

    func testARunningOrMovingTunnelIsLeftAlone() {
        for status: NEVPNStatus in [.connected, .connecting, .reasserting, .disconnecting] {
            XCTAssertFalse(DsseTunnelReconcile.startsTheTunnel(configurationEnabled: true, status: status))
        }
    }

    /// `dsse-steering off` turns the configuration off; that is never undone from here.
    func testAConfigurationTurnedOffOnPurposeStaysOff() {
        XCTAssertFalse(DsseTunnelReconcile.startsTheTunnel(configurationEnabled: false, status: .disconnected))
        XCTAssertFalse(DsseTunnelReconcile.startsTheTunnel(configurationEnabled: false, status: .invalid))
    }

    /// The app starts the timer with the runtime gate. Each look reads the saved configurations; a configuration
    /// that no longer exists (the uninstaller removed it) is never re-created; an enabled one whose tunnel is down
    /// is saved again and then started — a start alone did nothing after the extension was turned off and on.
    func testTheAppReconcilesOnATimerFromTheSavedConfiguration() throws {
        let main = try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/DsseAgentAppExecutable/main.swift"), encoding: .utf8)
        let gate = try XCTUnwrap(main.range(of: "private func startRuntimeGate(manager: NETransparentProxyManager"))
        let gateBody = main[gate.upperBound...].prefix(2400)
        XCTAssertTrue(gateBody.contains("startReconcilingEvery30Seconds(manager: manager)"), "the runtime gate never starts the reconcile")
        XCTAssertTrue(gateBody.contains("NotificationCenter.default.removeObserver(statusObserver)"),
                      "each pass through the gate adds another status observer, and the watchdog fires once per observer")

        let timer = try XCTUnwrap(main.range(of: "private func startReconcilingEvery30Seconds(manager: NETransparentProxyManager) {"))
        XCTAssertTrue(main[timer.upperBound...].prefix(400).contains("withTimeInterval: DsseTunnelReconcile.interval, repeats: true"))

        let once = try XCTUnwrap(main.range(of: "private func reconcileOnce() {"))
        // Up to the next member, private or not (configure(), which may create a configuration, follows it).
        let rest = main[once.upperBound...]
        let ends = ["\n    private func ", "\n    func "].compactMap { rest.range(of: $0)?.lowerBound }
        let body = main[once.upperBound..<(try XCTUnwrap(ends.min()))]
        let load = try XCTUnwrap(body.range(of: "NETransparentProxyManager.loadAllFromPreferences"))
        let absent = try XCTUnwrap(body.range(of: "guard let manager = existing else {"))
        let decide = try XCTUnwrap(body.range(of: "DsseTunnelReconcile.startsTheTunnel(configurationEnabled: manager.isEnabled, status: status)"))
        let save = try XCTUnwrap(body.range(of: "manager.saveToPreferences"))
        let start = try XCTUnwrap(body.range(of: "self.startRuntimeGate(manager: manager)"))
        XCTAssertLessThan(load.lowerBound, absent.lowerBound)
        XCTAssertLessThan(absent.lowerBound, decide.lowerBound)
        XCTAssertLessThan(decide.lowerBound, save.lowerBound)
        XCTAssertLessThan(save.lowerBound, start.lowerBound)
        XCTAssertFalse(body.contains("Self.manager(from:"), "the reconcile creates a configuration on its own")
        XCTAssertFalse(body.contains("NETransparentProxyManager()"), "the reconcile creates a configuration on its own")
        XCTAssertTrue(body.contains("self.recreateAMissingConfigurationIfSafe()"), "a configuration macOS removed is never made again")

        // A missing configuration is made again only through the checks.
        let safe = try XCTUnwrap(main.range(of: "private func recreateAMissingConfigurationIfSafe() {"))
        let safeBody = main[safe.upperBound...].prefix(900)
        let held = try XCTUnwrap(safeBody.range(of: "guard !DsseTunnelReconcile.steeringBeingTurnedOff() else { return }"))
        let asked = try XCTUnwrap(safeBody.range(of: "requestDelegate.checkThisVersionIsEnabled"))
        let decided = try XCTUnwrap(safeBody.range(of: "DsseTunnelReconcile.recreatesAMissingConfiguration("))
        let made = try XCTUnwrap(safeBody.range(of: "configure { _ in }"))
        XCTAssertLessThan(held.lowerBound, asked.lowerBound)
        XCTAssertLessThan(asked.lowerBound, decided.lowerBound)
        XCTAssertLessThan(decided.lowerBound, made.lowerBound)
        XCTAssertEqual(main.components(separatedBy: "self.recreateAMissingConfigurationIfSafe()").count - 1, 1)
    }

    func testAMissingConfigurationIsMadeAgainOnlyWhileThisExtensionIsEnabledAndNobodyIsTurningSteeringOff() {
        XCTAssertTrue(DsseTunnelReconcile.recreatesAMissingConfiguration(thisExtensionEnabled: true, steeringBeingTurnedOff: false))
        XCTAssertFalse(DsseTunnelReconcile.recreatesAMissingConfiguration(thisExtensionEnabled: false, steeringBeingTurnedOff: false))
        XCTAssertFalse(DsseTunnelReconcile.recreatesAMissingConfiguration(thisExtensionEnabled: true, steeringBeingTurnedOff: true))
    }

    func testTheUninstallerAndTheSteeringSwitchHoldItBack() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        XCTAssertFalse(DsseTunnelReconcile.steeringBeingTurnedOff(directory: dir.path))
        for command in ["uninstall", "disable"] {
            let file = dir.appendingPathComponent(command)
            try Data().write(to: file)
            XCTAssertTrue(DsseTunnelReconcile.steeringBeingTurnedOff(directory: dir.path), command)
            try FileManager.default.removeItem(at: file)
        }
        try Data().write(to: dir.appendingPathComponent("enable"))
        XCTAssertFalse(DsseTunnelReconcile.steeringBeingTurnedOff(directory: dir.path), "turning steering on holds nothing back")
    }

    func testTheWatchdogRestartsOnlyAnEnabledTunnelNobodyIsTurningOff() {
        XCTAssertTrue(DsseTunnelReconcile.restartsAfterAnUnexpectedStop(configurationEnabled: true, steeringBeingTurnedOff: false))
        XCTAssertFalse(DsseTunnelReconcile.restartsAfterAnUnexpectedStop(configurationEnabled: false, steeringBeingTurnedOff: false))
        XCTAssertFalse(DsseTunnelReconcile.restartsAfterAnUnexpectedStop(configurationEnabled: true, steeringBeingTurnedOff: true))
    }

    /// The watchdog restarts at once (2026-12-01): no wait between the unexpected stop and the start, and the
    /// administrator's approval is read before the start — the wait it replaces was what kept a restart out of an
    /// administrator's stop.
    func testTheWatchdogRestartsAtOnceAndNotDuringAnAdministratorsStop() throws {
        let main = try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/DsseAgentAppExecutable/main.swift"), encoding: .utf8)
        let start = try XCTUnwrap(main.range(of: "private func watchdogHandleUnexpectedStop(manager: NETransparentProxyManager) {"))
        let rest = main[start.upperBound...]
        let body = main[start.upperBound..<(try XCTUnwrap(rest.range(of: "\n    private func ")?.lowerBound))]
        let held = try XCTUnwrap(body.range(of: "DsseTunnelReconcile.restartsAfterAnUnexpectedStop("))
        let approval = try XCTUnwrap(body.range(of: "DsseTunnelReconcile.steeringBeingTurnedOff()"))
        let started = try XCTUnwrap(body.range(of: "self.submitStartVPNTunnel(manager: manager)"))
        XCTAssertLessThan(held.lowerBound, started.lowerBound)
        XCTAssertLessThan(approval.lowerBound, started.lowerBound)
        XCTAssertFalse(body.contains("asyncAfter"), "the watchdog waits before restarting")
    }
}
