import XCTest
@testable import DsseAppProxyProviderSkeleton

/// Starting the agent app does not restart a running tunnel; only the installer's request does, once.
final class DsseTunnelRestartPolicyTests: XCTestCase {
    private let earlier = Date(timeIntervalSince1970: 1_800_000_000)
    private var later: Date { earlier.addingTimeInterval(60) }

    func testWithoutARequestARunningTunnelIsLeftRunning() {
        XCTAssertFalse(DsseTunnelRestartPolicy.restartsARunningTunnel(connectedSince: earlier, restartRequestedAt: nil))
        XCTAssertFalse(DsseTunnelRestartPolicy.restartsARunningTunnel(connectedSince: nil, restartRequestedAt: nil))
    }

    func testARequestMadeAfterTheTunnelCameUpRestartsIt() {
        XCTAssertTrue(DsseTunnelRestartPolicy.restartsARunningTunnel(connectedSince: earlier, restartRequestedAt: later))
        XCTAssertTrue(DsseTunnelRestartPolicy.restartsARunningTunnel(connectedSince: nil, restartRequestedAt: later))
    }

    /// The first app to start after an install restarts the tunnel; the copies in the other signed-in sessions,
    /// and every later start, find it came up after the request and leave it.
    func testATunnelThatCameUpAfterTheRequestIsNotRestartedAgain() {
        XCTAssertFalse(DsseTunnelRestartPolicy.restartsARunningTunnel(connectedSince: later, restartRequestedAt: earlier))
    }

    func testARequestFileAnyoneButRootWroteIsNoRequest() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("tunnel_restart_requested")
        try "2026-11-25T04:00:00Z\n".write(to: file, atomically: true, encoding: .utf8)
        XCTAssertNotEqual(getuid(), 0, "this check needs a test run that is not root")
        XCTAssertNil(DsseTunnelRestartPolicy.restartRequestedAt(path: file.path))
        XCTAssertNil(DsseTunnelRestartPolicy.restartRequestedAt(path: dir.appendingPathComponent("absent").path))
    }

    /// The app asks the policy before it stops a running tunnel, and a failed activation no longer ends the app.
    func testTheAppAsksBeforeStoppingAndStaysAfterAFailedActivation() throws {
        let main = try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/DsseAgentAppExecutable/main.swift"), encoding: .utf8)
        // Inside the function every start of the app goes through (removal and disable stop the tunnel elsewhere).
        let start = try XCTUnwrap(main.range(of: "private func restartRuntimeGateIfNeeded("))
        let next = try XCTUnwrap(main[start.upperBound...].range(of: "\n    private func "))
        let restart = main[start.upperBound..<next.lowerBound]
        let ask = try XCTUnwrap(restart.range(of: "DsseTunnelRestartPolicy.restartsARunningTunnel("))
        let stop = try XCTUnwrap(restart.range(of: "manager.connection.stopVPNTunnel()"))
        XCTAssertLessThan(ask.lowerBound, stop.lowerBound, "the running tunnel is stopped before the policy is asked")
        XCTAssertEqual(restart.components(separatedBy: "manager.connection.stopVPNTunnel()").count - 1, 1)
        // A tunnel left running was connected before anyone watched it change, so the watchdog is armed here —
        // otherwise a provider that dies later is never started again.
        let leftRunning = restart[ask.upperBound..<stop.lowerBound]
        XCTAssertTrue(leftRunning.contains("watchdogArmed = true"), "a tunnel left running is not watched")

        let failure = try XCTUnwrap(main.range(of: "func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {"))
        let body = main[failure.upperBound...].prefix { _ in true }
        let end = try XCTUnwrap(body.range(of: "\n    }\n"))
        let handler = body[..<end.lowerBound]
        let afterUninstall = try XCTUnwrap(handler.range(of: "if activeExtensionIsAlreadyThisOne {"))
        let activationPath = handler[afterUninstall.lowerBound...]
        XCTAssertFalse(activationPath.contains("terminate"), "a failed activation ends the app, so launchd will not start it again")
        XCTAssertFalse(activationPath.contains("exit("), "a failed activation ends the app, so launchd will not start it again")
        XCTAssertTrue(activationPath.contains("submitActivationRequest()"), "a failed activation is not tried again")
    }
}
