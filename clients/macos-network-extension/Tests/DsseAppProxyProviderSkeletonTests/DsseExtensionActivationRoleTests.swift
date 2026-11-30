import XCTest
@testable import DsseAppProxyProviderSkeleton

/// Only the copy of the app at the console asks macOS to activate the extension; the others wait for it.
final class DsseExtensionActivationRoleTests: XCTestCase {
    func testTheConsoleSessionAsksAndTheOthersWait() {
        XCTAssertEqual(DsseExtensionActivationRole.role(processUID: 501, consoleUID: 501), .requestsActivation)
        XCTAssertEqual(DsseExtensionActivationRole.role(processUID: 502, consoleUID: 501), .waitsForTheConsoleSession)
    }

    /// At the login window (console owned by root) or when the console cannot be read, no session is in front,
    /// and two background sessions asking at once is the collision this avoids.
    func testNobodyAsksWhenNobodyIsAtTheConsole() {
        XCTAssertEqual(DsseExtensionActivationRole.role(processUID: 502, consoleUID: 0), .waitsForTheConsoleSession)
        XCTAssertEqual(DsseExtensionActivationRole.role(processUID: 502, consoleUID: nil), .waitsForTheConsoleSession)
        // A copy running as root (never a login item, but a hand-run one) is not "at the console" because root owns
        // the login window's console.
        XCTAssertEqual(DsseExtensionActivationRole.role(processUID: 0, consoleUID: 0), .waitsForTheConsoleSession)
    }

    func testOnlyThisVersionEnabledEndsTheWait() {
        typealias I = DsseExtensionActivationRole.Installed
        let carried = (short: "0.5.0", build: "20261125051443")
        func enabled(_ installed: [I]) -> Bool {
            DsseExtensionActivationRole.thisVersionIsEnabled(installed, shortVersion: carried.short, build: carried.build)
        }
        XCTAssertTrue(enabled([I(shortVersion: "0.5.0", build: "20261125051443", enabled: true, uninstalling: false)]))
        // The older version still running: the console copy has not replaced it yet.
        XCTAssertFalse(enabled([I(shortVersion: "0.5.0", build: "20261125042210", enabled: true, uninstalling: false)]))
        // This version awaiting approval, or this version on its way out.
        XCTAssertFalse(enabled([I(shortVersion: "0.5.0", build: "20261125051443", enabled: false, uninstalling: false)]))
        XCTAssertFalse(enabled([I(shortVersion: "0.5.0", build: "20261125051443", enabled: true, uninstalling: true)]))
        XCTAssertFalse(enabled([]))
        XCTAssertTrue(enabled([I(shortVersion: "0.5.0", build: "20261125034513", enabled: false, uninstalling: true),
                               I(shortVersion: "0.5.0", build: "20261125051443", enabled: true, uninstalling: false)]))
    }

    /// The app's launch decides by this role, and a session that waits never submits an activation request.
    func testTheAppAsksOnlyFromTheConsoleSession() throws {
        let main = try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/DsseAgentAppExecutable/main.swift"), encoding: .utf8)
        let launch = try XCTUnwrap(main.range(of: "switch DsseExtensionActivationRole.role(processUID: getuid(), consoleUID: consoleOwner) {"))
        let rest = main[launch.upperBound...]
        let asks = try XCTUnwrap(rest.range(of: "case .requestsActivation:"))
        let waits = try XCTUnwrap(rest.range(of: "case .waitsForTheConsoleSession:"))
        XCTAssertLessThan(asks.lowerBound, waits.lowerBound)
        let waitBranch = rest[waits.upperBound...].prefix(400)
        XCTAssertTrue(waitBranch.contains("waitForActivationByTheConsoleSession()"))
        XCTAssertFalse(waitBranch.contains("submitActivationRequest()"), "a session not at the console asks for activation")
        // The launch path submits activation in exactly one place.
        let launchPath = main[main.range(of: "// ★ ONE COPY ASKS FOR ACTIVATION")!.lowerBound...].prefix(1200)
        XCTAssertEqual(launchPath.components(separatedBy: "submitActivationRequest()").count - 1, 1)
        // A properties request's completion is not mistaken for an activation's.
        let finished = try XCTUnwrap(main.range(of: "didFinishWithResult result: OSSystemExtensionRequest.Result\n    ) {"))
        XCTAssertTrue(main[finished.upperBound...].prefix(300).contains("if propertiesRequestIDs.remove(ObjectIdentifier(request)) != nil {"))
    }
}
