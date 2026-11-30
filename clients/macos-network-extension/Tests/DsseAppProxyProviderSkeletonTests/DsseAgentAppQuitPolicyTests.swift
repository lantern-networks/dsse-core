import Carbon
import XCTest
@testable import DsseAppProxyProviderSkeleton

/// The resident agent app ends only when the session ends or when it ends itself on purpose. A quit request from
/// the person at the keyboard (a menu, ⌘Q, `osascript -e 'quit app …'`, Activity Monitor's Quit) is refused.
final class DsseAgentAppQuitPolicyTests: XCTestCase {
    func testTheCodesAreTheOnesMacOSSends() {
        XCTAssertEqual(DsseAgentAppQuitPolicy.quitReasonKeyword, UInt32(kAEQuitReason))
        XCTAssertEqual(DsseAgentAppQuitPolicy.sessionEndingQuitReasons, Set([
            UInt32(kAELogOut), UInt32(kAEReallyLogOut), UInt32(kAEShowRestartDialog),
            UInt32(kAEShowShutdownDialog), UInt32(kAERestart), UInt32(kAEShutDown),
        ]))
    }

    func testAQuitRequestFromThePersonIsRefused() {
        XCTAssertFalse(DsseAgentAppQuitPolicy.allowsTermination(onPurpose: false, sessionEnding: false, quitReason: nil))
        // A plain quit event carries no reason, or one that is not about the session.
        XCTAssertFalse(DsseAgentAppQuitPolicy.allowsTermination(onPurpose: false, sessionEnding: false,
                                                                quitReason: UInt32(kAEQuitApplication)))
    }

    func testTheSessionEndingIsNeverHeldUp() {
        for reason in DsseAgentAppQuitPolicy.sessionEndingQuitReasons {
            XCTAssertTrue(DsseAgentAppQuitPolicy.allowsTermination(onPurpose: false, sessionEnding: false, quitReason: reason))
        }
        XCTAssertTrue(DsseAgentAppQuitPolicy.allowsTermination(onPurpose: false, sessionEnding: true, quitReason: nil))
    }

    func testTheAppsOwnDeliberateEndGoesThrough() {
        XCTAssertTrue(DsseAgentAppQuitPolicy.allowsTermination(onPurpose: true, sessionEnding: false, quitReason: nil))
    }

    /// The menu offers no way to quit, and every deliberate end in the app goes through the one function that
    /// marks it as deliberate — an unmarked `terminate` would be refused, and a command mode would hang.
    func testTheAppHasNoQuitItemAndEveryDeliberateEndIsMarked() throws {
        let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Sources/DsseAgentAppExecutable")
        let menu = try String(contentsOf: sources.appendingPathComponent("StepUpStatusController.swift"), encoding: .utf8)
        XCTAssertFalse(menu.contains("NSApplication.terminate"), "the status menu offers a way to quit the app")

        let main = try String(contentsOf: sources.appendingPathComponent("main.swift"), encoding: .utf8)
        XCTAssertEqual(main.components(separatedBy: "NSApplication.shared.terminate(nil)").count - 1, 1)
        let helper = try XCTUnwrap(main.range(of: "private func terminateOnPurpose() {"))
        let call = try XCTUnwrap(main.range(of: "NSApplication.shared.terminate(nil)"))
        XCTAssertTrue(call.lowerBound > helper.upperBound
                      && main[helper.upperBound..<call.lowerBound].contains("endingOnPurpose = true")
                      && !main[helper.upperBound..<call.lowerBound].contains("\n}"),
                      "the only terminate call is not the one inside terminateOnPurpose")
        XCTAssertTrue(main.contains("app.delegate = DsseAgentAppDelegate.shared"), "the quit refusal is never installed")
    }
}
