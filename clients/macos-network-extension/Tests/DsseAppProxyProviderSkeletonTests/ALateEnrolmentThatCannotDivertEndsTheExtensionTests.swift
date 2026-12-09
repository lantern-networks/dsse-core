import XCTest
@testable import DsseAppProxyProviderSkeleton

// A first enrolment that gets through late and then cannot divert this Mac's flows must not leave an enrolled Mac
// sending everything direct with nothing trying again: the extension tells the guard it carries, and ends.
final class ALateEnrolmentThatCannotDivertEndsTheExtensionTests: XCTestCase {
    private func provider() throws -> String {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Sources/DsseAppProxyProviderSkeleton")
        return try String(contentsOf: root.appendingPathComponent("DsseAppProxyProvider.swift"), encoding: .utf8)
    }

    func testTheLateEnrolmentsFailureIsRecoveredFrom() throws {
        let source = try provider()
        let retry = try XCTUnwrap(source.range(of: "rearmPhase: \"rearm_after_late_enrolment\""))
        let handler = source[retry.upperBound...].prefix(900)
        XCTAssertTrue(handler.contains("guard let error else { return }"), "a late enrolment that steers must go on")
        XCTAssertTrue(handler.contains("self?.recoverFromLateSteeringFailure("),
                      "a late enrolment that cannot divert flows is only logged: the Mac goes on unsteered")
    }

    // It tells the guard it CANNOT carry (not that it steers), ends only on the guard's answer, never says it was
    // told to stop, and between attempts tries the settings again.
    func testItEndsOnlyOnTheGuardsAnswerAndTriesTheSettingsAgainMeanwhile() throws {
        let source = try provider()
        let start = try XCTUnwrap(source.range(of: "private func recoverFromLateSteeringFailure("))
        let rest = source[start.upperBound...]
        let end = try XCTUnwrap(rest.range(of: "public override func stopProxy"))
        let body = String(rest[..<end.lowerBound])
        XCTAssertTrue(body.contains("DsseSteeringGuardClient.State.cannotCarry(failOpen: failOpenArmed"))
        let heard = try XCTUnwrap(body.range(of: "if steeringGuard.sayUntilHeard(cannot"))
        let ended = try XCTUnwrap(body.range(of: "exit(EXIT_FAILURE)"))
        let again = try XCTUnwrap(body.range(of: "rearmPhase: \"retry_after_late_enrolment\""))
        XCTAssertLessThan(heard.lowerBound, ended.lowerBound)
        XCTAssertLessThan(ended.lowerBound, again.lowerBound, "the settings are tried again only when the guard did not answer")
        XCTAssertEqual(body.components(separatedBy: "exit(").count - 1, 1, "there is a way to end without the guard's answer")
        XCTAssertFalse(body.contains(".stopping("))
        XCTAssertFalse(body.contains(".steering("), "it must not claim to carry what it cannot")
    }

    // What the guard hears is the line it closes a fail-closed Mac on, when it hears it.
    func testTheLineIsTheOneTheGuardClosesOn() {
        XCTAssertEqual(DsseSteeringGuardClient.State.cannotCarry(failOpen: false, version: "0.5.1+1").line,
                       "cannot_carry fail_open=false version=0.5.1+1")
        XCTAssertEqual(DsseSteeringGuardClient.State.cannotCarry(failOpen: true).line, "cannot_carry fail_open=true")
    }
}
