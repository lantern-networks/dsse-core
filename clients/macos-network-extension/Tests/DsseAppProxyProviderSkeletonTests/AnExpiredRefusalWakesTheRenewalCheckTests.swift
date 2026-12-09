import XCTest
@testable import DsseAppProxyProviderSkeleton

// E22 on the Mac: the door saying this device's certificate has expired brings the renewal check forward, at most
// once a minute, and no other refusal does. See DsseExpiredRefusalWake.
final class AnExpiredRefusalWakesTheRenewalCheckTests: XCTestCase {
    final class Clock: @unchecked Sendable { var t = Date(timeIntervalSince1970: 1_796_000_000) }

    func testOnlyAnExpiredRefusalWakesTheCheck() {
        var woken = 0
        let wake = DsseExpiredRefusalWake(minimumSpacing: 60) { woken += 1 }
        for other: OSStatus in [-9825, -9832, -9834, -9835, -9836, 0, -9806] {
            XCTAssertFalse(wake.note(other), "refusal \(other) woke the renewal check; only an expired certificate should")
        }
        XCTAssertEqual(woken, 0)
        XCTAssertTrue(wake.note(-9833))
        XCTAssertEqual(woken, 1)
    }

    func testEightyOneRefusalsInAMinuteWakeItOnceAndTheNextMinuteAgain() {
        let clock = Clock()
        var woken = 0
        let wake = DsseExpiredRefusalWake(minimumSpacing: 60, now: { clock.t }) { woken += 1 }
        for _ in 0..<81 {
            wake.note(-9833)
            clock.t = clock.t.addingTimeInterval(0.7)
        }
        XCTAssertEqual(woken, 1, "a refusal heard every probe must not reschedule the check every probe")
        clock.t = clock.t.addingTimeInterval(10)
        XCTAssertTrue(wake.note(-9833), "a minute after the last wake, the next expired refusal wakes it again")
        XCTAssertEqual(woken, 2)
    }

    // The wake is only real if the provider gives it the probe's refusals and it calls the scheduler.
    func testTheProviderHandsTheProbesRefusalsToTheWakeAndTheWakeToTheScheduler() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Sources/DsseAppProxyProviderSkeleton")
        let provider = try String(contentsOf: root.appendingPathComponent("DsseAppProxyProvider.swift"), encoding: .utf8)
        let made = try XCTUnwrap(provider.range(of: "let expiredRefusalWake = DsseExpiredRefusalWake {"),
                                 "the provider does not make the wake")
        let body = provider[made.upperBound...].prefix(400)
        XCTAssertTrue(body.contains("certificateRenewalScheduler?.checkSoon(reason: \"door_says_certificate_expired\")"),
                      "the wake does not bring the renewal check forward")
        XCTAssertTrue(provider.contains("onRefusal: { expiredRefusalWake.note($0) }"),
                      "the region probe's refusals never reach the wake")
        let probe = try String(contentsOf: root.appendingPathComponent("DsseRegionTCPProbe.swift"), encoding: .utf8)
        let denial = try XCTUnwrap(probe.range(of: "case .tls(let status) where Self.isAdmissionDenial(status):"))
        XCTAssertTrue(probe[denial.upperBound...].prefix(300).contains("onRefusal?(status)"),
                      "the probe does not report the refusal it heard")
    }
}
