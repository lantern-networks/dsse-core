import XCTest
@testable import DsseAppProxyProviderSkeleton

// 2026-12-06: the Mac's signed policy named the organization's next inspection root within a minute, and the
// Mac took the distribution carrying it only when its tunnel was restarted seventeen minutes later — its own
// schedule would have been six hours. These pin when the distribution check is brought forward.
final class ADistributionTheDeploymentAnnouncesIsTakenNowTests: XCTestCase {
    private let old = "6b425385abd67a9cbbefa241718c6a46d9894c5716dc4a79ff024c99ecc81eaa"
    private let new = "af2b369f2148e8f213b342b4dd421c64ad1d6a79d53201dd9b2a12b49038fd86"
    private let t0 = Date(timeIntervalSince1970: 1_796_521_700)

    func testARootTheDistributionDoesNotCarryBringsTheCheckForward() {
        XCTAssertTrue(DsseADistributionTheDeploymentAnnounces.isNotTheOneInForce(announced: [old, new], adopted: [old]))
        XCTAssertTrue(DsseADistributionTheDeploymentAnnounces.bringForward(
            announced: [old, new], adopted: [old], lastAskedFor: nil, lastAskedAt: nil, now: t0))
    }

    func testARootNoLongerAnnouncedBringsItForwardToo() {
        // After the switch the earlier root is retired from the announcement; the distribution that drops it is
        // the next one the gates ask about.
        XCTAssertTrue(DsseADistributionTheDeploymentAnnounces.isNotTheOneInForce(announced: [new], adopted: [old, new]))
    }

    func testTheSameRootsInAnotherOrderOrSpellingDoNot() {
        XCTAssertFalse(DsseADistributionTheDeploymentAnnounces.isNotTheOneInForce(
            announced: [new.uppercased(), old], adopted: [old, new]))
        XCTAssertFalse(DsseADistributionTheDeploymentAnnounces.isNotTheOneInForce(
            announced: ["AF:2B:36:9F:21:48:E8:F2:13:B3:42:B4:DD:42:1C:64:AD:1D:6A:79:D5:32:01:DD:9B:2A:12:B4:90:38:FD:86"],
            adopted: [new]))
    }

    func testAnAnnouncementThatNamesNothingIsNoSignal() {
        XCTAssertFalse(DsseADistributionTheDeploymentAnnounces.isNotTheOneInForce(announced: [], adopted: [old]))
        XCTAssertFalse(DsseADistributionTheDeploymentAnnounces.isNotTheOneInForce(announced: ["  "], adopted: [old]))
    }

    func testTheSameAnnouncementIsNotAskedAboutEveryMinute() {
        XCTAssertFalse(DsseADistributionTheDeploymentAnnounces.bringForward(
            announced: [old, new], adopted: [old], lastAskedFor: [new, old], lastAskedAt: t0,
            now: t0.addingTimeInterval(60)))
    }

    func testItIsAskedAgainAfterAWhileSoOneFailedFetchDoesNotWaitSixHours() {
        XCTAssertTrue(DsseADistributionTheDeploymentAnnounces.bringForward(
            announced: [old, new], adopted: [old], lastAskedFor: [old, new], lastAskedAt: t0,
            now: t0.addingTimeInterval(DsseADistributionTheDeploymentAnnounces.askAgainAfter)))
    }

    func testADifferentAnnouncementIsAskedAboutAtOnce() {
        let third = String(repeating: "c", count: 64)
        XCTAssertTrue(DsseADistributionTheDeploymentAnnounces.bringForward(
            announced: [new, third], adopted: [new], lastAskedFor: [old, new], lastAskedAt: t0,
            now: t0.addingTimeInterval(5)))
    }

    func testNothingIsAskedWhenTheDistributionInForceCarriesWhatIsAnnounced() {
        XCTAssertFalse(DsseADistributionTheDeploymentAnnounces.bringForward(
            announced: [old, new], adopted: [new, old], lastAskedFor: nil, lastAskedAt: nil, now: t0))
    }
}
