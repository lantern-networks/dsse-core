import XCTest
@testable import DsseAppProxyProviderSkeleton

final class DsseAuthBrowserLaunchQueueTests: XCTestCase {
    func testNewRevocationChallengeOpensWithinTwoMinutesOfPreviousLogin() {
        var queue = DsseAuthBrowserLaunchQueue()
        XCTAssertTrue(queue.enqueue(id: "initial", uptime: 100))
        XCTAssertEqual(queue.next(uptime: 100), "initial")
        // Do not depend on receiving the previous mux completion event.
        XCTAssertTrue(queue.enqueue(id: "revoked", uptime: 176))
        XCTAssertEqual(queue.next(uptime: 176), "revoked")
        XCTAssertNil(queue.next(uptime: 178))
    }

    func testBurstIsDeferredInOrderAndDuplicatesDoNotReopen() {
        var queue = DsseAuthBrowserLaunchQueue()
        for id in ["one", "two", "three"] { XCTAssertTrue(queue.enqueue(id: id, uptime: 100)) }
        XCTAssertEqual(queue.next(uptime: 100), "one")
        XCTAssertFalse(queue.enqueue(id: "one", uptime: 101))
        XCTAssertNil(queue.next(uptime: 101.999))
        XCTAssertEqual(queue.next(uptime: 102), "two")
        XCTAssertEqual(queue.next(uptime: 104), "three")
        XCTAssertNil(queue.next(uptime: 106))
    }

    func testManualAttemptOrResultCancelsQueuedAutomaticOpening() {
        var queue = DsseAuthBrowserLaunchQueue()
        XCTAssertTrue(queue.enqueue(id: "manual", uptime: 100))
        queue.markAttempted(id: "manual", uptime: 100)
        XCTAssertNil(queue.next(uptime: 102))
        XCTAssertTrue(queue.enqueue(id: "already-resumed", uptime: 103))
        queue.remove(id: "already-resumed")
        XCTAssertNil(queue.next(uptime: 104))
    }

    func testExpiryDoesNotRenewOnDuplicateOrAfterFailedOpening() {
        var queue = DsseAuthBrowserLaunchQueue()
        XCTAssertTrue(queue.enqueue(id: "blocker", uptime: 0))
        XCTAssertTrue(queue.enqueue(id: "waiting", uptime: 0))
        XCTAssertEqual(queue.next(uptime: 119), "blocker")
        XCTAssertFalse(queue.enqueue(id: "waiting", uptime: 119.5))
        XCTAssertNil(queue.next(uptime: 121))
    }

    func testBoundAndMalformedMonotonicTimes() {
        var queue = DsseAuthBrowserLaunchQueue()
        XCTAssertFalse(queue.enqueue(id: "", uptime: 1))
        XCTAssertFalse(queue.enqueue(id: "invalid", uptime: .nan))
        XCTAssertFalse(queue.enqueue(id: "invalid", uptime: -1))
        for i in 0..<32 { XCTAssertTrue(queue.enqueue(id: String(i), uptime: 100)) }
        XCTAssertFalse(queue.enqueue(id: "overflow", uptime: 101))
        XCTAssertEqual(queue.next(uptime: 100), "0")
        XCTAssertNil(queue.next(uptime: .infinity))
        XCTAssertNil(queue.next(uptime: 99))
        XCTAssertNil(queue.next(uptime: 221))
        XCTAssertTrue(queue.enqueue(id: "fresh", uptime: 222))
        XCTAssertEqual(queue.next(uptime: 222), "fresh")
    }
    // A browser opens two connections to one page; both are held and each is its own request. One sign-in
    // releases both, so the second opens no tab of its own.
    func testTwoRequestsForOneSignInArrivingTogetherOpenOneTab() {
        var queue = DsseAuthBrowserLaunchQueue()
        XCTAssertTrue(queue.enqueue(id: "first", ceremony: "wiki", uptime: 100))
        XCTAssertTrue(queue.enqueue(id: "second", ceremony: "wiki", uptime: 100.1))
        XCTAssertEqual(queue.next(uptime: 100.1), "first")
        XCTAssertNil(queue.next(uptime: 103))
        XCTAssertNil(queue.next(uptime: 129))
        XCTAssertFalse(queue.enqueue(id: "second", ceremony: "wiki", uptime: 104), "a repeated request reopened")
        // The first one's result arrives; the second is not opened afterwards either.
        queue.remove(id: "first")
        XCTAssertNil(queue.next(uptime: 131))
    }

    func testRequestsForDifferentSignInsStillEachOpen() {
        var queue = DsseAuthBrowserLaunchQueue()
        XCTAssertTrue(queue.enqueue(id: "wiki", ceremony: "return_to=wiki", uptime: 100))
        XCTAssertTrue(queue.enqueue(id: "git", ceremony: "return_to=git", uptime: 100.1))
        XCTAssertEqual(queue.next(uptime: 100.1), "wiki")
        XCTAssertEqual(queue.next(uptime: 102.1), "git")
    }

    // A challenge for the same destination after a revocation comes after the sign-in it follows, not with it,
    // and opens its own tab even if the earlier result never arrived.
    func testALaterRequestForTheSameSignInStillOpens() {
        var queue = DsseAuthBrowserLaunchQueue()
        XCTAssertTrue(queue.enqueue(id: "initial", ceremony: "wiki", uptime: 100))
        XCTAssertEqual(queue.next(uptime: 100), "initial")
        XCTAssertTrue(queue.enqueue(id: "revoked", ceremony: "wiki", uptime: 100 + DsseAuthBrowserLaunchQueue.burstWindow))
        XCTAssertEqual(queue.next(uptime: 100 + DsseAuthBrowserLaunchQueue.burstWindow), "revoked")
        XCTAssertTrue(queue.enqueue(id: "after-revocation", ceremony: "wiki", uptime: 176))
        XCTAssertEqual(queue.next(uptime: 176), "after-revocation")
    }

    func testTheSignInKeyLeavesOutTheRequestAndItsTimes() throws {
        func url(_ id: String, _ issued: Int, returnTo: String = "10.55.1.30:8080", acr: String = "2") throws -> URL {
            try XCTUnwrap(URL(string: "https://agents.example.test/clientless/auth/start?portal_origin=https://agents.example.test:443"
                + "&return_to=\(returnTo)&idp=keycloak&acr=\(acr)&device=dev-1&tenant=t-1&device_sig=s\(id)"
                + "&request_id=\(id)&issued_at=\(issued)&expires_at=\(issued + 120)&requirements_sig=r\(id)"))
        }
        let a = DsseAuthBrowserLaunchQueue.ceremonyKey(for: try url("a", 1000))
        XCTAssertEqual(a, DsseAuthBrowserLaunchQueue.ceremonyKey(for: try url("b", 1001)))
        XCTAssertNotEqual(a, DsseAuthBrowserLaunchQueue.ceremonyKey(for: try url("c", 1000, returnTo: "10.55.1.31:22")))
        XCTAssertNotEqual(a, DsseAuthBrowserLaunchQueue.ceremonyKey(for: try url("d", 1000, acr: "3")))
        XCTAssertTrue(a.contains("return_to=10.55.1.30:8080"))
    }
    // A sign-in asked for with max_age=0 answers the one connection waiting on it. Two of them to the same
    // destination are two sign-ins: grouped as one, the second was marked as opened and released by nothing.
    func testSignInsThatAnswerOneConnectionEachOpenTheirOwnPage() throws {
        func url(_ id: String, maxAge: String?) throws -> URL {
            try XCTUnwrap(URL(string: "https://agents.example.test/clientless/auth/start?portal_origin=https://agents.example.test:443"
                + "&return_to=10.55.1.30:22&idp=keycloak&acr=2&device=dev-1&tenant=t-1"
                + (maxAge.map { "&max_age=\($0)" } ?? "") + "&request_id=\(id)&issued_at=1000&expires_at=1120&requirements_sig=r\(id)"))
        }
        XCTAssertEqual(DsseAuthBrowserLaunchQueue.ceremonyKey(for: try url("a", maxAge: "0")), "",
                       "a sign-in for one connection was given a key another request can share")
        var queue = DsseAuthBrowserLaunchQueue()
        XCTAssertTrue(queue.enqueue(id: "ssh-1", ceremony: DsseAuthBrowserLaunchQueue.ceremonyKey(for: try url("ssh-1", maxAge: "0")), uptime: 100))
        XCTAssertTrue(queue.enqueue(id: "ssh-2", ceremony: DsseAuthBrowserLaunchQueue.ceremonyKey(for: try url("ssh-2", maxAge: "0")), uptime: 100.1))
        XCTAssertEqual(queue.next(uptime: 100.1), "ssh-1")
        XCTAssertEqual(queue.next(uptime: 102.2), "ssh-2", "the second connection's sign-in page was never opened")
        // A reusable sign-in is still one page for the burst: no max_age, or one that allows reuse.
        let reusable = DsseAuthBrowserLaunchQueue.ceremonyKey(for: try url("b", maxAge: nil))
        XCTAssertFalse(reusable.isEmpty)
        XCTAssertEqual(reusable, DsseAuthBrowserLaunchQueue.ceremonyKey(for: try url("c", maxAge: "300")))
    }

    // The app hands the queue the sign-in each request belongs to; without it every request is its own.
    func testTheAppQueuesEachRequestWithItsSignIn() throws {
        let source = try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/DsseAgentAppExecutable/StepUpStatusController.swift"), encoding: .utf8)
        XCTAssertTrue(source.contains("browserLaunchQueue.enqueue(id: id, ceremony: DsseAuthBrowserLaunchQueue.ceremonyKey(for: url), uptime: uptime)"))
        XCTAssertFalse(source.contains("browserLaunchQueue.enqueue(id: id, uptime:"))
    }
}

