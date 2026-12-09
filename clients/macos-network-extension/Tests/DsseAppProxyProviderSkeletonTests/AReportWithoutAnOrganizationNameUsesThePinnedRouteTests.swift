import XCTest
@testable import DsseAppProxyProviderSkeleton

// 2026-12-06: a Mac in an organization that uses the deployment's shared certificate (the default) sent its
// policy fetches and reports over URLSession, which App Transport Security judges by the SYSTEM trust store —
// and the deployment's root is not in it. Every fetch and every report failed until the root was put into the
// System keychain by hand. The route these requests take must be the pinned one whether or not the
// organization has a name of its own.
final class AReportWithoutAnOrganizationNameUsesThePinnedRouteTests: XCTestCase {
    override func tearDown() {
        DsseLiveTransportServerName.setProvider { "" }
        super.tearDown()
    }

    private func poller() throws -> DsseAgentPolicyPoller {
        let security = DsseTransportSecurity(host: "agents.example.invalid", port: 443, mtlsRequired: true,
                                             pinnedCACertificates: [], clientIdentity: nil)
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        return try XCTUnwrap(DsseAgentPolicyPoller(security: security, configDirectory: dir,
                                                   pinnedPublicKeyHex: "aa", cachePath: nil))
    }

    func testWithoutANameTheRequestsStillGoOverThePinnedTransport() throws {
        DsseLiveTransportServerName.setProvider { "" }
        let route = try XCTUnwrap(try poller().pinnedRoute(),
                                  "no organization name must not send the request to URLSession")
        XCTAssertNil(route.name, "and no name is sent rather than one invented")
        XCTAssertEqual(route.security.host, "agents.example.invalid")
    }

    func testWithANameTheNameIsSent() throws {
        DsseLiveTransportServerName.setProvider { "Org.Example.Invalid " }
        XCTAssertEqual(try poller().pinnedRoute()?.name, "org.example.invalid")
    }

    func testWhatTheChannelReportsSendingIsStillOnlyAName() throws {
        // The Edge's gate reads this field; a device that sends no name must not claim one.
        DsseLiveTransportServerName.setProvider { "" }
        XCTAssertEqual(try poller().transportServerNameSent(), "")
    }

    func testAPollerOnAnInjectedSessionHasNoPinnedRoute() throws {
        let url = try XCTUnwrap(URL(string: "http://127.0.0.1:1/steer/agent-policy"))
        XCTAssertNil(DsseAgentPolicyPoller(session: .shared, url: url, pinnedPublicKeyHex: "aa").pinnedRoute())
    }
}
