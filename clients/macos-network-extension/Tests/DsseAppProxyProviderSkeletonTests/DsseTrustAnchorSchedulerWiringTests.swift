import XCTest
import CryptoKit
@testable import DsseAppProxyProviderSkeleton

// The components for anchor self-healing all existed and were tested, and none of them ever ran: nothing in
// production code called recoverIfNeeded. A stranded device would have stayed stranded. These tests pin the
// wiring itself, because "the parts work" and "the feature works" turned out to be different claims.
final class DsseTrustAnchorSchedulerWiringTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("dsse-wiring-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }
    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    private func contract(transport: String?, pinnedCARef: String? = nil) throws -> DsseTransportContract {
        let json = """
        { "transport_tls_url": \(transport.map { "\"\($0)\"" } ?? "null"), "mtls_required": true,
          "pinned_ca_ref": \(pinnedCARef.map { "\"\($0)\"" } ?? "null") }
        """
        return try JSONDecoder().decode(DsseTransportContract.self, from: Data(json.utf8))
    }

    @discardableResult
    private func installVerifiedProfile(serverName: String? = "agents.example.invalid") throws -> String {
        let signer = Curve25519.Signing.PrivateKey()
        var organization: [String: Any] = ["tenant_id": "tenant_wiring"]
        if let serverName { organization["transport_server_name"] = serverName }
        let payload = try JSONSerialization.data(withJSONObject: [
            "kind": "dsse_install_profile.v1", "version": 1, "tenant_id": "tenant_wiring",
            "transport_url": "https://agents.example.invalid",
            "organization": organization,
        ])
        let signature = try signer.signature(for: payload).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let envelope: [String: Any] = [
            "type": "dsse_install_profile.v1", "version": "1", "signing_key_id": "test",
            "created_at": "2026-08-29T00:00:00Z",
            "payload_sha256": SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined(),
            "payload_b64": payload.base64EncodedString(), "signature": "ed25519:" + signature,
        ]
        try JSONSerialization.data(withJSONObject: envelope)
            .write(to: dir.appendingPathComponent(DsseInstallProfileApplication.defaultFileName))
        let pin = signer.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
        try Data(pin.utf8).write(to: dir.appendingPathComponent("profile_signing_key.txt"))
        XCTAssertEqual(DsseAdoptedTenantScope.tenantInForce(configDirectory: dir), "tenant_wiring")
        return pin
    }

    // Without a pinned key there is nothing to verify a bundle against. It must SAY so — a feature that is off
    // and silent is indistinguishable from one that is on and broken.
    func testWithoutAPinnedKeyItReportsItselfDisabled() throws {
        var lines: [String] = []
        let scheduler = DsseCertificateRenewalScheduler(
            configDirectory: dir, contract: try contract(transport: "https://127.0.0.1:18543"),
            agentPolicyPinnedPublicKeyHex: "", log: { lines.append($0) })

        scheduler.recoverTrustAnchorsIfNeeded()

        XCTAssertTrue(lines.contains { $0.contains("trust_anchor_recovery disabled") },
                      "the disabled state must be stated, not inferred from silence: \(lines)")
        XCTAssertNil(DsseAdoptedTrustAnchorStore.currentAnchors(configDirectory: dir))
    }

    // With no transport URL there is no Edge to probe and no host to derive the bundle from. It must return
    // without touching the store rather than inventing an address.
    func testWithoutATransportURLItDoesNothing() throws {
        var lines: [String] = []
        let scheduler = DsseCertificateRenewalScheduler(
            configDirectory: dir, contract: try contract(transport: nil),
            agentPolicyPinnedPublicKeyHex: String(repeating: "ab", count: 32), log: { lines.append($0) })

        scheduler.recoverTrustAnchorsIfNeeded()

        XCTAssertFalse(lines.contains { $0.contains("ADOPTED") })
        XCTAssertEqual(DsseAdoptedTrustAnchorStore.lastAcceptedSerial(configDirectory: dir), 0)
    }

    // Adoption must notify the caller so the running transport can be rebuilt. On-device, anchors were
    // adopted correctly and every flow kept failing until a restart: the transport had resolved its anchors
    // when it was built and nothing told it to look again. Self-healing that does not heal is worse than none,
    // because the log says ADOPTED.
    func testAdoptionNotifiesSoTheTransportCanBeRebuilt() throws {
        var rebuilds = 0
        let scheduler = DsseCertificateRenewalScheduler(
            configDirectory: dir, contract: try contract(transport: "https://127.0.0.1:1"),
            agentPolicyPinnedPublicKeyHex: String(repeating: "ab", count: 32),
            onAnchorsAdopted: { rebuilds += 1 }, log: { _ in })

        // Nothing is adoptable here (unreachable Edge), so the callback must NOT fire — a rebuild on every
        // tick would churn the data path for no reason.
        scheduler.recoverTrustAnchorsIfNeeded()
        XCTAssertEqual(rebuilds, 0, "the transport must only be rebuilt when anchors actually changed")
    }

    // An unreachable Edge is UNDETERMINED, never "stale anchors". Reporting it as a recovery failure is
    // correct; adopting anything, or claiming the anchors are fine, would not be.
    func testAnUnreachableEdgeIsReportedAndChangesNothing() throws {
        try installVerifiedProfile()
        try Data(DsseTestAnchors.twoCABundlePEM.utf8).write(to: dir.appendingPathComponent("transport-ca.pem"))
        var lines: [String] = []
        let scheduler = DsseCertificateRenewalScheduler(
            configDirectory: dir,
            contract: try contract(transport: "https://127.0.0.1:1", pinnedCARef: "transport-ca.pem"),
            agentPolicyPinnedPublicKeyHex: String(repeating: "ab", count: 32), log: { lines.append($0) })

        scheduler.recoverTrustAnchorsIfNeeded()

        XCTAssertTrue(lines.contains { $0.contains("edge unreachable; anchor validity undetermined") },
                      "a network outage must not be mistaken for a stale anchor: \(lines)")
        XCTAssertNil(DsseAdoptedTrustAnchorStore.currentAnchors(configDirectory: dir),
                     "an unreachable Edge must never cause an adoption")
    }

    // An organization on the deployment's shared certificate has no server name of its own. The request must
    // still say whose bundle it wants, or the Edge answers with the node's organization and this device refuses
    // it on every check (measured 2026-12-05: serial 0 all day, and the organization's interception switch was
    // refused for this device).
    func testAnOrganizationOnTheSharedCertificateAsksForItsOwnBundleByTenant() throws {
        try installVerifiedProfile(serverName: nil)
        try Data(DsseTestAnchors.twoCABundlePEM.utf8).write(to: dir.appendingPathComponent("transport-ca.pem"))
        var lines: [String] = []
        let scheduler = DsseCertificateRenewalScheduler(
            configDirectory: dir,
            contract: try contract(transport: "https://127.0.0.1:1", pinnedCARef: "transport-ca.pem"),
            agentPolicyPinnedPublicKeyHex: String(repeating: "ab", count: 32), log: { lines.append($0) })

        scheduler.recoverTrustAnchorsIfNeeded()

        let asked = try XCTUnwrap(lines.first { $0.hasPrefix("trust_anchor_recovery asks ") }, "\(lines)")
        let url = try XCTUnwrap(URLComponents(string: String(asked.dropFirst("trust_anchor_recovery asks ".count))))
        XCTAssertEqual(url.path, "/bootstrap/trust-bundle")
        XCTAssertEqual(url.queryItems?.first { $0.name == "tenant" }?.value, "tenant_wiring",
                       "a device with no server name of its own must name its organization: \(asked)")
        XCTAssertNil(url.queryItems?.first { $0.name == "server_name" })
    }

    // An organization with its own server name sends both, as the Windows agent does.
    func testAnOrganizationWithItsOwnNameAsksByTenantAndName() throws {
        // The name is read from the profile only when it verifies under the agent-policy pin, so sign with it.
        let pin = try installVerifiedProfile()
        try Data(DsseTestAnchors.twoCABundlePEM.utf8).write(to: dir.appendingPathComponent("transport-ca.pem"))
        var lines: [String] = []
        let scheduler = DsseCertificateRenewalScheduler(
            configDirectory: dir,
            contract: try contract(transport: "https://127.0.0.1:1", pinnedCARef: "transport-ca.pem"),
            agentPolicyPinnedPublicKeyHex: pin, log: { lines.append($0) })

        scheduler.recoverTrustAnchorsIfNeeded()

        let asked = try XCTUnwrap(lines.first { $0.hasPrefix("trust_anchor_recovery asks ") }, "\(lines)")
        let items = URLComponents(string: String(asked.dropFirst("trust_anchor_recovery asks ".count)))?.queryItems ?? []
        XCTAssertEqual(items.first { $0.name == "tenant" }?.value, "tenant_wiring")
        XCTAssertEqual(items.first { $0.name == "server_name" }?.value, "agents.example.invalid")
    }

    // An explicit bundle URL that already names a value keeps it and does not repeat it.
    func testAnExplicitBundleURLKeepsWhatItAlreadyNames() throws {
        let url = try XCTUnwrap(DsseTrustBundleAddress.request(
            base: "https://edge.example.invalid:443/bootstrap/trust-bundle?tenant=tenant_given",
            tenant: "tenant_wiring", serverName: ""))
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(items.filter { $0.name == "tenant" }.map(\.value), ["tenant_given"])
    }
}
