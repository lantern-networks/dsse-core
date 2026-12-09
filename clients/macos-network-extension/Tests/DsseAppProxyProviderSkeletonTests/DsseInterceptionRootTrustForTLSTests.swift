import XCTest
import Security
import CryptoKit
@testable import DsseAppProxyProviderSkeleton

// A root is held only when macOS would anchor a TLS chain on it (2026-12-05: a root from a hand-installed profile
// sat in the trust settings, was refused for TLS, and was counted as held).
final class DsseInterceptionRootTrustForTLSTests: XCTestCase {
    func testARootTheSystemDoesNotTrustIsNotHeld() throws {
        let der = try XCTUnwrap(DsseToolTrustBundle.derBlocks(inPEM: DsseTestAnchors.twoCABundlePEM).first)
        let cert = try XCTUnwrap(SecCertificateCreateWithData(nil, der as CFData))
        XCTAssertFalse(DsseInterceptionRootTrust.trustedForTLS(cert),
                       "a CA no trust setting names was taken as a TLS anchor")
    }

    // The control: without it a predicate that refuses everything passes the test above and takes every root away.
    // It needs a root this machine has been told to trust, as an interception root is when it is installed. The
    // system's own roots are not that: each is a CA certificate whose key usage does not cover a TLS server, so
    // macOS refuses every one of them as a chain of one under the SSL policy (2026-12-10: the public CI's clean
    // macOS 26 runner had no root the control could use; a developer's Mac with a test root trusted by hand had
    // one). The public CI now trusts a control root first (see testTheRootTheWorkflowTrustedIsHeld). Which roots
    // macOS anchors is asked of macOS directly, not of the predicate, so a predicate that refuses everything still
    // fails here. Where the workflow trusted a root, finding none fails; on another machine with none, the control
    // cannot run and says so.
    func testARootTheSystemTrustsIsHeld() throws {
        var anchors: CFArray?
        XCTAssertEqual(SecTrustCopyAnchorCertificates(&anchors), errSecSuccess)
        let set = [SecTrustSettingsDomain.user, .admin].flatMap { DsseInterceptionRootTrust.certificates(in: $0).1 }
        let candidates = set + ((anchors as? [SecCertificate]) ?? [])
        XCTAssertFalse(candidates.isEmpty, "this machine lists no root at all")
        let anchoredByMacOS = candidates.filter { cert in
            var trust: SecTrust?
            guard SecTrustCreateWithCertificates(cert, SecPolicyCreateSSL(true, nil), &trust) == errSecSuccess,
                  let trust else { return false }
            return SecTrustEvaluateWithError(trust, nil)
        }
        guard !anchoredByMacOS.isEmpty else {
            if Self.workflowControlRoot != nil {
                XCTFail("the workflow trusted a control root, and macOS anchors no root on this machine")
                return
            }
            throw XCTSkip("no root on this machine is trusted for TLS as a chain of one; trust a test root to run the control")
        }
        for cert in anchoredByMacOS {
            XCTAssertTrue(DsseInterceptionRootTrust.trustedForTLS(cert), "a root macOS anchors TLS on was not taken as held")
        }
    }

    // The public CI trusts a control root with the command the documentation gives for an interception root
    // (security add-trusted-cert -d -r trustRoot -p ssl, into the System keychain) and names its file in
    // DSSE_TRUST_CONTROL_ROOT_PEM. The product's own path, with nothing injected, must hold it.
    func testTheRootTheWorkflowTrustedIsHeld() throws {
        guard let path = Self.workflowControlRoot else {
            throw XCTSkip("no control root was trusted on this machine (the public CI trusts one and names it in DSSE_TRUST_CONTROL_ROOT_PEM)")
        }
        let pem = try String(contentsOfFile: path, encoding: .utf8)
        let der = try XCTUnwrap(DsseToolTrustBundle.derBlocks(inPEM: pem).first)
        let fp = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        XCTAssertTrue(DsseInterceptionRootTrust.heldMachineWide(pemFile: path),
                      "a root trusted with the documented command was not held machine-wide")
        XCTAssertEqual(DsseInterceptionRootTrust.present(wanted: [fp], toolBundle: { _, _ in }), [fp],
                       "a root trusted with the documented command was not reported as present")
    }

    static var workflowControlRoot: String? {
        let path = ProcessInfo.processInfo.environment["DSSE_TRUST_CONTROL_ROOT_PEM"] ?? ""
        return path.isEmpty ? nil : path
    }

    func testTheCheckUsesThePredicateItIsGiven() {
        var asked = 0
        _ = DsseInterceptionRootTrust.present(wanted: [String(repeating: "cd", count: 32)],
                                              trustedForTLS: { _ in asked += 1; return false },
                                              toolBundle: { _, _ in })
        XCTAssertEqual(asked, 0, "nothing in this machine's trust settings has that fingerprint")
    }
}
