import XCTest
import Security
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
    func testARootTheSystemTrustsIsHeld() throws {
        var anchors: CFArray?
        XCTAssertEqual(SecTrustCopyAnchorCertificates(&anchors), errSecSuccess)
        let list = try XCTUnwrap(anchors as? [SecCertificate])
        let trusted = list.prefix(40).filter { DsseInterceptionRootTrust.trustedForTLS($0) }
        XCTAssertFalse(trusted.isEmpty, "none of the system's own anchors was taken as a TLS anchor")
    }

    func testTheCheckUsesThePredicateItIsGiven() {
        var asked = 0
        _ = DsseInterceptionRootTrust.present(wanted: [String(repeating: "cd", count: 32)],
                                              trustedForTLS: { _ in asked += 1; return false },
                                              toolBundle: { _, _ in })
        XCTAssertEqual(asked, 0, "nothing in this machine's trust settings has that fingerprint")
    }
}
