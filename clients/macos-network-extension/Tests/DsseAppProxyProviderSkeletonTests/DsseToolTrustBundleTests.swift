import XCTest
@testable import DsseAppProxyProviderSkeleton

// The tools' CA file must follow the interception roots this Mac trusts: written once at install, it was left on
// the old root by a switch, and every command-line tool failed TLS to inspected destinations (2026-12-05).
final class DsseToolTrustBundleTests: XCTestCase {
    private var dir: URL!
    private var path: String { dir.appendingPathComponent("trusted_ca_bundle.pem").path }
    private var certs: [Data] { DsseToolTrustBundle.derBlocks(inPEM: DsseTestAnchors.twoCABundlePEM) }
    // Stand-ins for the system anchors: enough of them to pass the installer's floor.
    private var anchors: [Data] { Array(repeating: certs[0], count: 1) + (0..<60).map { Data("anchor-\($0)".utf8) } }

    override func setUpWithError() throws {
        dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("dsse-tool-bundle-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        XCTAssertEqual(certs.count, 2, "the fixture must hold two certificates")
    }
    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    func testASwitchedRootIsWrittenIntoTheFileTheToolsRead() throws {
        try "installed at install time\n".write(toFile: path, atomically: true, encoding: .utf8)
        let root = certs[1]
        let outcome = DsseToolTrustBundle.refresh(path: path, roots: [root], systemAnchors: { self.anchors },
                                                  deploymentAnchorPEM: "")
        XCTAssertEqual(outcome, .written(roots: 1))
        let written = try String(contentsOfFile: path, encoding: .utf8)
        XCTAssertTrue(written.contains(DsseToolTrustBundle.pem(root)), "the root the Mac now trusts is not in the file")
        XCTAssertFalse(written.contains("installed at install time"))
        let mode = try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o644, "every user's tools read this file")
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [root], systemAnchors: { self.anchors },
                                                   deploymentAnchorPEM: ""), .unchanged)
    }

    func testTheDeploymentAnchorIsKeptAndNotRepeated() throws {
        try "x\n".write(toFile: path, atomically: true, encoding: .utf8)
        let anchorPEM = DsseToolTrustBundle.pem(certs[0])
        _ = DsseToolTrustBundle.refresh(path: path, roots: [certs[1]], systemAnchors: { self.anchors },
                                        deploymentAnchorPEM: anchorPEM)
        let written = try String(contentsOfFile: path, encoding: .utf8)
        XCTAssertEqual(written.components(separatedBy: anchorPEM).count - 1, 1,
                       "the deployment anchor is in the system anchors here and must appear once")
    }

    func testItLeavesTheFileAloneWhenItHasNothingToGoOn() throws {
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [certs[1]], systemAnchors: { self.anchors }),
                       .notInstalled, "a Mac the installer did not set up gets no file")
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))
        try "kept\n".write(toFile: path, atomically: true, encoding: .utf8)
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [], systemAnchors: { self.anchors }),
                       .nothingFound)
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [certs[1]], systemAnchors: { [] }),
                       .tooFewSystemAnchors(0))
        XCTAssertEqual(try String(contentsOfFile: path, encoding: .utf8), "kept\n",
                       "an answer that found nothing must not take the working root away")
    }

    // 2026-12-07 (review): the administrator takes the organization's only interception root out of this Mac's
    // trust, and the tools' file kept it. With the trust settings read, an empty answer is an answer.
    func testTheLastRootTakenOutOfTheMacsTrustLeavesTheToolsFile() throws {
        try "x\n".write(toFile: path, atomically: true, encoding: .utf8)
        let root = certs[1]
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [root], trustSettingsRead: true,
                                                   systemAnchors: { self.anchors }, deploymentAnchorPEM: ""),
                       .written(roots: 1))
        XCTAssertTrue(try String(contentsOfFile: path, encoding: .utf8).contains(DsseToolTrustBundle.pem(root)))

        // The settings could not be read: nothing is known, and the file stays.
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [], trustSettingsRead: false,
                                                   systemAnchors: { self.anchors }, deploymentAnchorPEM: ""),
                       .nothingFound)
        XCTAssertTrue(try String(contentsOfFile: path, encoding: .utf8).contains(DsseToolTrustBundle.pem(root)))

        // The settings were read and the root is not trusted any more: it leaves the file, and the system's stay.
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [], trustSettingsRead: true,
                                                   systemAnchors: { self.anchors }, deploymentAnchorPEM: ""),
                       .written(roots: 0))
        let after = try String(contentsOfFile: path, encoding: .utf8)
        XCTAssertFalse(after.contains(DsseToolTrustBundle.pem(root)),
                       "tools started after the root was removed would still trust it")
        XCTAssertTrue(after.contains(DsseToolTrustBundle.pem(anchors[0])), "the system's anchors must stay")
    }

    // 2026-12-07 (sixth review): under the deployment's shared authority the inspection CA is issued by the
    // deployment's root. With the CA taken out of this Mac's trust, the file kept the root, and tools went on
    // accepting what the CA signs by way of it. Checked with the verifier tools use, on a real chain.
    func testWithTheInspectionCATakenOutToolsRefuseWhatItSigns() throws {
        let work = dir.appendingPathComponent("chain", isDirectory: true)
        try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
        func openssl(_ arguments: [String]) throws -> (Int32, String) {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            process.arguments = arguments
            process.currentDirectoryURL = work
            let out = Pipe()
            process.standardOutput = out
            process.standardError = out
            try process.run()
            process.waitUntilExit()
            return (process.terminationStatus, String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
        }
        func must(_ arguments: [String]) throws {
            let (status, said) = try openssl(arguments)
            XCTAssertEqual(status, 0, "openssl \(arguments.joined(separator: " ")): \(said)")
        }
        try "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
            .write(to: work.appendingPathComponent("ca.ext"), atomically: true, encoding: .utf8)
        try "subjectAltName=DNS:inspected.example\nextendedKeyUsage=serverAuth\n"
            .write(to: work.appendingPathComponent("leaf.ext"), atomically: true, encoding: .utf8)
        // "twin" carries the deployment root's NAME and another key: an organization's own authority may.
        for (name, subject) in [("deployment", "deployment root"), ("other", "other root"), ("twin", "deployment root")] {
            try must(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "\(name).key", "-out", "\(name).pem",
                      "-days", "2", "-subj", "/CN=\(subject)", "-addext", "basicConstraints=critical,CA:TRUE"])
        }
        try must(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "inspection.key", "-out", "inspection.csr",
                  "-subj", "/CN=shared inspection CA"])
        try must(["x509", "-req", "-in", "inspection.csr", "-CA", "deployment.pem", "-CAkey", "deployment.key",
                  "-CAcreateserial", "-out", "inspection.pem", "-days", "2", "-extfile", "ca.ext"])
        try must(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr",
                  "-subj", "/CN=inspected.example"])
        try must(["x509", "-req", "-in", "leaf.csr", "-CA", "inspection.pem", "-CAkey", "inspection.key",
                  "-CAcreateserial", "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.ext"])
        func der(_ name: String) throws -> Data {
            try XCTUnwrap(DsseToolTrustBundle.derBlocks(inPEM:
                try String(contentsOf: work.appendingPathComponent("\(name).pem"), encoding: .utf8)).first)
        }
        // The file of everything this Mac uses to reach the deployment: the twin first, then the real parent.
        let deploymentPEM = try String(contentsOf: work.appendingPathComponent("twin.pem"), encoding: .utf8)
            + String(contentsOf: work.appendingPathComponent("deployment.pem"), encoding: .utf8)
        let inspection = try der("inspection"), other = try der("other"), systemRoot = certs[0]
        let system = Array(repeating: systemRoot, count: 60) // the system's own anchors: none of them the deployment's
        // What a tool does with the file: verify the site's certificate, with the CA the Edge sends as intermediate.
        func toolsAccept() throws -> Bool {
            try openssl(["verify", "-CAfile", path, "-untrusted", "inspection.pem", "-purpose", "sslserver",
                         "leaf.pem"]).0 == 0
        }
        try "x\n".write(toFile: path, atomically: true, encoding: .utf8)

        // Trusted: the CA and the parent that issued it are in the file, and tools accept the site.
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [inspection], trustSettingsRead: true,
                                                   systemAnchors: { system }, deploymentAnchorPEM: deploymentPEM),
                       .written(roots: 1))
        XCTAssertTrue(try toolsAccept(), "the control: with the inspection CA trusted, tools must accept what it signs")
        XCTAssertFalse(try String(contentsOfFile: path, encoding: .utf8).contains(DsseToolTrustBundle.pem(try der("twin"))),
                       "an authority with the parent's name and another key was added: it did not sign the inspection CA")

        // Taken out: tools refuse it — the parent that was there only for it is gone too.
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [], trustSettingsRead: true,
                                                   systemAnchors: { system }, deploymentAnchorPEM: deploymentPEM),
                       .written(roots: 0))
        XCTAssertFalse(try toolsAccept(),
                       "the inspection CA was taken out of this Mac's trust and tools still accept what it signs")
        XCTAssertFalse(try String(contentsOfFile: path, encoding: .utf8).contains(DsseToolTrustBundle.pem(try der("deployment"))))

        // Another root trusted, not issued by the deployment's: the parent is still not there for it.
        XCTAssertEqual(DsseToolTrustBundle.refresh(path: path, roots: [other], trustSettingsRead: true,
                                                   systemAnchors: { system }, deploymentAnchorPEM: deploymentPEM),
                       .written(roots: 1))
        XCTAssertFalse(try toolsAccept(), "a root the deployment's anchor did not issue brought the anchor back")
    }

    // The installer's question before it first writes the tools' file: is THIS certificate, by its bytes, held
    // machine-wide and taken for TLS. Another certificate — whatever its name — does not answer for it.
    func testTheInstallersQuestionIsAboutThisCertificateAndTLS() throws {
        let wanted = try XCTUnwrap(SecCertificateCreateWithData(nil, certs[1] as CFData))
        let another = try XCTUnwrap(SecCertificateCreateWithData(nil, certs[0] as CFData))
        let inAdmin: (SecTrustSettingsDomain) -> (OSStatus, [SecCertificate]) = { $0 == .admin ? (errSecSuccess, [wanted]) : (errSecNoTrustSettings, []) }
        XCTAssertTrue(DsseInterceptionRootTrust.heldMachineWide(der: certs[1], trustedForTLS: { _ in true }, certificatesIn: inAdmin))
        XCTAssertFalse(DsseInterceptionRootTrust.heldMachineWide(der: certs[1], trustedForTLS: { _ in false }, certificatesIn: inAdmin),
                       "in the trust settings and not trusted for TLS")
        XCTAssertFalse(DsseInterceptionRootTrust.heldMachineWide(der: certs[1], trustedForTLS: { _ in true },
            certificatesIn: { $0 == .admin ? (errSecSuccess, [another]) : (errSecSuccess, []) }),
                       "another certificate in the trust settings answered for this one")
        XCTAssertFalse(DsseInterceptionRootTrust.heldMachineWide(der: certs[1], trustedForTLS: { _ in true },
            certificatesIn: { $0 == .user ? (errSecSuccess, [wanted]) : (errSecSuccess, []) }),
                       "trusted by one user only is not machine-wide")
        XCTAssertFalse(DsseInterceptionRootTrust.heldMachineWide(der: certs[1], trustedForTLS: { _ in true },
            certificatesIn: { _ in (errSecInternalComponent, [wanted]) }), "an unreadable domain answered yes")
    }

    // The trust check says whether it READ the machine-wide settings, which is what lets an empty answer count.
    func testTheTrustCheckSaysWhetherItReadTheMachineWideSettings() throws {
        let root = try XCTUnwrap(SecCertificateCreateWithData(nil, certs[1] as CFData))
        let wanted = [DsseToolTrustBundle.fingerprint(certs[1])]
        var handed: [([Data], Bool)] = []
        let bundle: ([Data], Bool) -> Void = { handed.append(($0, $1)) }

        // Read, and the root is there and trusted: handed over.
        _ = DsseInterceptionRootTrust.present(wanted: wanted, trustedForTLS: { _ in true },
            certificatesIn: { $0 == .admin ? (errSecSuccess, [root]) : (errSecNoTrustSettings, []) }, toolBundle: bundle)
        // Read, and the root is gone (a domain with no settings at all is read and empty).
        _ = DsseInterceptionRootTrust.present(wanted: wanted, trustedForTLS: { _ in true },
            certificatesIn: { _ in (errSecNoTrustSettings, []) }, toolBundle: bundle)
        // Read, and the root is there and no longer trusted for TLS.
        _ = DsseInterceptionRootTrust.present(wanted: wanted, trustedForTLS: { _ in false },
            certificatesIn: { $0 == .system ? (errSecSuccess, [root]) : (errSecSuccess, []) }, toolBundle: bundle)
        // A machine-wide domain could not be read: an empty answer says nothing.
        _ = DsseInterceptionRootTrust.present(wanted: wanted, trustedForTLS: { _ in true },
            certificatesIn: { $0 == .system ? (errSecInternalComponent, []) : (errSecSuccess, []) }, toolBundle: bundle)
        // Only the user's own domain could not be read: the file is machine-wide, and that was read.
        _ = DsseInterceptionRootTrust.present(wanted: wanted, trustedForTLS: { _ in true },
            certificatesIn: { $0 == .user ? (errSecInternalComponent, []) : (errSecSuccess, []) }, toolBundle: bundle)
        // Trusted only by one user: not machine-wide, so not in the file every user's tools read.
        _ = DsseInterceptionRootTrust.present(wanted: wanted, trustedForTLS: { _ in true },
            certificatesIn: { $0 == .user ? (errSecSuccess, [root]) : (errSecSuccess, []) }, toolBundle: bundle)

        XCTAssertEqual(handed.map { $0.0.count }, [1, 0, 0, 0, 0, 0])
        XCTAssertEqual(handed.map { $0.1 }, [true, true, true, false, true, true])
    }

    // The trust check is what calls it, every time it runs.
    func testTheTrustCheckHandsItsRootsToTheToolsFile() {
        var calls = 0
        _ = DsseInterceptionRootTrust.present(wanted: [String(repeating: "ab", count: 32)], toolBundle: { _, _ in calls += 1 })
        XCTAssertEqual(calls, 1)
        _ = DsseInterceptionRootTrust.present(wanted: [], toolBundle: { _, _ in calls += 1 })
        XCTAssertEqual(calls, 1, "with nothing announced there is nothing to keep in step")
    }
}
