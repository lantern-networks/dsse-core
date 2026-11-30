import Network
import Security
import XCTest
@testable import DsseAppProxyProviderSkeleton

// The device identity this agent mints is kept in a file only its own user can read, never in a keychain, and is
// assembled in memory each time it is used. These tests hold the properties that make that a fix rather than a
// move: nothing reaches a keychain, the file is closed to everyone else, a file that has been tampered with is
// never presented, the identity really completes mutual TLS on both of the agent's connection stacks, and an
// identity an earlier version left in the keychain comes out of it.
final class DsseDeviceIdentityFilesTests: XCTestCase {

    // MARK: - Kept in a file, out of every keychain

    func testAMintedIdentityIsKeptInAFileOnlyItsOwnerCanOpenAndNeverInAKeychain() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let renewed = try fixture.mint(commonName: "mac-files-1")
        let fingerprint = Fixture.sha(renewed.certificate)

        let installed = try DsseRenewedIdentityStore.install(renewed, configDirectory: fixture.config,
                                                             probe: { _ in true })
        XCTAssertTrue(DsseRenewedIdentityStore.canSign(with: installed))

        let dir = DsseDeviceIdentityFiles.directory(configDirectory: fixture.config)
        XCTAssertEqual(try Fixture.mode(dir.path), 0o700, "the identity directory must be closed to every other user")
        let file = DsseDeviceIdentityFiles.fileURL(certificateSHA256: fingerprint, configDirectory: fixture.config)
        XCTAssertEqual(try Fixture.mode(file.path), 0o600, "the identity file must be readable by its owner only")

        XCTAssertNil(DsseRenewedIdentityStore.keychainIdentity(certificateSHA256: fingerprint),
                     "the identity reached a keychain — browsers would list it again")
        XCTAssertFalse(DsseRenewedIdentityStore.currentIsHeldInKeychain(configDirectory: fixture.config))

        let current = try XCTUnwrap(DsseRenewedIdentityStore.currentIdentity(configDirectory: fixture.config),
                                    "the identity in force is not read back from its file")
        XCTAssertEqual(Fixture.sha(Fixture.certificate(of: current)), fingerprint)
        XCTAssertTrue(DsseRenewedIdentityStore.canSign(with: current))
        XCTAssertEqual(DsseRenewedIdentityStore.readPointer(configDirectory: fixture.config)?.privateKeyTag, "",
                       "an identity in a file has no keychain tag to clean up")
    }

    func testARenewalKeepsOnePreviousGenerationInItsFileAndRemovesTheOneBefore() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let first = try fixture.mint(commonName: "mac-files-2")
        let second = try fixture.mint(commonName: "mac-files-2")
        let third = try fixture.mint(commonName: "mac-files-2")
        for identity in [first, second, third] {
            try DsseRenewedIdentityStore.install(identity, configDirectory: fixture.config, probe: { _ in true })
        }
        let (a, b, c) = (Fixture.sha(first.certificate), Fixture.sha(second.certificate), Fixture.sha(third.certificate))
        let pointer = try XCTUnwrap(DsseRenewedIdentityStore.readPointer(configDirectory: fixture.config))
        XCTAssertEqual(pointer.certificateSHA256, c)
        XCTAssertEqual(pointer.previousCertificateSHA256, b, "the generation replaced last is the fallback")
        XCTAssertTrue(DsseDeviceIdentityFiles.holds(certificateSHA256: b, configDirectory: fixture.config))
        XCTAssertNotNil(DsseRenewedIdentityStore.previousIdentity(configDirectory: fixture.config))
        XCTAssertFalse(DsseDeviceIdentityFiles.holds(certificateSHA256: a, configDirectory: fixture.config),
                       "the generation before the fallback must go, or key material accumulates")
    }

    func testAnIdentityTheProbeRejectsLeavesNothingBehind() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let kept = try fixture.mint(commonName: "mac-files-3")
        try DsseRenewedIdentityStore.install(kept, configDirectory: fixture.config, probe: { _ in true })
        let rejected = try fixture.mint(commonName: "mac-files-3")
        XCTAssertThrowsError(try DsseRenewedIdentityStore.install(rejected, configDirectory: fixture.config,
                                                                  probe: { _ in false }))
        XCTAssertFalse(DsseDeviceIdentityFiles.holds(certificateSHA256: Fixture.sha(rejected.certificate),
                                                     configDirectory: fixture.config))
        XCTAssertEqual(DsseRenewedIdentityStore.readPointer(configDirectory: fixture.config)?.certificateSHA256,
                       Fixture.sha(kept.certificate), "a rejected identity must not be put in force")

        // Re-installing the identity already in force and failing must not delete the file it is read from.
        XCTAssertThrowsError(try DsseRenewedIdentityStore.install(kept, configDirectory: fixture.config,
                                                                  probe: { _ in false }))
        XCTAssertNotNil(DsseRenewedIdentityStore.currentIdentity(configDirectory: fixture.config),
                        "a failed re-install deleted the identity in force")
    }

    // MARK: - Closed, and refused when tampered with

    func testAWidenedModeIsNarrowedAgain() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let renewed = try fixture.mint(commonName: "mac-files-4")
        try DsseRenewedIdentityStore.install(renewed, configDirectory: fixture.config, probe: { _ in true })
        let fingerprint = Fixture.sha(renewed.certificate)
        let dir = DsseDeviceIdentityFiles.directory(configDirectory: fixture.config)
        let file = DsseDeviceIdentityFiles.fileURL(certificateSHA256: fingerprint, configDirectory: fixture.config)
        XCTAssertEqual(chmod(dir.path, 0o755), 0)
        XCTAssertEqual(chmod(file.path, 0o644), 0)

        XCTAssertNotNil(DsseDeviceIdentityFiles.identity(certificateSHA256: fingerprint, configDirectory: fixture.config))
        XCTAssertEqual(try Fixture.mode(dir.path), 0o700)
        XCTAssertEqual(try Fixture.mode(file.path), 0o600)
    }

    func testADirectoryThatIsALinkIsNeitherWrittenThroughNorRead() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let elsewhere = fixture.root.appendingPathComponent("elsewhere", isDirectory: true)
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        let dir = DsseDeviceIdentityFiles.directory(configDirectory: fixture.config)
        XCTAssertEqual(symlink(elsewhere.path, dir.path), 0)

        let renewed = try fixture.mint(commonName: "mac-files-5")
        XCTAssertThrowsError(try DsseDeviceIdentityFiles.write(certificate: renewed.certificate,
                                                               privateKey: renewed.privateKey,
                                                               configDirectory: fixture.config))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: elsewhere.path), [],
                       "the private key was written through a link to wherever it pointed")
        guard case .refused = DsseDeviceIdentityFiles.read(certificateSHA256: Fixture.sha(renewed.certificate),
                                                           configDirectory: fixture.config) else {
            return XCTFail("a linked directory must be refused, not followed")
        }
    }

    func testAFileUnderAnotherCertificatesNameIsRefused() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let renewed = try fixture.mint(commonName: "mac-files-6")
        let fingerprint = try DsseDeviceIdentityFiles.write(certificate: renewed.certificate,
                                                            privateKey: renewed.privateKey,
                                                            configDirectory: fixture.config)
        let other = String(repeating: "ab", count: 32)
        try FileManager.default.copyItem(
            at: DsseDeviceIdentityFiles.fileURL(certificateSHA256: fingerprint, configDirectory: fixture.config),
            to: DsseDeviceIdentityFiles.fileURL(certificateSHA256: other, configDirectory: fixture.config))
        guard case .refused = DsseDeviceIdentityFiles.read(certificateSHA256: other, configDirectory: fixture.config) else {
            return XCTFail("a file whose certificate is not the one it is named for must be refused")
        }
    }

    func testAKeyThatIsNotTheCertificatesIsNeverStoredOrPresented() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let renewed = try fixture.mint(commonName: "mac-files-7")
        let stranger = try DsseCertificateRenewal.generateDeviceKey()
        XCTAssertThrowsError(try DsseDeviceIdentityFiles.write(certificate: renewed.certificate, privateKey: stranger,
                                                               configDirectory: fixture.config)) { error in
            XCTAssertEqual(error as? DsseDeviceIdentityFilesError, .keyDoesNotMatchCertificate)
        }

        // And a file edited to carry another key is refused on read.
        let fingerprint = try DsseDeviceIdentityFiles.write(certificate: renewed.certificate,
                                                            privateKey: renewed.privateKey,
                                                            configDirectory: fixture.config)
        let url = DsseDeviceIdentityFiles.fileURL(certificateSHA256: fingerprint, configDirectory: fixture.config)
        var contents = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        contents["private_key"] = (SecKeyCopyExternalRepresentation(stranger, nil)! as Data).base64EncodedString()
        try JSONSerialization.data(withJSONObject: contents).write(to: url)
        guard case .refused = DsseDeviceIdentityFiles.read(certificateSHA256: fingerprint,
                                                           configDirectory: fixture.config) else {
            return XCTFail("a certificate paired with a key that is not its own must be refused")
        }
    }

    // MARK: - It really is a client certificate, on both connection stacks

    func testTheIdentityFromItsFileCompletesMutualTLSOverNetworkFrameworkAndURLSession() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let device = try fixture.mint(commonName: "mac-files-8")
        try DsseRenewedIdentityStore.install(device, configDirectory: fixture.config, probe: { _ in true })
        let fromFile = try XCTUnwrap(DsseRenewedIdentityStore.currentIdentity(configDirectory: fixture.config))

        let server = try MutualTLSServer(identity: try fixture.serverIdentity())
        addTeardownBlock { server.stop() }
        let security = DsseTransportSecurity(host: "127.0.0.1", port: Int(server.port), mtlsRequired: true,
                                             pinnedCACertificates: [fixture.caCertificate],
                                             clientIdentity: fromFile)
        let wanted = Fixture.sha(device.certificate)

        // The tunnel's stack: NWConnection with sec_identity_create.
        let overNW = try DsseSingleRequestOverNW.get(host: "127.0.0.1", port: Int(server.port), serverName: nil,
                                                     path: "/", security: security, timeout: 10,
                                                     identityOverride: fromFile)
        XCTAssertEqual(overNW.status, 200)
        XCTAssertEqual(server.clientCertificates.last, wanted, "the server did not receive the device certificate")

        // The reporting stack: URLSession presenting the identity as a URLCredential.
        let session = DsseTransportTLS.makePinnedURLSession(security: security, identityOverride: fromFile,
                                                            channel: "identity-file-test")
        var request = URLRequest(url: URL(string: "https://127.0.0.1:\(server.port)/")!)
        request.timeoutInterval = 10
        let (_, status, failure) = DsseCertificateRenewal.synchronousData(for: request, session: session, timeout: 10)
        XCTAssertNil(failure)
        XCTAssertEqual(status, 200)
        XCTAssertEqual(server.clientCertificates.count, 2)
        XCTAssertEqual(server.clientCertificates.last, wanted)
    }

    // MARK: - Out of the keychain an earlier version used

    func testAnIdentityAnEarlierVersionKeptInTheKeychainIsMovedIntoItsFile() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let legacy = try fixture.mintIntoTheKeychain(commonName: "mac-files-9")
        addTeardownBlock { legacy.cleanUp() }
        let fingerprint = Fixture.sha(legacy.certificate)
        XCTAssertNotNil(DsseRenewedIdentityStore.keychainIdentity(certificateSHA256: fingerprint),
                        "fixture: the legacy identity did not form in the keychain")
        try DsseRenewedIdentityStore.writePointer(DsseDeviceIdentityPointer(
            certificateSHA256: fingerprint, privateKeyTag: legacy.tag, commonName: "mac-files-9",
            notAfter: Date().addingTimeInterval(86_400), installedAt: Date()), configDirectory: fixture.config)
        XCTAssertTrue(DsseRenewedIdentityStore.currentIsHeldInKeychain(configDirectory: fixture.config),
                      "renewal could not tell that the identity in force is still in the keychain")
        XCTAssertNotNil(DsseRenewedIdentityStore.currentIdentity(configDirectory: fixture.config),
                        "a device enrolled by an earlier version stopped finding its identity")

        var lines: [String] = []
        DsseRenewedIdentityStore.moveKeychainIdentitiesIntoFiles(configDirectory: fixture.config) { lines.append($0) }

        XCTAssertTrue(lines.contains { $0.contains("current moved_out_of_keychain") }, "\(lines)")
        XCTAssertTrue(DsseDeviceIdentityFiles.holds(certificateSHA256: fingerprint, configDirectory: fixture.config))
        XCTAssertNil(DsseRenewedIdentityStore.keychainIdentity(certificateSHA256: fingerprint),
                     "the identity is still in the keychain, where browsers list it")
        XCTAssertFalse(DsseRenewedIdentityStore.currentIsHeldInKeychain(configDirectory: fixture.config))
        let moved = try XCTUnwrap(DsseRenewedIdentityStore.currentIdentity(configDirectory: fixture.config))
        XCTAssertEqual(Fixture.sha(Fixture.certificate(of: moved)), fingerprint, "the move changed the identity")
        XCTAssertTrue(DsseRenewedIdentityStore.canSign(with: moved))
    }

    // A move that stopped after writing the file and before deleting the keychain's copy: the next start saw the
    // file and looked no further, and the old key stayed where a process of the signed-in user could sign with it.
    func testAMoveThatStoppedBeforeDeletingTheKeychainCopyIsFinishedAtTheNextStart() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let legacy = try fixture.mintIntoTheKeychain(commonName: "mac-files-12")
        addTeardownBlock { legacy.cleanUp() }
        let fingerprint = Fixture.sha(legacy.certificate)
        try DsseRenewedIdentityStore.writePointer(DsseDeviceIdentityPointer(
            certificateSHA256: fingerprint, privateKeyTag: legacy.tag, commonName: "mac-files-12",
            notAfter: Date().addingTimeInterval(86_400), installedAt: Date()), configDirectory: fixture.config)
        // The state the stopped move leaves: the file written, the keychain untouched.
        let held = try XCTUnwrap(DsseRenewedIdentityStore.keychainIdentity(certificateSHA256: fingerprint))
        var key: SecKey?
        XCTAssertEqual(SecIdentityCopyPrivateKey(held, &key), errSecSuccess)
        _ = try DsseDeviceIdentityFiles.write(certificate: legacy.certificate, privateKey: try XCTUnwrap(key),
                                              configDirectory: fixture.config)
        XCTAssertTrue(DsseDeviceIdentityFiles.holds(certificateSHA256: fingerprint, configDirectory: fixture.config))
        XCTAssertTrue(DsseRenewedIdentityStore.keychainPrivateKeyRemains(for: legacy.certificate, tag: legacy.tag),
                      "fixture: the key is not in the keychain")

        var lines: [String] = []
        DsseRenewedIdentityStore.moveKeychainIdentitiesIntoFiles(configDirectory: fixture.config) { lines.append($0) }

        XCTAssertTrue(lines.contains { $0.contains("current finished_moving_out_of_keychain") &&
                                       $0.contains("keychain_copy_removed=true") }, "\(lines)")
        XCTAssertFalse(DsseRenewedIdentityStore.keychainPrivateKeyRemains(for: legacy.certificate, tag: legacy.tag),
                       "the old key is still in the keychain after the next start")
        XCTAssertNil(DsseRenewedIdentityStore.keychainIdentity(certificateSHA256: fingerprint))
        let moved = try XCTUnwrap(DsseRenewedIdentityStore.currentIdentity(configDirectory: fixture.config))
        XCTAssertTrue(DsseRenewedIdentityStore.canSign(with: moved), "the file's copy stopped signing")
    }

    // A move that stopped after deleting the certificate and before deleting the key. No IDENTITY is found then —
    // an identity is the two together — and that was read as the keychain's copy being gone.
    func testAKeyLeftInTheKeychainWithoutItsCertificateIsDeletedAndNotCalledGone() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let legacy = try fixture.mintIntoTheKeychain(commonName: "mac-files-13")
        addTeardownBlock { legacy.cleanUp() }
        let fingerprint = Fixture.sha(legacy.certificate)
        try DsseRenewedIdentityStore.writePointer(DsseDeviceIdentityPointer(
            certificateSHA256: fingerprint, privateKeyTag: legacy.tag, commonName: "mac-files-13",
            notAfter: Date().addingTimeInterval(86_400), installedAt: Date()), configDirectory: fixture.config)
        let held = try XCTUnwrap(DsseRenewedIdentityStore.keychainIdentity(certificateSHA256: fingerprint))
        var key: SecKey?
        XCTAssertEqual(SecIdentityCopyPrivateKey(held, &key), errSecSuccess)
        _ = try DsseDeviceIdentityFiles.write(certificate: legacy.certificate, privateKey: try XCTUnwrap(key),
                                              configDirectory: fixture.config)
        // The certificate goes, the key stays. (The last certificate a process added is not always deleted by
        // that process — see remove(certificate:) — so the state is asserted, not assumed.)
        DsseRenewedIdentityStore.remove(certificate: legacy.certificate)
        try XCTSkipIf(DsseRenewedIdentityStore.keychainIdentity(certificateSHA256: fingerprint) != nil,
                      "this process could not delete the certificate it added, so the state cannot be made here")
        XCTAssertTrue(DsseRenewedIdentityStore.keychainPrivateKeyRemains(for: legacy.certificate, tag: legacy.tag),
                      "fixture: the key went with the certificate")

        var lines: [String] = []
        DsseRenewedIdentityStore.moveKeychainIdentitiesIntoFiles(configDirectory: fixture.config) { lines.append($0) }

        XCTAssertFalse(DsseRenewedIdentityStore.keychainPrivateKeyRemains(for: legacy.certificate, tag: legacy.tag),
                       "a key without its certificate was left in the keychain")
        XCTAssertTrue(lines.contains { $0.contains("current finished_moving_out_of_keychain") &&
                                       $0.contains("keychain_copy_removed=true") }, "\(lines)")
    }

    // "The key is gone" is said only when the keychain answered "not found". A lookup that failed has not said so.
    func testAKeychainLookupThatFailedIsNotTheKeyBeingGone() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let certificate = try fixture.mint(commonName: "mac-files-14").certificate
        XCTAssertFalse(DsseRenewedIdentityStore.keychainPrivateKeyRemains(for: certificate, tag: "t") { _ in errSecItemNotFound })
        XCTAssertTrue(DsseRenewedIdentityStore.keychainPrivateKeyRemains(for: certificate, tag: "t") { _ in errSecSuccess })
        XCTAssertTrue(DsseRenewedIdentityStore.keychainPrivateKeyRemains(for: certificate, tag: "t") { _ in errSecInteractionNotAllowed },
                      "a lookup the keychain refused was read as the key being gone")
        XCTAssertTrue(DsseRenewedIdentityStore.keychainPrivateKeyRemains(for: certificate, tag: nil) { _ in errSecAuthFailed })
    }

    func testARenewalRetiresAKeychainIdentityInsteadOfKeepingItAsTheFallback() throws {
        let fixture = try Fixture()
        addTeardownBlock { fixture.tearDown() }
        let legacy = try fixture.mintIntoTheKeychain(commonName: "mac-files-10")
        addTeardownBlock { legacy.cleanUp() }
        let legacySHA = Fixture.sha(legacy.certificate)
        try DsseRenewedIdentityStore.writePointer(DsseDeviceIdentityPointer(
            certificateSHA256: legacySHA, privateKeyTag: legacy.tag, commonName: "mac-files-10",
            notAfter: Date().addingTimeInterval(86_400), installedAt: Date()), configDirectory: fixture.config)

        let renewed = try fixture.mint(commonName: "mac-files-10")
        try DsseRenewedIdentityStore.install(renewed, configDirectory: fixture.config, probe: { _ in true })

        let pointer = try XCTUnwrap(DsseRenewedIdentityStore.readPointer(configDirectory: fixture.config))
        XCTAssertEqual(pointer.certificateSHA256, Fixture.sha(renewed.certificate))
        XCTAssertNil(pointer.previousCertificateSHA256,
                     "an identity in the keychain was kept as the fallback, so browsers keep listing it")
        XCTAssertNil(DsseRenewedIdentityStore.keychainIdentity(certificateSHA256: legacySHA),
                     "the replaced keychain identity was left in the keychain")
    }

    func testAnIdentityStillInTheKeychainIsDueForRenewalWhateverItsAge() {
        let now = Date()
        let issued = now.addingTimeInterval(-3_600)
        let expires = now.addingTimeInterval(60 * 86_400)
        XCTAssertFalse(DsseCertificateRenewal.renewalDue(notBefore: issued, notAfter: expires,
                                                         renewIfIssuedBefore: nil, heldInKeychain: false, now: now),
                       "a fresh certificate held in a file is not due")
        XCTAssertTrue(DsseCertificateRenewal.renewalDue(notBefore: issued, notAfter: expires,
                                                        renewIfIssuedBefore: nil, heldInKeychain: true, now: now),
                      "an identity still in the keychain must be replaced now, not at two thirds of its life")
    }

    // MARK: - The report counts identities where they are kept

    func testTheReportFindsTheIdentityInItsFileAndNamesOneInTheKeychain() {
        let now = Date()
        let inForce = DsseIdentityFacts(certificateSHA256: "aa", subjectCommonName: "mac-x", issuerCommonName: "CA",
                                        notAfter: now.addingTimeInterval(86_400))
        let clean = DsseDeviceIdentityOrphans.lines(all: [inForce], deviceCommonName: "mac-x",
                                                   inForceFingerprint: "aa", now: now)
        XCTAssertEqual(clean.count, 1)
        XCTAssertTrue(clean[0].contains("no leftovers"), clean[0])

        let flagged = DsseDeviceIdentityOrphans.lines(all: [inForce], deviceCommonName: "mac-x",
                                                     inForceFingerprint: "aa", now: now, inKeychain: ["aa"])
        XCTAssertTrue(flagged.contains { $0.contains("IN KEYCHAIN") && $0.contains("(in force)") }, "\(flagged)")
    }
}

// MARK: - Fixture

// A throwaway agent-config directory and a throwaway CA, made with the system openssl so the certificates are
// issued by something other than the code under test.
private final class Fixture: @unchecked Sendable {
    let root: URL
    let config: URL
    let caCertificate: SecCertificate
    private var serial = 100

    init() throws {
        root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("dsse-idfiles-\(UUID().uuidString)")
        config = root.appendingPathComponent("config", isDirectory: true)
        try FileManager.default.createDirectory(at: config, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        // The curve is named, not spelled out: macOS refuses a certificate whose key carries explicit parameters.
        try Self.openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                          "-pkeyopt", "ec_param_enc:named_curve", "-nodes",
                          "-subj", "/CN=IdentityFilesFixtureCA", "-keyout", "ca-key.pem", "-out", "ca.pem",
                          "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE",
                          "-addext", "keyUsage=critical,keyCertSign,cRLSign"], in: root)
        caCertificate = try XCTUnwrap(Self.certificate(pemAt: root.appendingPathComponent("ca.pem")))
    }

    func tearDown() { try? FileManager.default.removeItem(at: root) }

    // sign issues a certificate for key under this CA, with the extensions given.
    func sign(key: SecKey, commonName: String, extensions: String) throws -> (SecCertificate, String) {
        serial += 1
        let csr = try DsseCertificateRenewal.certificateSigningRequestPEM(privateKey: key, commonName: commonName)
        let base = "leaf-\(serial)"
        try csr.write(to: root.appendingPathComponent("\(base).csr"), atomically: true, encoding: .utf8)
        try extensions.write(to: root.appendingPathComponent("\(base).ext"), atomically: true, encoding: .utf8)
        try Self.openssl(["x509", "-req", "-in", "\(base).csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem",
                          "-set_serial", "\(serial)", "-days", "1", "-sha256", "-extfile", "\(base).ext",
                          "-out", "\(base).pem"], in: root)
        let pemURL = root.appendingPathComponent("\(base).pem")
        let pem = try String(contentsOf: pemURL, encoding: .utf8)
        return (try XCTUnwrap(Self.certificate(pemAt: pemURL)), pem)
    }

    // mint makes a device identity the way renewal does: a key in memory, a certificate issued for it.
    func mint(commonName: String) throws -> DsseRenewedIdentity {
        let key = try DsseCertificateRenewal.generateDeviceKey()
        let (_, pem) = try sign(key: key, commonName: commonName, extensions: "extendedKeyUsage=clientAuth\n")
        let ca = try String(contentsOf: root.appendingPathComponent("ca.pem"), encoding: .utf8)
        return try DsseCertificateRenewal.validate(certificatePEM: pem, caPEM: ca, privateKey: key,
                                                   expectedCommonName: commonName)
    }

    struct Legacy: @unchecked Sendable {
        let certificate: SecCertificate
        let tag: String
        func cleanUp() {
            DsseCertificateRenewal.deleteKey(tag: tag)
            DsseRenewedIdentityStore.remove(certificate: certificate)
        }
    }

    // mintIntoTheKeychain makes an identity the way the earlier version did: the key generated permanent in the
    // keychain under a tag, and the certificate added beside it.
    func mintIntoTheKeychain(commonName: String) throws -> Legacy {
        let tag = "dsse-identity-files-test-\(UUID().uuidString)"
        var error: Unmanaged<CFError>?
        let key = try XCTUnwrap(SecKeyCreateRandomKey([
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data(tag.utf8),
            ],
        ] as CFDictionary, &error))
        let (certificate, _) = try sign(key: key, commonName: commonName, extensions: "extendedKeyUsage=clientAuth\n")
        let status = SecItemAdd([kSecClass as String: kSecClassCertificate,
                                 kSecValueRef as String: certificate] as CFDictionary, nil)
        XCTAssertTrue(status == errSecSuccess || status == errSecDuplicateItem, "certificate add status \(status)")
        return Legacy(certificate: certificate, tag: tag)
    }

    // serverIdentity is a TLS server identity for 127.0.0.1, held in memory.
    func serverIdentity() throws -> SecIdentity {
        let key = try DsseCertificateRenewal.generateDeviceKey()
        let (certificate, _) = try sign(key: key, commonName: "localhost",
                                        extensions: "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        return try XCTUnwrap(SecIdentityCreate(nil, certificate, key))
    }

    static func openssl(_ arguments: [String], in directory: URL) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = arguments
        process.currentDirectoryURL = directory
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0, "openssl \(arguments.first ?? "") failed")
    }

    static func certificate(pemAt url: URL) -> SecCertificate? {
        guard let pem = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        return DsseTransportSecurityFactory.certificates(fromPEM: pem).first
    }

    static func certificate(of identity: SecIdentity) -> SecCertificate {
        var certificate: SecCertificate?
        SecIdentityCopyCertificate(identity, &certificate)
        return certificate!
    }

    static func sha(_ certificate: SecCertificate) -> String {
        DsseRenewedIdentityStore.sha256Hex(SecCertificateCopyData(certificate) as Data)
    }

    static func mode(_ path: String) throws -> mode_t {
        var st = stat()
        guard lstat(path, &st) == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        return st.st_mode & 0o777
    }
}

// MARK: - A TLS server that requires a client certificate

// MutualTLSServer answers every request with 200 and records the SHA-256 of each client certificate it was
// shown. It requires one, so a connection that presents nothing fails rather than passing unnoticed.
private final class MutualTLSServer: @unchecked Sendable {
    private let listener: NWListener
    private let box: Box
    let port: UInt16

    final class Box: @unchecked Sendable {
        private let lock = NSLock()
        private var seen: [String] = []
        func append(_ sha: String) { lock.lock(); seen.append(sha); lock.unlock() }
        var all: [String] { lock.lock(); defer { lock.unlock() }; return seen }
    }

    var clientCertificates: [String] { box.all }

    init(identity: SecIdentity) throws {
        let queue = DispatchQueue(label: "dsse.identity-files.server")
        let seenBox = Box()
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_local_identity(options, sec_identity_create(identity)!)
        sec_protocol_options_set_peer_authentication_required(options, true)
        // Set before the parameters are built from these options.
        sec_protocol_options_set_verify_block(options, { _, trust, complete in
            let ref = sec_trust_copy_ref(trust).takeRetainedValue()
            if let chain = SecTrustCopyCertificateChain(ref) as? [SecCertificate], let leaf = chain.first {
                seenBox.append(DsseRenewedIdentityStore.sha256Hex(SecCertificateCopyData(leaf) as Data))
            }
            complete(true)
        }, queue)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        let listener = try NWListener(using: parameters, on: .any)
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.signal() }
            if case .failed = state { ready.signal() }
        }
        listener.newConnectionHandler = { connection in
            connection.start(queue: queue)
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { _, _, _, _ in
                let body = "ok"
                let response = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in
                    connection.cancel()
                })
            }
        }
        listener.start(queue: queue)
        _ = ready.wait(timeout: .now() + 10)
        guard let port = listener.port?.rawValue else {
            listener.cancel()
            throw NSError(domain: "MutualTLSServer", code: 1)
        }
        self.listener = listener
        self.port = port
        self.box = seenBox
    }

    func stop() { listener.cancel() }
}
