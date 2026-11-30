import CryptoKit
import Foundation
import Security

// DsseRenewedIdentityStore — where a renewed device identity is kept, and how it takes over from the old one.
//
// STORAGE (2026-11-25): the key and certificate of every identity this device mints are kept in a file only
// root can read (DsseDeviceIdentityFiles), one file per identity, named by the certificate's SHA-256; a small
// pointer FILE decides which of them is in force. Nothing of a minted identity goes into a keychain — see
// DsseDeviceIdentityFiles for why (browsers list keychain identities, and any local process could sign with
// the key). Identities an earlier version of this agent put in the keychain are still found, moved into files
// at start (moveKeychainIdentitiesIntoFiles), and otherwise replaced at the next renewal.
//
// The bootstrap identity still arrives either as an MDM-provisioned keychain item or as a p12 file the
// transport contract points at; this store does not touch either.
//
// WHY A POINTER FILE AND NOT KEYCHAIN LABELS. The obvious design is to label the live identity and look it up
// by name. Measured on macOS 15, that does not work, in two separate ways:
//
//   * kSecAttrLabel is IGNORED when querying kSecClassIdentity. A query using a label that cannot match
//     anything still returns every identity on the machine, so a label-keyed lookup silently returns an
//     ARBITRARY identity.
//   * kSecAttrLabel passed to SecItemAdd for a certificate is ignored too; the item appears under its subject
//     common name instead.
//
// Both were found by running the code against the real keychain rather than a stub, and either one alone would
// have produced a device that connects with the wrong certificate. (This also means the pre-existing
// DsseTransportSecurityFactory.clientIdentity(label:) does not filter by label — see
// docs/2026-07-28_macos_keychain_label_lookup_is_not_a_filter.ja.md.)
//
// So the source of truth is a file this code fully controls: it records the SHA-256 of the certificate whose
// identity is in force. Selection matches on that hash. The hash is not a secret, so persisting it is fine.
//
// REPLACEMENT IS PROVE-THEN-SWAP. The failure that matters is not "renewal did not happen" — that has weeks of
// retry budget — but "renewal happened and the device can no longer reach the Edge". The new key and
// certificate are written to their identity file, the caller proves the resulting identity can complete a real mTLS
// handshake, and ONLY THEN is the pointer file updated. Writing one small file is the single commit point, so
// there is no window in which a half-finished renewal is in force. A probe failure deletes the new material
// and leaves the pointer, and therefore the working identity, exactly as it was.

public enum DsseRenewedIdentityStoreError: Error, Equatable {
    case keyStoreFailed(OSStatus)
    case certificateStoreFailed(OSStatus)
    case identityNotResolvable
    case probeRejectedNewIdentity(String)
    case pointerWriteFailed(String)
    case identityFileWriteFailed(String)
}

// The pointer file's contents. Non-secret by construction: a hash, a name, and a date — never key material.
public struct DsseDeviceIdentityPointer: Codable, Equatable, Sendable {
    public let certificateSHA256: String
    // The keychain tag of this identity's private key, for an identity an earlier version of this agent kept in
    // the keychain — recorded so a later renewal can delete what it supersedes. Empty for an identity held in
    // its file, which is removed by its certificate's fingerprint.
    public let privateKeyTag: String
    public let commonName: String
    public let notAfter: Date
    public let installedAt: Date
    // The PREVIOUS renewed identity, kept for exactly one generation as the fallback. It was proven on the
    // wire for a whole renewal period and its issuer is a CURRENT CA — both things a years-old bootstrap
    // cannot claim, and the second one is what turned a CA retirement into an outage on 2026-08-02. Keeping
    // one generation means the fallback's freshness rides the ordinary renewal cadence instead of needing a
    // renewal cycle of its own; the generation before this one is deleted, so nothing accumulates.
    // Optional so pointer files written before these fields existed keep decoding (they read as "no
    // previous", which falls back to the bootstrap exactly as before).
    public let previousCertificateSHA256: String?
    public let previousPrivateKeyTag: String?
    // ★★★ WHICH ORGANIZATION THIS IDENTITY BELONGS TO (2026-09-04, measured on a real Mac). A device holding
    // one organization's certificate was given another organization's profile, and nothing on the device could
    // tell: the issuing CA is not on disk and not in any keychain, and the certificate completes the handshake
    // because it is the same deployment. So the device went on presenting the wrong organization's identity and
    // every flow was inspected under the deployment's CA instead of the organization's own authority.
    // Optional, and an unstamped pointer reads as "unknown" — never as "wrong". Every device in the world holds
    // an unstamped one today; refusing on absence would strand all of them.
    public let tenantID: String?

    public init(certificateSHA256: String, privateKeyTag: String, commonName: String,
                notAfter: Date, installedAt: Date,
                previousCertificateSHA256: String? = nil, previousPrivateKeyTag: String? = nil,
                tenantID: String? = nil) {
        self.certificateSHA256 = certificateSHA256
        self.privateKeyTag = privateKeyTag
        self.commonName = commonName
        self.notAfter = notAfter
        self.installedAt = installedAt
        self.previousCertificateSHA256 = previousCertificateSHA256
        self.previousPrivateKeyTag = previousPrivateKeyTag
        self.tenantID = tenantID
    }

    enum CodingKeys: String, CodingKey {
        case certificateSHA256 = "certificate_sha256"
        case privateKeyTag = "private_key_tag"
        case commonName = "common_name"
        case notAfter = "not_after"
        case installedAt = "installed_at"
        case previousCertificateSHA256 = "previous_certificate_sha256"
        case previousPrivateKeyTag = "previous_private_key_tag"
        case tenantID = "tenant_id"
    }
}

public enum DsseRenewedIdentityStore {

    // The pointer file's name inside the agent-config directory.
    public static let pointerFileName = "device_identity_pointer.json"

    // MARK: - Reading the identity in force

    // currentIdentity returns the identity the pointer file names, or nil when there is no pointer or the
    // material it names is gone. Nil means "fall back to the bootstrap identity" — NOT "use anything you can
    // find", which is what the label-based lookup was silently doing.
    // Returning nil here silently is how a renewal can fail to converge without anything looking wrong: the
    // agent falls back to the bootstrap identity, traffic keeps flowing, and the Edge goes on observing the
    // OLD certificate forever while the device asks to renew again on every poll. On 2026-08-02 that state
    // held for hours and read as healthy from every direction. Each way of ending up with no renewed
    // identity is now a distinct, named outcome — silence was the whole problem.
    public static func currentIdentity(configDirectory: URL) -> SecIdentity? {
        guard let pointer = readPointer(configDirectory: configDirectory) else {
            // Absent and corrupt call for opposite responses — "never renewed / moved aside" is normal,
            // a pointer that EXISTS but does not decode means the commit-point file itself is damaged and
            // renewal state has been lost. One label for both would make the second look like the first.
            let url = configDirectory.appendingPathComponent(pointerFileName)
            let reason = FileManager.default.fileExists(atPath: url.path)
                ? "pointer_exists_but_does_not_decode" : "no_pointer_file"
            dsseRuntimeLog("device_identity renewed_identity=absent reason=\(reason)")
            return nil
        }
        guard let found = identity(certificateSHA256: pointer.certificateSHA256, configDirectory: configDirectory,
                                   role: "renewed_identity") else {
            // The pointer names an identity this device does not hold. The renewal was recorded but its
            // identity is gone — which is NOT the same as never having renewed, and must not read the same.
            // identity(certificateSHA256:configDirectory:role:) has said which way it is gone.
            return nil
        }
        // Present is not the same as usable. install() proves a renewed identity with a real exchange before
        // putting it in force, and that proof does not survive: on 2026-08-01 a renewal that had passed its
        // probe stopped being usable by this process afterwards (the device-key ACL restriction,
        // docs/2026-07-29_macos_device_key_acl_restriction.ja.md), every tunnel failed, and the only way back
        // was moving this pointer aside by hand. An older certificate that works beats a newer one that does
        // not. docs/handoff_windows_agent.ja.md names this check as a precondition for live identity
        // resolution — it was added in a710362e and then silently lost in 39b23541, which restated the risk.
        guard canSign(with: found) else {
            dsseRuntimeLog("device_identity renewed_identity=absent reason=private_key_refuses_to_sign"
                + " sha256=\(pointer.certificateSHA256) — falling back to the bootstrap identity")
            return nil
        }
        dsseRuntimeLog("device_identity renewed_identity=in_use sha256=\(pointer.certificateSHA256)")
        return found
    }

    // previousIdentity returns the previous renewed generation — the identity the CURRENT one replaced,
    // kept for exactly this moment: the current one stopped working and the device needs something proven
    // rather than something old. Same named-outcome logging and the same canSign gate as currentIdentity;
    // callers try this before the bootstrap. Only called once the current identity has already failed, so
    // a log line here is rare and load-bearing, never chatter.
    public static func previousIdentity(configDirectory: URL) -> SecIdentity? {
        guard let pointer = readPointer(configDirectory: configDirectory),
              let sha = pointer.previousCertificateSHA256, !sha.isEmpty else {
            return nil // no previous generation recorded — pre-N-1 pointer or first renewal; not an event
        }
        guard let found = identity(certificateSHA256: sha, configDirectory: configDirectory,
                                   role: "previous_identity") else {
            return nil
        }
        guard canSign(with: found) else {
            dsseRuntimeLog("device_identity previous_identity=absent reason=private_key_refuses_to_sign sha256=\(sha)")
            return nil
        }
        dsseRuntimeLog("device_identity previous_identity=in_use sha256=\(sha) — the current renewed identity failed and the prior generation is carrying the device")
        return found
    }

    /// canSign asks the only question that matters about a private key an agent is about to depend on: will it
    /// sign. A key can be found, be linked to its certificate, and still refuse — which is indistinguishable
    /// from a healthy identity until a handshake fails.
    static func canSign(with identity: SecIdentity) -> Bool {
        var key: SecKey?
        guard SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key else { return false }
        let algorithm: SecKeyAlgorithm = .ecdsaSignatureMessageX962SHA256
        guard SecKeyIsAlgorithmSupported(key, .sign, algorithm) else {
            // A key of another type is not evidence of breakage; leave it to the handshake.
            return true
        }
        var error: Unmanaged<CFError>?
        let probe = Data("dsse-identity-usability-probe".utf8) as CFData
        let signature = SecKeyCreateSignature(key, algorithm, probe, &error)
        return signature != nil
    }

    public static func readPointer(configDirectory: URL) -> DsseDeviceIdentityPointer? {
        let url = configDirectory.appendingPathComponent(pointerFileName)
        guard let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(DsseDeviceIdentityPointer.self, from: data)
    }

    // MARK: - Installing a renewal

    // install stores a renewed identity, proves it works, and only then puts it in force.
    //
    // probe receives the candidate identity and must return true only if a real mTLS exchange with the Edge
    // succeeded using it. It is injected so the caller decides what "works" means, and so this is testable
    // without pretending about the network.
    @discardableResult
    /// - Parameter tenantID: the organization this identity was issued for, taken from the profile the device
    ///   enrolled or renewed against. Stamped onto the pointer so the next start can tell whether the identity
    ///   in hand belongs to the organization the device has been GIVEN — a question nothing else on the device
    ///   can answer, because the issuing CA is neither on disk nor in any keychain. nil leaves it unstamped,
    ///   which reads as "unknown" and never as "wrong".
    public static func install(_ renewed: DsseRenewedIdentity,
                               configDirectory: URL,
                               probe: (SecIdentity) -> Bool,
                               log: ((String) -> Void)? = nil,
                               tenantID: String? = nil) throws -> SecIdentity {
        let fingerprint = sha256Hex(SecCertificateCopyData(renewed.certificate) as Data)
        // Read before anything changes, so the material this renewal replaces can be cleaned up afterwards.
        let superseded = readPointer(configDirectory: configDirectory)

        // The key and the certificate are written together, as one file named by the certificate's SHA-256; the
        // identity is assembled from that file, which is exactly how it will be read on every later start.
        let alreadyHeld = DsseDeviceIdentityFiles.holds(certificateSHA256: fingerprint, configDirectory: configDirectory)
        do {
            try DsseDeviceIdentityFiles.write(certificate: renewed.certificate, privateKey: renewed.privateKey,
                                              configDirectory: configDirectory)
        } catch {
            throw DsseRenewedIdentityStoreError.identityFileWriteFailed("\(error)")
        }
        // A rollback removes only what this install wrote: re-installing a certificate the device already holds
        // must not delete the file the identity in force is read from.
        func rollBack() {
            if !alreadyHeld {
                DsseDeviceIdentityFiles.remove(certificateSHA256: fingerprint, configDirectory: configDirectory)
            }
        }

        guard let candidate = DsseDeviceIdentityFiles.identity(certificateSHA256: fingerprint,
                                                               configDirectory: configDirectory) else {
            rollBack()
            throw DsseRenewedIdentityStoreError.identityNotResolvable
        }

        // Prove it on the wire while it is still inert. Nothing selects this certificate until the pointer
        // names it, so a failure here costs nothing.
        guard probe(candidate) else {
            rollBack()
            log?("certificate_renewal probe REJECTED the new identity — it was removed and the existing " +
                 "certificate remains in force; renewal will be retried")
            throw DsseRenewedIdentityStoreError.probeRejectedNewIdentity(
                "the renewed identity could not complete an mTLS handshake with the Edge")
        }

        // The single commit point. The identity being superseded is NOT deleted — it becomes the previous
        // generation, this device's fallback: proven on the wire for a whole renewal period and issued by a
        // current CA, which is everything a years-old bootstrap is not. Re-installing the same certificate
        // keeps whatever previous generation already existed rather than pointing the fallback at itself.
        //
        // ★ EXCEPT AN IDENTITY STILL IN THE KEYCHAIN. One an earlier version left there is the thing this store
        // exists to move out: browsers list it and any local process can sign with it. It is retired the moment
        // its replacement is committed rather than kept for a renewal period as the fallback.
        let replacing = superseded.map { $0.certificateSHA256 != fingerprint } ?? false
        let supersededInFile = superseded.map {
            DsseDeviceIdentityFiles.holds(certificateSHA256: $0.certificateSHA256, configDirectory: configDirectory)
        } ?? false
        let keepAsPrevious = replacing && supersededInFile
        let previousSHA: String?
        let previousTag: String?
        if keepAsPrevious {
            previousSHA = superseded?.certificateSHA256
            previousTag = superseded?.privateKeyTag
        } else if replacing {
            previousSHA = nil
            previousTag = nil
        } else {
            previousSHA = superseded?.previousCertificateSHA256
            previousTag = superseded?.previousPrivateKeyTag
        }
        do {
            try writePointer(DsseDeviceIdentityPointer(
                certificateSHA256: fingerprint,
                privateKeyTag: "",
                commonName: renewed.commonName,
                notAfter: renewed.notAfter,
                installedAt: Date(),
                previousCertificateSHA256: previousSHA,
                previousPrivateKeyTag: previousTag,
                tenantID: tenantID ?? superseded?.tenantID),
                             configDirectory: configDirectory)
        } catch {
            rollBack()
            throw DsseRenewedIdentityStoreError.pointerWriteFailed(error.localizedDescription)
        }

        // Only now that the new identity is committed and working: drop what is no longer kept. Done AFTER the
        // commit, never before — if this step fails the device still has a working identity, whereas deleting
        // first would risk a window with none. Exactly one previous generation is retained, so nothing
        // accumulates.
        if replacing, let superseded {
            var drop: [(sha: String, tag: String?)] = []
            if let n2 = superseded.previousCertificateSHA256, !n2.isEmpty, n2 != fingerprint {
                drop.append((n2, superseded.previousPrivateKeyTag))
            }
            if !keepAsPrevious {
                drop.append((superseded.certificateSHA256, superseded.privateKeyTag))
            }
            for (sha, tag) in drop {
                remove(certificateSHA256: sha, configDirectory: configDirectory)
                if let tag, !tag.isEmpty { DsseCertificateRenewal.deleteKey(tag: tag) }
                log?("certificate_renewal removed superseded identity fingerprint=\(sha.prefix(16))")
            }
        }

        log?("certificate_renewal INSTALLED identity=\(renewed.commonName) " +
             "not_after=\(ISO8601DateFormatter().string(from: renewed.notAfter)) fingerprint=\(fingerprint.prefix(16))")
        return candidate
    }

    static func writePointer(_ pointer: DsseDeviceIdentityPointer, configDirectory: URL) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(pointer)
        let url = configDirectory.appendingPathComponent(pointerFileName)
        // Atomic: a torn pointer file would leave the device unable to decide which identity is current.
        try data.write(to: url, options: .atomic)
    }

    // MARK: - Finding an identity, keyed by certificate rather than by label

    // identity(certificateSHA256:configDirectory:) finds the identity whose certificate has exactly this
    // fingerprint: in its identity file, or — for one an earlier version of this agent stored — in the keychain.
    static func identity(certificateSHA256 fingerprint: String, configDirectory: URL,
                         role: String? = nil) -> SecIdentity? {
        switch DsseDeviceIdentityFiles.read(certificateSHA256: fingerprint, configDirectory: configDirectory) {
        case .loaded(let identity):
            return identity
        case .refused(let why):
            // A file that is there and is refused is never papered over with a keychain copy: it says something
            // happened to the identity, and that has to be visible.
            if let role {
                dsseRuntimeLog("device_identity \(role)=absent reason=identity_file_refused sha256=\(fingerprint) detail=\(why)")
            }
            return nil
        case .absent:
            if let found = keychainIdentity(certificateSHA256: fingerprint) {
                if let role {
                    dsseRuntimeLog("device_identity \(role) held_in=keychain sha256=\(fingerprint) — kept there by an " +
                                   "earlier version; it moves to its identity file at start or at the next renewal")
                }
                return found
            }
            if let role {
                dsseRuntimeLog("device_identity \(role)=absent reason=pointer_names_an_identity_this_device_does_not_hold " +
                               "sha256=\(fingerprint)")
            }
            return nil
        }
    }

    // keychainIdentity(certificateSHA256:) finds an identity an earlier version of this agent kept in the
    // keychain.
    //
    // It enumerates and compares rather than asking the keychain to filter, because the keychain does not
    // filter identity queries by label at all. Comparing the certificate bytes is unambiguous.
    static func keychainIdentity(certificateSHA256 fingerprint: String) -> SecIdentity? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnRef as String: true,
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let identities = result as? [SecIdentity] else {
            return nil
        }
        for identity in identities {
            var certificate: SecCertificate?
            guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess,
                  let certificate else { continue }
            if sha256Hex(SecCertificateCopyData(certificate) as Data) == fingerprint { return identity }
        }
        return nil
    }

    // currentIsHeldInKeychain says whether the identity in force is still one an earlier version put in the
    // keychain. Renewal treats that as due: the renewal is what moves it out when it could not be moved as is.
    public static func currentIsHeldInKeychain(configDirectory: URL) -> Bool {
        guard let pointer = readPointer(configDirectory: configDirectory) else { return false }
        guard !DsseDeviceIdentityFiles.holds(certificateSHA256: pointer.certificateSHA256,
                                             configDirectory: configDirectory) else { return false }
        return keychainIdentity(certificateSHA256: pointer.certificateSHA256) != nil
    }

    // MARK: - Moving identities out of the keychain

    // moveKeychainIdentitiesIntoFiles moves the identities the pointer names — the one in force and the
    // previous generation — out of the keychain into identity files, for a device an earlier version of this
    // agent enrolled. Run at start, before anything resolves the identity.
    //
    // The same identity is kept, so nothing has to be asked of the Edge: the key is copied out, the copy is
    // proven to sign and to form the identity from its file, and only then are the keychain items deleted. A
    // key the keychain will not let out stays where it is and is said so; renewal then replaces it (see
    // currentIsHeldInKeychain), and the identity it is replaced by is never put back in a keychain.
    public static func moveKeychainIdentitiesIntoFiles(configDirectory: URL, log: (String) -> Void) {
        guard let pointer = readPointer(configDirectory: configDirectory) else { return }
        let named: [(role: String, sha: String?, tag: String?)] = [
            ("current", pointer.certificateSHA256, pointer.privateKeyTag),
            ("previous", pointer.previousCertificateSHA256, pointer.previousPrivateKeyTag),
        ]
        for (role, sha, tag) in named {
            guard let sha, !sha.isEmpty else { continue }
            if DsseDeviceIdentityFiles.holds(certificateSHA256: sha, configDirectory: configDirectory) {
                // The file is there, so the copy was made — by a move that may have stopped before the keychain's
                // copy was deleted. The file being there is not the keychain's copy being gone.
                finishAMoveThatStopped(role: role, sha: sha, tag: tag, configDirectory: configDirectory, log: log)
                continue
            }
            guard let legacy = keychainIdentity(certificateSHA256: sha) else { continue }
            var certificate: SecCertificate?
            var key: SecKey?
            guard SecIdentityCopyCertificate(legacy, &certificate) == errSecSuccess, let certificate,
                  SecIdentityCopyPrivateKey(legacy, &key) == errSecSuccess, let key else {
                log("device_identity \(role) still_in_keychain sha256=\(sha.prefix(16)) reason=unreadable — " +
                    "renewal will replace it")
                continue
            }
            do {
                try DsseDeviceIdentityFiles.write(certificate: certificate, privateKey: key,
                                                  configDirectory: configDirectory)
            } catch {
                log("device_identity \(role) still_in_keychain sha256=\(sha.prefix(16)) reason=\(error) — " +
                    "renewal will replace it")
                continue
            }
            guard let moved = DsseDeviceIdentityFiles.identity(certificateSHA256: sha, configDirectory: configDirectory),
                  canSign(with: moved) else {
                DsseDeviceIdentityFiles.remove(certificateSHA256: sha, configDirectory: configDirectory)
                log("device_identity \(role) still_in_keychain sha256=\(sha.prefix(16)) reason=the_copy_does_not_sign — " +
                    "renewal will replace it")
                continue
            }
            removeFromKeychain(certificate: certificate, key: key, tag: tag)
            // The KEY is what is asked about. An identity is a certificate and a key together, so "no identity
            // is found" is also what a keychain that lost only the certificate answers — with the key, the part
            // an ordinary process could sign with, still in it.
            let gone = !keychainPrivateKeyRemains(for: certificate, tag: tag)
            log("device_identity \(role) moved_out_of_keychain sha256=\(sha.prefix(16)) keychain_copy_removed=\(gone)")
        }
    }

    // finishAMoveThatStopped deletes what a move left in the keychain when it stopped between writing the file
    // and deleting the keychain's copy, or after deleting only the certificate. Until this, the next start saw
    // the file and looked no further, and the old key stayed where a process of the signed-in user could sign
    // with it as this device.
    //
    // The file's copy is proven to sign first, as in the move itself: the keychain's copy is not deleted for a
    // file that cannot stand in for it.
    static func finishAMoveThatStopped(role: String, sha: String, tag: String?, configDirectory: URL,
                                       log: (String) -> Void) {
        let legacy = keychainIdentity(certificateSHA256: sha)
        let inFile = DsseDeviceIdentityFiles.certificates(configDirectory: configDirectory)
            .first { sha256Hex(SecCertificateCopyData($0) as Data) == sha }
        var certificate = inFile
        var key: SecKey?
        if let legacy {
            var held: SecCertificate?
            if SecIdentityCopyCertificate(legacy, &held) == errSecSuccess, let held { certificate = held }
            SecIdentityCopyPrivateKey(legacy, &key)
        }
        guard let certificate else { return }
        guard legacy != nil || keychainPrivateKeyRemains(for: certificate, tag: tag) else { return }
        guard let moved = DsseDeviceIdentityFiles.identity(certificateSHA256: sha, configDirectory: configDirectory),
              canSign(with: moved) else {
            log("device_identity \(role) still_in_keychain sha256=\(sha.prefix(16)) reason=the_file_does_not_sign — " +
                "renewal will replace it")
            return
        }
        remove(certificate: certificate)
        if let tag, !tag.isEmpty { DsseCertificateRenewal.deleteKey(tag: tag) }
        if let key { SecItemDelete([kSecClass as String: kSecClassKey, kSecValueRef as String: key] as CFDictionary) }
        if let label = keychainKeyLabel(for: certificate) {
            SecItemDelete([kSecClass as String: kSecClassKey,
                           kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                           kSecAttrApplicationLabel as String: label] as CFDictionary)
        }
        let gone = !keychainPrivateKeyRemains(for: certificate, tag: tag)
        log("device_identity \(role) finished_moving_out_of_keychain sha256=\(sha.prefix(16)) keychain_copy_removed=\(gone)")
    }

    // keychainKeyLabel is the label the keychain files a key under: the hash of its public key, which the
    // certificate carries. It finds the private key of a certificate whether or not the certificate is still in
    // the keychain beside it.
    static func keychainKeyLabel(for certificate: SecCertificate) -> Data? {
        guard let publicKey = SecCertificateCopyKey(certificate),
              let attributes = SecKeyCopyAttributes(publicKey) as? [String: Any] else { return nil }
        return attributes[kSecAttrApplicationLabel as String] as? Data
    }

    // keychainPrivateKeyRemains says whether the private key of this certificate is still in the keychain: by
    // the tag the pointer recorded, and by the key's own label.
    //
    // Only "not found" is the key being gone. A lookup that FAILED — the keychain locked, the query refused —
    // has not said the key is gone, and is counted as the key remaining: what is written in the log about a
    // removal is then never "removed" on the strength of a question that was not answered.
    static func keychainPrivateKeyRemains(for certificate: SecCertificate, tag: String?) -> Bool {
        keychainPrivateKeyRemains(for: certificate, tag: tag) { query in
            var result: CFTypeRef?
            return SecItemCopyMatching(query as CFDictionary, &result)
        }
    }

    static func keychainPrivateKeyRemains(for certificate: SecCertificate, tag: String?,
                                          lookup: ([String: Any]) -> OSStatus) -> Bool {
        func found(_ query: [String: Any]) -> Bool {
            var q = query
            q[kSecClass as String] = kSecClassKey
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            q[kSecReturnAttributes as String] = true
            return lookup(q) != errSecItemNotFound
        }
        if let tag, !tag.isEmpty, found([kSecAttrApplicationTag as String: Data(tag.utf8)]) { return true }
        if let label = keychainKeyLabel(for: certificate),
           found([kSecAttrKeyClass as String: kSecAttrKeyClassPrivate, kSecAttrApplicationLabel as String: label]) {
            return true
        }
        return false
    }

    // removeFromKeychain deletes one legacy identity's certificate and key from the keychain: the key by the tag
    // the pointer recorded when there is one, otherwise by reference.
    static func removeFromKeychain(certificate: SecCertificate, key: SecKey, tag: String?) {
        remove(certificate: certificate)
        if let tag, !tag.isEmpty {
            DsseCertificateRenewal.deleteKey(tag: tag)
        }
        SecItemDelete([kSecClass as String: kSecClassKey, kSecValueRef as String: key] as CFDictionary)
    }

    // remove deletes exactly the certificate with this fingerprint and the key tagged for it. Scoped this
    // tightly on purpose: a rollback that deleted by name or by label could take out the identity the device
    // is currently connecting with.
    // remove(certificate:) deletes a certificate we still hold a reference to. PREFER THIS.
    //
    // MEASURED LIMIT, stated plainly because it is not fixable from here: the LAST certificate a process adds
    // cannot be deleted by that same process. Delete-by-reference, delete-by-serial+issuer and
    // enumerate-then-delete were all tried; the item stays invisible to this process's keychain searches while
    // being plainly present to `security find-certificate`, and the NEXT process removes it without trouble.
    // Repeated runs confirm it does not accumulate — each run clears its predecessor's straggler and leaves
    // exactly one of its own.
    //
    // Why this is acceptable rather than a leak worth blocking on: the PRIVATE KEY is deleted reliably (that
    // path uses kSecAttrApplicationTag, which behaves), and a certificate without its key forms no identity
    // and cannot authenticate anything. What lingers is a public certificate — not secret, not usable, and
    // superseded at the next renewal. The security-critical half of the rollback is intact; the cosmetic half
    // is delayed.
    static func remove(certificate: SecCertificate) {
        if SecItemDelete([kSecClass as String: kSecClassCertificate,
                          kSecValueRef as String: certificate] as CFDictionary) == errSecSuccess {
            return
        }
        // Serial number and issuer are indexed certificate attributes, so this matches the stored item without
        // a full scan.
        guard let serial = SecCertificateCopySerialNumberData(certificate, nil) as Data?,
              let issuer = SecCertificateCopyNormalizedIssuerSequence(certificate) as Data? else { return }
        SecItemDelete([kSecClass as String: kSecClassCertificate,
                       kSecAttrSerialNumber as String: serial,
                       kSecAttrIssuer as String: issuer] as CFDictionary)
    }

    // remove(certificateSHA256:configDirectory:) is for material we only know by fingerprint — the identity a
    // renewal supersedes, recorded in a pointer file written by an earlier run. It removes the identity file
    // and, for an identity an earlier version kept in the keychain, the keychain certificate (the key goes by
    // its tag, which the caller holds).
    static func remove(certificateSHA256 fingerprint: String, configDirectory: URL) {
        DsseDeviceIdentityFiles.remove(certificateSHA256: fingerprint, configDirectory: configDirectory)
        guard let certificate = certificate(sha256: fingerprint) else { return }
        remove(certificate: certificate)
    }

    // certificate(sha256:) finds a stored certificate by its fingerprint, or nil when it is not there.
    static func certificate(sha256 fingerprint: String) -> SecCertificate? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnRef as String: true,
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let certificates = result as? [SecCertificate] else {
            return nil
        }
        return certificates.first { sha256Hex(SecCertificateCopyData($0) as Data) == fingerprint }
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
