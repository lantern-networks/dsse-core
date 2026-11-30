import CryptoKit
import Darwin
import Foundation
import Security

// DsseDeviceIdentityFiles — where this device keeps the key and certificate it minted: one file per identity in
// a directory only the extension's own user (root) can open, assembled into a SecIdentity in memory whenever
// the identity is needed. Nothing of the device identity is put in any keychain.
//
// ★★★ WHY NOT THE KEYCHAIN (2026-11-25). The extension runs as root, and every keychain it can write is one
// the rest of the Mac reads too:
//
//   * Browsers list the identities in the System keychain. A DSSE door that accepts an optional client
//     certificate — the step-up page on a layout without portal names is served there — names the device CA
//     as acceptable, Chrome finds the device identity issued by it, and asks the person which certificate to
//     send. Cancelling works; the question should never have been asked, and a person who is not an
//     administrator cannot answer it any other way.
//   * The key's access control does not stop an ordinary local process from signing with it — measured on a
//     real Mac, and the reason DsseDeviceIdentityOrphans calls every leftover a live duplicate credential. Any
//     program any user runs could prove itself to the Edge as this device.
//
// The two placements that would have fixed both inside the keychain are not available to a system extension.
// Measured from the extension itself: the data-protection keychain answers errSecNotAvailable (-25291 — the
// extension runs outside any login session), and a Secure Enclave key is created but cannot be stored
// (errSecMissingEntitlement, -34018, even with the access group in the signed entitlements), because the
// Enclave's keys are stored in that same data-protection keychain.
//
// A directory of mode 0700 owned by root answers both: no other user can list it or read a file in it, and no
// browser or keychain query can find what is in it. Root could always reach the key (the System keychain's
// own master key is a root-readable file), so nothing is given up there.
//
// SecIdentityCreate (public since macOS 10.12) pairs a certificate with a private key held in memory, so the
// same identity works on every macOS this agent supports — there is no version on which the identity has to
// go back into a keychain to be usable.

public enum DsseDeviceIdentityFilesError: Error, Equatable {
    case keyNotExportable(String)
    case keyDoesNotMatchCertificate
    case directoryUnusable(String)
    case writeFailed(String)
}

// The outcome of reading one identity file. Each way of not getting an identity is named, because "absent" and
// "present but refused" call for different responses, and one nil for both is how a device ends up falling back
// without anything saying why.
public enum DsseDeviceIdentityFileRead {
    case loaded(SecIdentity)
    case absent
    case refused(String)
}

public enum DsseDeviceIdentityFiles {

    // The directory inside the agent-config directory.
    public static let directoryName = "device-identity"
    static let fileExtension = "identity"
    static let directoryMode: mode_t = 0o700
    static let fileMode: mode_t = 0o600
    static let formatVersion = 1

    struct Contents: Codable {
        let format: Int
        let certificate: String // base64 DER
        let privateKey: String  // base64, SecKeyCopyExternalRepresentation of an EC P-256 private key

        enum CodingKeys: String, CodingKey {
            case format
            case certificate
            case privateKey = "private_key"
        }
    }

    public static func directory(configDirectory: URL) -> URL {
        configDirectory.appendingPathComponent(directoryName, isDirectory: true)
    }

    static func fileURL(certificateSHA256 fingerprint: String, configDirectory: URL) -> URL {
        directory(configDirectory: configDirectory)
            .appendingPathComponent("\(fingerprint).\(fileExtension)", isDirectory: false)
    }

    // MARK: - Writing

    // write stores an identity's certificate and private key, and returns the certificate's SHA-256 — the name
    // the pointer file uses. The file is complete before it has its final name (written to a temporary name in
    // the same directory, flushed, then renamed), so a reader sees either no file or the whole of it.
    @discardableResult
    public static func write(certificate: SecCertificate, privateKey: SecKey, configDirectory: URL) throws -> String {
        guard publicKeyOf(privateKey) == publicKeyOf(certificate), publicKeyOf(privateKey) != nil else {
            throw DsseDeviceIdentityFilesError.keyDoesNotMatchCertificate
        }
        var exportError: Unmanaged<CFError>?
        guard let keyData = SecKeyCopyExternalRepresentation(privateKey, &exportError) as Data? else {
            let detail = (exportError?.takeRetainedValue()).map { String(describing: $0) } ?? "unknown"
            throw DsseDeviceIdentityFilesError.keyNotExportable(detail)
        }
        let der = SecCertificateCopyData(certificate) as Data
        let fingerprint = sha256Hex(der)
        let body = try JSONEncoder().encode(Contents(format: formatVersion,
                                                     certificate: der.base64EncodedString(),
                                                     privateKey: keyData.base64EncodedString()))
        let dir = try preparedDirectory(configDirectory: configDirectory)
        let final = fileURL(certificateSHA256: fingerprint, configDirectory: configDirectory)
        try writeAtomically(body, to: final, in: dir)
        return fingerprint
    }

    // preparedDirectory creates the directory with mode 0700, or brings an existing one back to it. A path that
    // is not a real directory (a symbolic link, a file) is refused rather than followed: whatever put it there
    // would decide where the device's private key is written.
    static func preparedDirectory(configDirectory: URL) throws -> URL {
        let dir = directory(configDirectory: configDirectory)
        var st = stat()
        if lstat(dir.path, &st) != 0 {
            guard errno == ENOENT else {
                throw DsseDeviceIdentityFilesError.directoryUnusable("lstat errno=\(errno)")
            }
            if mkdir(dir.path, directoryMode) != 0 && errno != EEXIST {
                throw DsseDeviceIdentityFilesError.directoryUnusable("mkdir errno=\(errno)")
            }
            guard lstat(dir.path, &st) == 0 else {
                throw DsseDeviceIdentityFilesError.directoryUnusable("lstat after mkdir errno=\(errno)")
            }
        }
        try checkDirectory(st, path: dir.path)
        return dir
    }

    // checkDirectory accepts only a real directory owned by this process's user, and narrows its mode to 0700
    // when something widened it. Narrowing rather than refusing: a widened mode is a reason to close the door,
    // not to stop presenting the identity.
    static func checkDirectory(_ st: stat, path: String) throws {
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw DsseDeviceIdentityFilesError.directoryUnusable("\(path) is not a directory")
        }
        guard st.st_uid == geteuid() else {
            throw DsseDeviceIdentityFilesError.directoryUnusable("\(path) is owned by uid \(st.st_uid), not \(geteuid())")
        }
        if (st.st_mode & 0o777) != directoryMode {
            guard chmod(path, directoryMode) == 0 else {
                throw DsseDeviceIdentityFilesError.directoryUnusable("chmod errno=\(errno)")
            }
            dsseRuntimeLog("device_identity store_directory_mode_narrowed from=\(String(st.st_mode & 0o777, radix: 8)) to=700")
        }
    }

    static func writeAtomically(_ body: Data, to final: URL, in dir: URL) throws {
        let temporary = dir.appendingPathComponent(".\(UUID().uuidString).tmp")
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, fileMode)
        guard fd >= 0 else { throw DsseDeviceIdentityFilesError.writeFailed("open errno=\(errno)") }
        var ok = false
        defer {
            if !ok { unlink(temporary.path) }
        }
        // O_CREAT honours the umask; the mode is set explicitly so it is 0600 whatever the umask was.
        guard fchmod(fd, fileMode) == 0 else {
            close(fd)
            throw DsseDeviceIdentityFilesError.writeFailed("fchmod errno=\(errno)")
        }
        let written = body.withUnsafeBytes { raw -> Int in
            var offset = 0
            while offset < raw.count {
                let n = Darwin.write(fd, raw.baseAddress! + offset, raw.count - offset)
                if n <= 0 { return -1 }
                offset += n
            }
            return offset
        }
        guard written == body.count, fsync(fd) == 0 else {
            close(fd)
            throw DsseDeviceIdentityFilesError.writeFailed("write errno=\(errno)")
        }
        close(fd)
        guard rename(temporary.path, final.path) == 0 else {
            throw DsseDeviceIdentityFilesError.writeFailed("rename errno=\(errno)")
        }
        ok = true
        // The rename is the commit; flushing the directory makes it survive a power cut.
        let dfd = open(dir.path, O_RDONLY)
        if dfd >= 0 { fsync(dfd); close(dfd) }
    }

    // MARK: - Reading

    // read loads the identity whose certificate has this SHA-256. The certificate in the file must hash to the
    // name it is stored under, and its public key must be the private key's — a file renamed or edited by hand
    // is refused, never presented.
    public static func read(certificateSHA256 fingerprint: String, configDirectory: URL) -> DsseDeviceIdentityFileRead {
        let dir = directory(configDirectory: configDirectory)
        var dst = stat()
        if lstat(dir.path, &dst) != 0 { return .absent }
        do { try checkDirectory(dst, path: dir.path) } catch { return .refused("\(error)") }

        let url = fileURL(certificateSHA256: fingerprint, configDirectory: configDirectory)
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else {
            return errno == ENOENT ? .absent : .refused("open errno=\(errno)")
        }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            return .refused("not a regular file")
        }
        guard st.st_uid == geteuid() else {
            return .refused("owned by uid \(st.st_uid), not \(geteuid())")
        }
        if (st.st_mode & 0o777) != fileMode {
            if fchmod(fd, fileMode) == 0 {
                dsseRuntimeLog("device_identity store_file_mode_narrowed from=\(String(st.st_mode & 0o777, radix: 8)) to=600")
            } else {
                return .refused("mode \(String(st.st_mode & 0o777, radix: 8)) could not be narrowed (errno=\(errno))")
            }
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        guard let body = try? handle.readToEnd(), !body.isEmpty else { return .refused("unreadable") }
        guard let contents = try? JSONDecoder().decode(Contents.self, from: body) else {
            return .refused("does not decode")
        }
        guard contents.format == formatVersion else {
            return .refused("format \(contents.format) is not \(formatVersion)")
        }
        guard let der = Data(base64Encoded: contents.certificate),
              let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            return .refused("certificate does not parse")
        }
        guard sha256Hex(der) == fingerprint else {
            return .refused("certificate does not match the name it is stored under")
        }
        guard let keyData = Data(base64Encoded: contents.privateKey) else {
            return .refused("private key does not decode")
        }
        var keyError: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(keyData as CFData, [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256,
        ] as CFDictionary, &keyError) else {
            return .refused("private key does not load")
        }
        guard let pub = publicKeyOf(key), pub == publicKeyOf(certificate) else {
            return .refused("private key does not match the certificate")
        }
        guard let identity = SecIdentityCreate(nil, certificate, key) else {
            return .refused("no identity forms from the certificate and key")
        }
        return .loaded(identity)
    }

    public static func identity(certificateSHA256 fingerprint: String, configDirectory: URL) -> SecIdentity? {
        if case .loaded(let identity) = read(certificateSHA256: fingerprint, configDirectory: configDirectory) {
            return identity
        }
        return nil
    }

    // holds says whether a file for this certificate exists — whether or not it loads. Used to decide where an
    // identity lives (file or, from an earlier version, keychain), not whether it works.
    public static func holds(certificateSHA256 fingerprint: String, configDirectory: URL) -> Bool {
        var st = stat()
        return lstat(fileURL(certificateSHA256: fingerprint, configDirectory: configDirectory).path, &st) == 0
    }

    // certificates returns the certificate of every identity file in the directory — public material only, for
    // reporting which identities this device holds.
    public static func certificates(configDirectory: URL) -> [SecCertificate] {
        let dir = directory(configDirectory: configDirectory)
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return [] }
        return names.sorted().compactMap { name -> SecCertificate? in
            guard name.hasSuffix(".\(fileExtension)") else { return nil }
            let fingerprint = String(name.dropLast(fileExtension.count + 1))
            guard case .loaded(let identity) = read(certificateSHA256: fingerprint, configDirectory: configDirectory) else {
                return nil
            }
            var certificate: SecCertificate?
            guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess else { return nil }
            return certificate
        }
    }

    // MARK: - Removing

    // remove deletes the file for exactly this certificate. Never by pattern: the identity in force lives in the
    // same directory.
    public static func remove(certificateSHA256 fingerprint: String, configDirectory: URL) {
        unlink(fileURL(certificateSHA256: fingerprint, configDirectory: configDirectory).path)
    }

    // MARK: - Start-up check

    // probeWritable answers at start, rather than on the day a certificate comes due, whether this process can
    // keep an identity here: the directory can be prepared, and a file written into it reads back and goes.
    public static func probeWritable(configDirectory: URL) -> (ok: Bool, detail: String) {
        do {
            let dir = try preparedDirectory(configDirectory: configDirectory)
            let probe = dir.appendingPathComponent(".writability-probe")
            unlink(probe.path)
            try writeAtomically(Data("probe".utf8), to: probe, in: dir)
            let back = try? Data(contentsOf: probe)
            unlink(probe.path)
            guard back == Data("probe".utf8) else { return (false, "written but not read back") }
            return (true, "directory mode 700, file mode 600")
        } catch {
            return (false, "\(error)")
        }
    }

    // MARK: - Helpers

    static func publicKeyOf(_ privateKey: SecKey) -> Data? {
        guard let pub = SecKeyCopyPublicKey(privateKey) else { return nil }
        return SecKeyCopyExternalRepresentation(pub, nil) as Data?
    }

    static func publicKeyOf(_ certificate: SecCertificate) -> Data? {
        guard let pub = SecCertificateCopyKey(certificate) else { return nil }
        return SecKeyCopyExternalRepresentation(pub, nil) as Data?
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
