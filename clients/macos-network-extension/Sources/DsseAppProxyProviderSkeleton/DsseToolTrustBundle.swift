import CryptoKit
import Foundation
import Security

/// The CA file command-line tools are pointed at (SSL_CERT_FILE and its siblings), kept in step with the
/// interception roots this Mac trusts.
///
/// ★★★ IT WAS WRITTEN ONCE, AT INSTALL, AND A SWITCH OF THE INTERCEPTION ROOT LEFT IT BEHIND (2026-12-05,
/// sa.lab051). The installer writes the system anchors plus the root in force at that moment. After the
/// organization switched to its next root, the browser kept working (it reads the keychain, where the new root
/// had been installed) and every tool that reads this file — git, gh, python, curl, node, aws — failed TLS to
/// every inspected destination with "certificate signed by unknown authority". Nothing on the device said why.
///
/// So the file follows the trust check: the roots the organization announces (in force, staged and retiring)
/// that this machine trusts MACHINE-WIDE (admin or system trust settings — the file is read by every user's
/// tools, so a root one user trusted for themselves does not go in), plus the system anchors, and the
/// deployment's anchor while it is the issuer of one of those roots (anchorsThatIssued). It is rewritten only when the installer created it, only when the
/// machine-wide trust settings were read, and only when the content changes.
///
/// ★★ THE LAST ROOT TAKEN OUT STAYED IN THE FILE (2026-12-07, review). The file was not rewritten when no
/// announced root was found, on the reasoning that finding nothing is no information. Not being able to READ the
/// trust settings is no information; reading them and finding that the one root this Mac trusted is gone, or is
/// no longer trusted for TLS, is the administrator's decision, and every tool pointed at this file went on
/// trusting the root they had removed. So: settings read and nothing trusted — the file is written without it;
/// settings not read — the file is left as it is.
public enum DsseToolTrustBundle {
    public static let defaultPath = "/Library/Application Support/Dsse/trusted_ca_bundle.pem"
    public static let deploymentAnchorFileName = "deployment-anchor.pem"
    /// The installer's own floor: fewer readable system anchors than this and the bundle would distrust most of
    /// the internet.
    static let minimumSystemAnchors = 50

    public enum Outcome: Equatable {
        case notInstalled
        case nothingFound
        case tooFewSystemAnchors(Int)
        case unchanged
        case written(roots: Int)
        case failed(String)
    }

    /// compose builds the file: system anchors, then the announced roots (sorted by fingerprint, so the same
    /// set always produces the same bytes), then the deployment anchor unless it is already among them.
    static func compose(systemAnchors: [Data], roots: [Data], deploymentAnchorPEM: String?) -> String {
        var seen = Set<String>()
        var out = ""
        func add(_ der: Data) {
            let fp = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
            guard seen.insert(fp).inserted else { return }
            out += pem(der)
        }
        systemAnchors.forEach(add)
        roots.sorted { fingerprint($0) < fingerprint($1) }.forEach(add)
        for der in derBlocks(inPEM: deploymentAnchorPEM ?? "") { add(der) }
        return out
    }

    /// refresh rewrites the file at `path` from the given roots. `systemAnchors` is read only when there is
    /// something to write.
    /// `trustSettingsRead`: the machine-wide trust settings were read, so an empty `roots` means this Mac trusts
    /// none of the announced roots (false: they could not be read, and an empty `roots` says nothing).
    static func refresh(path: String = defaultPath, roots: [Data], trustSettingsRead: Bool = false,
                        systemAnchors: () -> [Data] = DsseToolTrustBundle.systemAnchors,
                        deploymentAnchorPEM: String? = nil) -> Outcome {
        let fm = FileManager.default
        guard fm.fileExists(atPath: path) else { return .notInstalled }
        guard !roots.isEmpty || trustSettingsRead else { return .nothingFound }
        let anchors = systemAnchors()
        guard anchors.count >= minimumSystemAnchors else { return .tooFewSystemAnchors(anchors.count) }
        let anchorPEM = deploymentAnchorPEM ?? (try? String(contentsOfFile:
            (path as NSString).deletingLastPathComponent + "/" + deploymentAnchorFileName, encoding: .utf8))
        let body = compose(systemAnchors: anchors, roots: roots,
                           deploymentAnchorPEM: anchorsThatIssued(roots, amongPEM: anchorPEM ?? ""))
        if let current = try? String(contentsOfFile: path, encoding: .utf8), current == body { return .unchanged }
        // Written beside it and renamed over it: a tool starting at this moment reads the old file or the new
        // one, never half of either.
        let tmp = path + ".new"
        do {
            try Data(body.utf8).write(to: URL(fileURLWithPath: tmp))
            try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: tmp)
            if rename(tmp, path) != 0 { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        } catch {
            try? fm.removeItem(atPath: tmp)
            return .failed("\(error)")
        }
        return .written(roots: roots.count)
    }

    /// anchorsThatIssued is the certificates in `pem` that issued one of `roots`, as PEM.
    ///
    /// ★★ THE DEPLOYMENT'S ANCHOR IS IN THIS FILE ONLY AS THE PARENT OF AN INSPECTION CA THIS MAC TRUSTS
    /// (2026-12-07, sixth review). Where the organization inspects under the deployment's shared authority, the
    /// inspection CA is issued by the deployment's root, and a tool needs that root to build the chain. It was
    /// added always — so when the administrator took the last inspection CA out of this Mac's trust, the CA left
    /// the file and its parent stayed, and every tool went on accepting what that CA signs, by way of the parent
    /// (the Edge sends the CA as an intermediate). The trust this Mac needs to reach the deployment is not the
    /// trust its tools give to sites: the anchor is here while it is the issuer of a trusted inspection CA, and
    /// not otherwise. Roots the system trusts on its own are in `systemAnchors` and stay.
    static func anchorsThatIssued(_ roots: [Data], amongPEM pem: String) -> String {
        let children = roots.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        var out = ""
        for der in derBlocks(inPEM: pem) {
            guard let anchor = SecCertificateCreateWithData(nil, der as CFData),
                  children.contains(where: { signed($0, by: anchor) }) else { continue }
            out += self.pem(der)
        }
        return out
    }

    /// signed is whether `anchor`'s key signed `child` directly. The names must agree, and — because two
    /// authorities can carry one name — the signature must verify with `anchor` as the only certificate allowed
    /// to anchor the chain (seventh review, 2026-12-07: the names alone picked either of two such authorities).
    /// A certificate is not its own parent.
    static func signed(_ child: SecCertificate, by anchor: SecCertificate) -> Bool {
        let childDER = SecCertificateCopyData(child) as Data
        guard childDER != (SecCertificateCopyData(anchor) as Data),
              let issuer = SecCertificateCopyNormalizedIssuerSequence(child) as Data?,
              let subject = SecCertificateCopyNormalizedSubjectSequence(anchor) as Data?,
              issuer == subject else { return false }
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(child, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust,
              SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else { return false }
        SecTrustSetNetworkFetchAllowed(trust, false)
        return SecTrustEvaluateWithError(trust, nil)
    }

    /// refreshAndLog is what the trust check calls: refresh the file and say so when it changed or could not.
    public static func refreshAndLog(_ roots: [Data], trustSettingsRead: Bool) {
        // A root trusted machine-wide was found only by reading the settings, so a partial read that found one
        // still adds it; only a complete read takes one away.
        switch refresh(roots: roots, trustSettingsRead: trustSettingsRead) {
        case .written(let n):
            dsseRuntimeLog("tool_trust_bundle written roots=\(n) path=\(defaultPath)")
        case .failed(let why):
            dsseRuntimeLog("tool_trust_bundle NOT written: \(why)")
        case .tooFewSystemAnchors(let n):
            dsseRuntimeLog("tool_trust_bundle NOT written: only \(n) system anchors were readable")
        case .notInstalled, .nothingFound, .unchanged:
            break
        }
    }

    /// The system's own trust anchors, as the installer reads them.
    static func systemAnchors() -> [Data] {
        var anchors: CFArray?
        guard SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess,
              let list = anchors as? [SecCertificate] else { return [] }
        return list.map { SecCertificateCopyData($0) as Data }
    }

    static func fingerprint(_ der: Data) -> String {
        SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }

    static func pem(_ der: Data) -> String {
        let b64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE-----\n\(b64)\n-----END CERTIFICATE-----\n"
    }

    static func derBlocks(inPEM text: String) -> [Data] {
        var out: [Data] = []
        var inside = false
        var b64 = ""
        for line in text.split(whereSeparator: \.isNewline) {
            let l = line.trimmingCharacters(in: .whitespaces)
            if l == "-----BEGIN CERTIFICATE-----" { inside = true; b64 = ""; continue }
            if l == "-----END CERTIFICATE-----" {
                if inside, let d = Data(base64Encoded: b64) { out.append(d) }
                inside = false
                continue
            }
            if inside { b64 += l }
        }
        return out
    }
}
