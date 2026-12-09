import CryptoKit
import Foundation
import Security

/// Which interception roots this machine actually trusts.
///
/// Switching the interception root is the one certificate operation the Console cannot offer, and the
/// obstacle was never the button: nothing told the Edge which root a device trusts, so a switch would start
/// signing under a root some endpoints may not have. Every HTTPS request on those machines fails at once —
/// the same shape as the 2026-07-31 transport outage, with a wider blast radius, because interception
/// applies to every site rather than to one tunnel.
///
/// So the Edge names the roots it signs under and the agent LOOKS. This reports only what it found: an empty
/// answer means "found none", and the Edge is careful to read a device that says nothing as unknown rather
/// than as untrusting, because those two lead to opposite mistakes.
public enum DsseInterceptionRootTrust {

    /// present returns the subset of `wanted` that is in this machine's trust settings. Fingerprints in,
    /// fingerprints out — the certificates themselves are never sent anywhere.
    public static func present(wanted: [String],
                               trustedForTLS: (SecCertificate) -> Bool = DsseInterceptionRootTrust.trustedForTLS,
                               certificatesIn: (SecTrustSettingsDomain) -> (OSStatus, [SecCertificate]) = DsseInterceptionRootTrust.certificates,
                               toolBundle: ([Data], Bool) -> Void = DsseToolTrustBundle.refreshAndLog) -> [String] {
        // Say what was asked and what was found, every time. Shipped without this, the report simply never
        // appeared and there was no way to tell whether the Edge had named no roots, whether the policy had
        // not reached this device, or whether the trust store genuinely did not hold them — three causes,
        // one silence. That is the failure this whole signal exists to end, reproduced in the signal itself.
        guard !wanted.isEmpty else {
            dsseRuntimeLog("interception_root_trust wanted=0 (the deployment named no roots to look for)")
            return []
        }
        let want = Set(wanted.map { $0.lowercased() })
        var found = Set<String>()
        // In the trust settings and NOT trusted for TLS: named in the log, never counted (see trustedForTLS).
        var notTrusted = Set<String>()
        // The announced roots trusted machine-wide, for the tools' CA file (see DsseToolTrustBundle).
        var machineWide: [String: Data] = [:]
        // Admin and system: where an MDM profile or a manual install puts a root that applies to everyone on
        // the machine. The user domain is deliberately included too — a root installed only for the logged-in
        // user still decides whether THAT user's browsing works.
        // Whether the machine-wide trust settings (admin and system) were read. Reading them and finding none of
        // the announced roots is an answer — the root was taken out, or is not trusted for TLS — and the tools'
        // CA file follows it. Not being able to read them is no answer, and the file is left as it is.
        var machineWideRead = true
        for domain in [SecTrustSettingsDomain.user, .admin, .system] {
            let (status, list) = certificatesIn(domain)
            // errSecNoTrustSettings: the domain holds no trust settings at all, which is read and empty.
            guard status == errSecSuccess || status == errSecNoTrustSettings else {
                if domain != .user { machineWideRead = false }
                continue
            }
            for certificate in list {
                let der = SecCertificateCopyData(certificate) as Data
                let fp = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
                if want.contains(fp) {
                    guard trustedForTLS(certificate) else { notTrusted.insert(fp); continue }
                    found.insert(fp)
                    if domain != .user { machineWide[fp] = der }
                }
            }
        }
        let out = found.sorted()
        dsseRuntimeLog("interception_root_trust wanted=\(wanted.count) found=\(out.count) " +
                       "scanned_domains=user,admin,system")
        for fp in wanted where !found.contains(fp) {
            if notTrusted.contains(fp.lowercased()) {
                dsseRuntimeLog("interception_root_trust NOT_TRUSTED_FOR_TLS sha256=\(fp) — it is in the trust " +
                               "settings, and macOS does not trust it for TLS (a root from a configuration profile " +
                               "installed by hand gets no SSL trust): install it with " +
                               "security add-trusted-cert -d -r trustRoot -p ssl, or through MDM")
            } else {
                dsseRuntimeLog("interception_root_trust NOT_IN_TRUST_STORE sha256=\(fp)")
            }
        }
        toolBundle(machineWide.keys.sorted().compactMap { machineWide[$0] }, machineWideRead)
        return out
    }

    /// heldMachineWide is whether THIS certificate (its bytes, not its name) has machine-wide trust settings and
    /// macOS takes it as an anchor for TLS — the judgement `present` makes for the roots it hands the tools' CA
    /// file. The installer asks it (the app's --interception-root-trusted) before it writes that file the first
    /// time: it had been asking whether a certificate with the same common name appeared in the trust settings,
    /// which a renewed CA of the same name, or one trusted for something other than TLS, also answers yes to
    /// (ninth review, 2026-12-07).
    public static func heldMachineWide(der: Data,
                                       trustedForTLS: (SecCertificate) -> Bool = DsseInterceptionRootTrust.trustedForTLS,
                                       certificatesIn: (SecTrustSettingsDomain) -> (OSStatus, [SecCertificate]) = DsseInterceptionRootTrust.certificates) -> Bool {
        for domain in [SecTrustSettingsDomain.admin, .system] {
            let (status, list) = certificatesIn(domain)
            guard status == errSecSuccess else { continue }
            for certificate in list where (SecCertificateCopyData(certificate) as Data) == der {
                if trustedForTLS(certificate) { return true }
            }
        }
        return false
    }

    /// heldMachineWide(pemFile:) is the same question about the first certificate in a PEM file; false when the
    /// file cannot be read or holds none.
    public static func heldMachineWide(pemFile path: String) -> Bool {
        guard let pem = try? String(contentsOfFile: path, encoding: .utf8),
              let der = DsseToolTrustBundle.derBlocks(inPEM: pem).first else { return false }
        return heldMachineWide(der: der)
    }

    /// certificates is the certificates with trust settings in a domain, and the status of asking.
    public static func certificates(in domain: SecTrustSettingsDomain) -> (OSStatus, [SecCertificate]) {
        var certs: CFArray?
        let status = SecTrustSettingsCopyCertificates(domain, &certs)
        return (status, (certs as? [SecCertificate]) ?? [])
    }

    /// trustedForTLS is whether macOS's own verification takes this root as an anchor for TLS — the judgement
    /// `security verify-cert -p ssl` makes, and the one Safari, Apple's networking and Go's tools rely on.
    ///
    /// ★★★ BEING IN THE TRUST SETTINGS IS NOT BEING TRUSTED (2026-12-05, sa.lab051). A root from the Console's
    /// Mac profile, installed by hand, was stored with two trust settings — "SSL: unspecified" and "everything:
    /// trust as root" — and macOS's verification refused it for TLS (CSSMERR_TP_NOT_TRUSTED). This check counted
    /// it as held, the switch's gate let the organization move to it, and every app on that Mac that uses the
    /// system's verification failed on every inspected site while the report said found=3. Only a root the
    /// system would anchor a TLS chain on is held.
    public static func trustedForTLS(_ certificate: SecCertificate) -> Bool {
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(certificate, SecPolicyCreateSSL(true, nil), &trust) == errSecSuccess,
              let trust else { return false }
        return SecTrustEvaluateWithError(trust, nil)
    }
}
