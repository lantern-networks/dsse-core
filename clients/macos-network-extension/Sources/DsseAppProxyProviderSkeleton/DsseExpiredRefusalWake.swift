import Foundation

// DsseExpiredRefusalWake — the door saying "your certificate has expired" brings the renewal check forward.
//
// ★★ A MAC THAT SLEPT ACROSS ITS CERTIFICATE'S END WAITED UP TO SIX HOURS, CLOSED (2026-12-07, read from the code
// after the Windows agent was measured doing the same on 2026-12-06). The renewal check runs on a timer whose
// interval follows the certificate — six hours for a 60-day certificate — and that timer counts the time the
// Mac is awake, not the time on the wall. A laptop closed through the end of its certificate wakes holding an
// expired one, every region refuses it ("peer says our certificate is expired"), the device stays fail-closed
// as it must, and the one thing that would recover it — the check that sees the expiry and goes to the
// recovery door — is still hours away. Nothing else asked for it: the region probe heard the refusal every ten
// seconds and only reported it.
//
// So a refusal that says EXPIRED wakes the check, at most once a minute (the probe hears it every ten seconds,
// and a check that finds nothing to do is cheap but not worth repeating that often). Every other refusal —
// bad certificate, unknown authority, revoked, access denied — leaves the schedule alone: those are answers
// about the device, not about the date, and a device refused for them is not helped by renewing (the same
// split as the Windows agent's steer/expired_refusal_renewal.go).
public final class DsseExpiredRefusalWake: @unchecked Sendable {
    /// errSSLPeerCertExpired: the fatal alert certificate_expired, sent by the peer about the certificate this
    /// device presented.
    public static let peerSaysCertificateExpired: OSStatus = -9833

    private let lock = NSLock()
    private let minimumSpacing: TimeInterval
    private let now: () -> Date
    private let wake: () -> Void
    private var lastWake: Date?

    public init(minimumSpacing: TimeInterval = 60, now: @escaping () -> Date = Date.init,
                wake: @escaping () -> Void) {
        self.minimumSpacing = minimumSpacing
        self.now = now
        self.wake = wake
    }

    /// note is told each refusal the door sent about this device's certificate. Returns whether it woke the check.
    @discardableResult
    public func note(_ status: OSStatus) -> Bool {
        guard status == Self.peerSaysCertificateExpired else { return false }
        lock.lock()
        let at = now()
        if let lastWake, at.timeIntervalSince(lastWake) < minimumSpacing {
            lock.unlock()
            return false
        }
        lastWake = at
        lock.unlock()
        wake()
        return true
    }
}
