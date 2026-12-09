import Foundation

// When the deployment announces interception roots this device's adopted distribution does not carry, the
// distribution is fetched now rather than at the next scheduled check.
//
// ★★★ SIX HOURS BEHIND A SWITCH (2026-12-06, a three-region lab). The organization's next inspection root was
// made at 01:48; the Mac trusted it by 01:59 and its signed policy, read every minute, named it — but the Mac
// fetched the organization's distribution only when the extension started and every six hours after, so it
// went on reporting the earlier distribution. The switch requires every device to have taken the current one,
// and waited on this Mac; the screen said the distribution "reaches a working device within minutes". It was
// taken at 02:05, after a person restarted the tunnel. Windows had taken it within a minute.
//
// The policy is the signal that something changed: it is fetched every minute and carries the roots the
// deployment announces. When those are not the roots of the distribution in force, the check is brought
// forward. It is not asked again every minute for the same announcement — a distribution this device declines
// (one it could not verify the Edge with) would otherwise be fetched sixty times an hour — but it is asked again
// after a while, so one failed fetch does not leave the device behind until the six-hour check.
public enum DsseADistributionTheDeploymentAnnounces {
    public static let askAgainAfter: TimeInterval = 600

    /// Whether the roots the deployment announces are not the roots of the distribution this device took.
    public static func isNotTheOneInForce(announced: [String], adopted: [String]) -> Bool {
        let a = Set(announced.map(normalised).filter { !$0.isEmpty })
        guard !a.isEmpty else { return false }   // an announcement that names nothing is no signal
        return a != Set(adopted.map(normalised).filter { !$0.isEmpty })
    }

    /// Whether to bring the distribution check forward now, given when it was last brought forward and for what.
    public static func bringForward(announced: [String], adopted: [String],
                                    lastAskedFor: [String]?, lastAskedAt: Date?, now: Date) -> Bool {
        guard isNotTheOneInForce(announced: announced, adopted: adopted) else { return false }
        guard let lastAskedFor, let lastAskedAt else { return true }
        if Set(lastAskedFor.map(normalised)) != Set(announced.map(normalised)) { return true }
        return now.timeIntervalSince(lastAskedAt) >= askAgainAfter
    }

    private static func normalised(_ fingerprint: String) -> String {
        fingerprint.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: ":", with: "").lowercased()
    }
}
