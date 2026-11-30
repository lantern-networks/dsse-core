import Foundation

/// When the resident agent app may end.
///
/// The app is what opens the step-up page in a person's session, and its watchdog is what restarts the tunnel if
/// the provider process dies (macOS does not restart a transparent-proxy provider by itself). Neither is a thing
/// the person at the keyboard should be able to switch off, administrator or not: turning steering off is an
/// administrator's act (`dsse-steering off`, `dsse-uninstall`), and those run their own short-lived copy of the app
/// and end it deliberately. So a request to quit the resident app is refused unless the session itself is ending
/// (log out, restart, shut down) or the app is ending on purpose.
public enum DsseAgentAppQuitPolicy {
    /// The Apple event attribute that carries why a quit event was sent (`kAEQuitReason`).
    public static let quitReasonKeyword: UInt32 = fourCharCode("why?")

    /// The `kAEQuitReason` values macOS sends when the session ends: `kAELogOut`, `kAEReallyLogOut`,
    /// `kAEShowRestartDialog`, `kAEShowShutdownDialog`, `kAERestart`, `kAEShutDown`.
    public static let sessionEndingQuitReasons: Set<UInt32> = [
        fourCharCode("logo"), fourCharCode("rlgo"), fourCharCode("rrst"),
        fourCharCode("rsdn"), fourCharCode("rest"), fourCharCode("shut"),
    ]

    /// - Parameters:
    ///   - onPurpose: the app itself decided to end (its one-shot command modes: uninstall, disable, enable).
    ///   - sessionEnding: the workspace announced that the session is being logged out or the machine powered off.
    ///   - quitReason: the quit event's `kAEQuitReason`, when the request came as an Apple event that carried one.
    public static func allowsTermination(onPurpose: Bool, sessionEnding: Bool, quitReason: UInt32?) -> Bool {
        if onPurpose || sessionEnding { return true }
        if let quitReason, sessionEndingQuitReasons.contains(quitReason) { return true }
        return false
    }

    static func fourCharCode(_ text: String) -> UInt32 {
        text.utf8.reduce(0) { ($0 << 8) | UInt32($1) }
    }
}
