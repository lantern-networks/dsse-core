import Foundation

/// Which copy of the agent app asks macOS to activate the system extension.
///
/// Every signed-in person runs their own copy of the app, and the installer starts them all at once. On a real Mac
/// (2026-11-25) two copies asked to activate a new extension at the same moment: the second request reached sysextd
/// while the first was still being validated, sysextd restarted, and on restart it threw the half-validated
/// extension away. Both copies then failed (OSSystemExtensionErrorDomain 1), tried again on the same schedule, and
/// collided again — the Mac stayed unsteered until a restart. Activation is one per Mac, so one copy asks for it:
/// the one at the console. Every other copy only asks macOS what is installed (a properties request, which
/// activates nothing) and configures its session once this version is enabled.
public enum DsseExtensionActivationRole: Equatable, Sendable {
    case requestsActivation
    case waitsForTheConsoleSession

    /// - Parameters:
    ///   - processUID: the user this copy of the app runs as.
    ///   - consoleUID: the owner of /dev/console — the person in front of the Mac; nil if it cannot be read, 0 at
    ///     the login window.
    public static func role(processUID: uid_t, consoleUID: uid_t?) -> DsseExtensionActivationRole {
        guard let consoleUID, consoleUID != 0 else {
            // Nobody is at the console. The person who signs in there next asks; asking from here could collide
            // with another session doing the same.
            return .waitsForTheConsoleSession
        }
        return processUID == consoleUID ? .requestsActivation : .waitsForTheConsoleSession
    }

    /// One installed extension as a properties request reports it.
    public struct Installed: Equatable, Sendable {
        public let shortVersion: String
        public let build: String
        public let enabled: Bool
        public let uninstalling: Bool
        public init(shortVersion: String, build: String, enabled: Bool, uninstalling: Bool) {
            self.shortVersion = shortVersion
            self.build = build
            self.enabled = enabled
            self.uninstalling = uninstalling
        }
    }

    /// True when the extension this app carries is the one macOS has enabled. An older version still enabled
    /// (the console copy has not replaced it yet), one awaiting approval, or one waiting to be removed is not it.
    public static func thisVersionIsEnabled(_ installed: [Installed], shortVersion: String, build: String) -> Bool {
        installed.contains {
            $0.enabled && !$0.uninstalling && $0.shortVersion == shortVersion && $0.build == build
        }
    }
}
