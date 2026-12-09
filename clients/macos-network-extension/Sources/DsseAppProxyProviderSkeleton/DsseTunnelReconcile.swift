import DsseNetworkExtensionContract
import Foundation
import NetworkExtension

/// The agent app's periodic check that a tunnel the configuration says should run is running.
///
/// The watchdog reacts to a change of the tunnel's status. On a real Mac (2026-11-25) an administrator turned the
/// extension off in System Settings and on again: the watchdog's restart, sent while the extension was off, changed
/// nothing, so no further change ever came — the Mac stayed unsteered after the extension was back on, until the
/// app was started again. So the app also looks every `interval` and starts a tunnel that is down while its
/// configuration is enabled. A configuration turned off on purpose (`dsse-steering off`) is left off.
public enum DsseTunnelReconcile {
    public static let interval: TimeInterval = 30

    /// macOS removes the proxy configuration when the extension is turned off in System Settings, and does not put
    /// it back when the extension is turned on (measured 2026-11-25). A configuration that is gone is made again —
    /// as a start of the app makes it — only while this version of the extension is enabled and no administrator is
    /// turning steering off: the uninstaller removes the configuration and then the extension, and a configuration
    /// made again between the two would capture every flow with nothing to carry it.
    public static func recreatesAMissingConfiguration(thisExtensionEnabled: Bool, steeringBeingTurnedOff: Bool) -> Bool {
        thisExtensionEnabled && !steeringBeingTurnedOff
    }

    /// True while `dsse-uninstall` or `dsse-steering off` is running: each leaves its approval, a file only root can
    /// create, until it exits. Its age does not matter here — present is enough to hold back.
    public static func steeringBeingTurnedOff(directory: String = DsseAdministratorApproval.directory) -> Bool {
        ["uninstall", "disable"].contains { FileManager.default.fileExists(atPath: directory + "/" + $0) }
    }

    /// The watchdog's restart after the provider stopped unexpectedly. It is sent at once, so it must not undo an
    /// administrator's stop: `dsse-steering off` and `dsse-uninstall` stop the tunnel and only then save the
    /// configuration disabled, and their approval is what says so in between.
    public static func restartsAfterAnUnexpectedStop(configurationEnabled: Bool, steeringBeingTurnedOff: Bool) -> Bool {
        configurationEnabled && !steeringBeingTurnedOff
    }

    public static func startsTheTunnel(configurationEnabled: Bool, status: NEVPNStatus) -> Bool {
        guard configurationEnabled else { return false }
        switch status {
        case .disconnected, .invalid:
            return true
        default:
            return false
        }
    }
}
