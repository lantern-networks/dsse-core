import Foundation

/// Whether the agent app, as it starts, may stop a tunnel that is already running and start it again.
///
/// Stopping it leaves the Mac unsteered until it is up again (about 1.3 s measured on a real Mac), and traffic in
/// that window goes straight out. The app starts at every login, after an install, and whenever launchd starts it
/// again — so restarting on every start put that window on each of those, and let a person open it at will by
/// stopping their own copy of the app. A running tunnel is restarted only when the installer asked for it (it
/// replaced the configuration the provider read when it started), and only if the tunnel has not come up since.
public enum DsseTunnelRestartPolicy {
    /// Written by the package's postinstall (root, 0644) after it has put a new configuration in place.
    public static let requestPath = "/Library/Application Support/Dsse/tunnel_restart_requested"

    /// - Parameters:
    ///   - connectedSince: when the running tunnel came up (`NEVPNConnection.connectedDate`), nil if unknown.
    ///   - restartRequestedAt: when the installer asked for a restart (the request file's modification time), nil
    ///     if there is no request.
    public static func restartsARunningTunnel(connectedSince: Date?, restartRequestedAt: Date?) -> Bool {
        guard let requested = restartRequestedAt else { return false }
        guard let since = connectedSince else { return true }
        return since < requested
    }

    /// The request file's modification time, if the file exists and is root's. A file anyone else could write is
    /// no request: it would let a person who is not an administrator make every app start restart the tunnel.
    public static func restartRequestedAt(path: String = requestPath) -> Date? {
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: path),
              (attributes[.ownerAccountID] as? NSNumber)?.intValue == 0,
              attributes[.type] as? FileAttributeType == .typeRegular,
              let permissions = (attributes[.posixPermissions] as? NSNumber)?.intValue,
              permissions & 0o022 == 0 else {
            return nil
        }
        return attributes[.modificationDate] as? Date
    }
}
