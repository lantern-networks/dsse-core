import Foundation

/// Removing proxy configurations that macOS may already have removed.
///
/// When the extension is turned off in System Settings, macOS removes its proxy configurations itself and keeps
/// them gone when the extension is turned on again (measured 2026-11-25). The transparent proxy is found by listing
/// the saved configurations, so a removed one is simply not listed. The DNS proxy is a single per-app manager, and
/// with no DNS proxy configuration saved, `NEDNSProxyManager.loadFromPreferences` does not come back empty: it hands
/// back an unsaved configuration named after the app, provider protocol included (measured on macOS 27.0.1: the
/// saved one is logged as "Dsse DNS Proxy", the unsaved one as the app's bundle identifier). Asking whether the
/// provider protocol is set therefore always answers "a configuration is here"; removing the unsaved one fails with
/// "configuration does not exist", which reaches the app only as the DNS proxy manager's own "configuration invalid".
/// The uninstaller, rightly unwilling to deactivate the extension under a live configuration, stopped there — so a
/// Mac whose extension had been turned off could not be uninstalled at all.
///
/// Whether DSSE's DNS proxy configuration is saved is told by its name, which DSSE sets on every save and has not
/// changed since the DNS proxy was introduced.
public enum DsseNetworkConfigurationRemoval {
    static let configurationErrorDomain = "NEConfigurationErrorDomain"
    static let configurationDoesNotExist = 7

    /// The name DSSE gives the DNS proxy configuration it saves.
    public static let savedDNSProxyName = "Dsse DNS Proxy"

    /// True when the DNS proxy manager holds the configuration DSSE saved, not the unsaved one macOS hands back
    /// when none is saved.
    public static func isTheSavedDNSProxy(named name: String?) -> Bool {
        name == savedDNSProxyName
    }

    /// True when `error`, or an error it wraps, is NetworkExtension's "configuration does not exist".
    public static func saysTheConfigurationIsAlreadyGone(_ error: Error) -> Bool {
        var current: NSError? = error as NSError
        var depth = 0
        while let e = current, depth < 8 {
            if e.domain == configurationErrorDomain && e.code == configurationDoesNotExist { return true }
            current = e.userInfo[NSUnderlyingErrorKey] as? NSError
            depth += 1
        }
        return false
    }

    /// Every domain and code in the chain, for the log: what a failed removal really said.
    public static func chain(_ error: Error) -> String {
        var parts: [String] = []
        var current: NSError? = error as NSError
        while let e = current, parts.count < 8 {
            parts.append("\(e.domain)#\(e.code)")
            current = e.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return parts.joined(separator: " <- ")
    }
}
