import XCTest
@testable import DsseAppProxyProviderSkeleton

/// A configuration macOS already removed counts as removed; anything else that fails still stops the uninstaller.
final class DsseNetworkConfigurationRemovalTests: XCTestCase {
    private func error(_ domain: String, _ code: Int, wrapping inner: NSError? = nil) -> NSError {
        NSError(domain: domain, code: code, userInfo: inner.map { [NSUnderlyingErrorKey: $0] } ?? [:])
    }

    func testConfigurationDoesNotExistIsAlreadyGone() {
        XCTAssertTrue(DsseNetworkConfigurationRemoval.saysTheConfigurationIsAlreadyGone(error("NEConfigurationErrorDomain", 7)))
    }

    /// What the DNS proxy manager reports, wrapping what NetworkExtension said.
    func testTheWrappedReasonIsRead() {
        let wrapped = error("NEDNSProxyErrorDomain", 1, wrapping: error("NEConfigurationErrorDomain", 7))
        XCTAssertTrue(DsseNetworkConfigurationRemoval.saysTheConfigurationIsAlreadyGone(wrapped))
        XCTAssertEqual(DsseNetworkConfigurationRemoval.chain(wrapped), "NEDNSProxyErrorDomain#1 <- NEConfigurationErrorDomain#7")
    }

    /// Any other failure is still a failure: the uninstaller must not deactivate under a configuration that may live.
    func testOtherFailuresAreNotTakenForGone() {
        XCTAssertFalse(DsseNetworkConfigurationRemoval.saysTheConfigurationIsAlreadyGone(error("NEDNSProxyErrorDomain", 1)))
        XCTAssertFalse(DsseNetworkConfigurationRemoval.saysTheConfigurationIsAlreadyGone(error("NEConfigurationErrorDomain", 6)))
        XCTAssertFalse(DsseNetworkConfigurationRemoval.saysTheConfigurationIsAlreadyGone(error("NEVPNErrorDomain", 7)))
        XCTAssertFalse(DsseNetworkConfigurationRemoval.saysTheConfigurationIsAlreadyGone(
            error("NEDNSProxyErrorDomain", 1, wrapping: error("NEConfigurationErrorDomain", 5))))
    }

    /// Only the name DSSE saves its DNS proxy configuration under counts as saved. The unsaved configuration macOS
    /// hands back when none is saved carries the app's bundle identifier as its name.
    func testOnlyTheNameDsseSavesUnderIsTheSavedDNSProxy() {
        XCTAssertTrue(DsseNetworkConfigurationRemoval.isTheSavedDNSProxy(named: "Dsse DNS Proxy"))
        XCTAssertFalse(DsseNetworkConfigurationRemoval.isTheSavedDNSProxy(named: "jp.co.lantern-networks.dsse.agent"))
        XCTAssertFalse(DsseNetworkConfigurationRemoval.isTheSavedDNSProxy(named: nil))
        XCTAssertFalse(DsseNetworkConfigurationRemoval.isTheSavedDNSProxy(named: ""))
        XCTAssertFalse(DsseNetworkConfigurationRemoval.isTheSavedDNSProxy(named: "Dsse Transparent Proxy"))
    }

    private func mainSource() throws -> String {
        try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/DsseAgentAppExecutable/main.swift"), encoding: .utf8)
    }

    private func body(of name: String, in main: String) throws -> Substring {
        let start = try XCTUnwrap(main.range(of: name), name)
        let rest = main[start.upperBound...]
        let ends = ["\n    private func ", "\n    func "].compactMap { rest.range(of: $0)?.lowerBound }
        return main[start.upperBound..<(try XCTUnwrap(ends.min()))]
    }

    /// The name the app saves under is the name the check looks for: one constant, not two that can drift.
    func testTheAppSavesUnderTheNameTheCheckLooksFor() throws {
        let main = try mainSource()
        XCTAssertTrue(main.contains("private let dsseDNSProxyManagerDescription = DsseNetworkConfigurationRemoval.savedDNSProxyName"))
        let set = try body(of: "func setDNSProxy(", in: main)
        XCTAssertTrue(set.contains("manager.localizedDescription = dsseDNSProxyManagerDescription"))
    }

    /// Both removals the uninstaller runs consult the check before they report a failure.
    func testBothRemovalsConsultTheCheck() throws {
        let main = try mainSource()
        for name in ["private func removeDNSProxy(", "private func removeTransparentProxy("] {
            let body = try body(of: name, in: main)
            let check = try XCTUnwrap(body.range(of: "DsseNetworkConfigurationRemoval.saysTheConfigurationIsAlreadyGone(removeError)"), name)
            let fail = try XCTUnwrap(body.range(of: "completion(removeError)", options: .backwards), name)
            XCTAssertLessThan(check.lowerBound, fail.lowerBound, "\(name) reports a failure before checking whether the configuration is gone")
        }
    }

    /// The DNS proxy is removed, and turned off, only when the saved configuration is there: the provider protocol
    /// is set on the unsaved one too, so it must not be what decides.
    func testTheDNSProxyPathsAskForTheSavedConfiguration() throws {
        let main = try mainSource()
        let check = "DsseNetworkConfigurationRemoval.isTheSavedDNSProxy(named: manager.localizedDescription)"

        let remove = try body(of: "private func removeDNSProxy(", in: main)
        XCTAssertFalse(remove.contains("providerProtocol"), "removeDNSProxy decides by the provider protocol, which the unsaved configuration also has")
        let first = try XCTUnwrap(remove.range(of: check), "removeDNSProxy does not ask whether the saved configuration is there")
        let removal = try XCTUnwrap(remove.range(of: "manager.removeFromPreferences"))
        XCTAssertLessThan(first.lowerBound, removal.lowerBound, "removeDNSProxy removes before asking whether the saved configuration is there")
        let reload = try XCTUnwrap(remove.range(of: "manager.loadFromPreferences { reloadError in"))
        let second = try XCTUnwrap(remove.range(of: check, range: reload.upperBound..<remove.endIndex),
                                   "after a failed removal, removeDNSProxy does not ask again whether the saved configuration is there")
        let fail = try XCTUnwrap(remove.range(of: "completion(removeError)", options: .backwards))
        XCTAssertLessThan(second.lowerBound, fail.lowerBound)

        let set = try body(of: "func setDNSProxy(", in: main)
        let shortcut = try XCTUnwrap(set.range(of: "if !enabled && !\(check)"), "turning the DNS proxy off saves the unsaved configuration")
        let save = try XCTUnwrap(set.range(of: "manager.saveToPreferences"))
        XCTAssertLessThan(shortcut.lowerBound, save.lowerBound)
    }
}
