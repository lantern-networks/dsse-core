import XCTest
import Network
@testable import DsseAppProxyProviderSkeleton

// 2026-12-06, a Mac installed while the deployment could not be reached: the one enrolment at start failed, the
// provider stood aside and never tried again, and the DNS proxy refused every query because the Mac had no
// identity — no name resolved until a person restarted the tunnel. These pin the two halves of the repair: a
// first enrolment that did not get through is tried again, and a Mac that has never enrolled keeps its DNS.
final class AFirstEnrolmentThatDidNotGetThroughTests: XCTestCase {

    // MARK: - which failures are tried again

    func testAFailureToGetAnAnswerIsTriedAgain() {
        XCTAssertTrue(DsseFirstEnrolmentRetry.shouldRetry(
            DsseDeviceEnrolmentError.requestFailed("A server with the specified hostname could not be found.")))
        for status in [0, 408, 429, 500, 502, 503, 504] {
            XCTAssertTrue(DsseFirstEnrolmentRetry.shouldRetry(
                DsseDeviceEnrolmentError.serverRefused(status: status, message: "x")), "status \(status)")
        }
    }

    func testARefusalOrAnUnusableConfigurationIsNotTriedAgain() {
        for status in [400, 401, 403, 404, 409] {
            XCTAssertFalse(DsseFirstEnrolmentRetry.shouldRetry(
                DsseDeviceEnrolmentError.serverRefused(status: status, message: "invalid or missing eligibility token")),
                "status \(status): the same request is refused the same way")
        }
        XCTAssertFalse(DsseFirstEnrolmentRetry.shouldRetry(DsseDeviceEnrolmentError.notConfigured("x")))
        XCTAssertFalse(DsseFirstEnrolmentRetry.shouldRetry(DsseDeviceEnrolmentError.unpinnedTransport))
        XCTAssertFalse(DsseFirstEnrolmentRetry.shouldRetry(DsseDeviceEnrolmentError.responseUnusable("x")))
        XCTAssertFalse(DsseFirstEnrolmentRetry.shouldRetry(DsseDeviceEnrolmentError.caPinMismatch(expected: "a", got: "b")))
        XCTAssertFalse(DsseFirstEnrolmentRetry.shouldRetry(NSError(domain: "other", code: 1)))
    }

    func testTheWaitDoublesFromFiveSecondsAndNeverPassesFiveMinutes() {
        XCTAssertEqual([1, 2, 3, 4, 5, 6, 7, 8, 100].map { DsseFirstEnrolmentRetry.delay(afterFailedAttempts: $0) },
                       [5, 10, 20, 40, 80, 160, 300, 300, 300])
        XCTAssertEqual(DsseFirstEnrolmentRetry.delay(afterFailedAttempts: 0), 5)
    }

    // MARK: - DNS on a Mac without an identity

    func testANeverEnrolledMacAsksTheServerItAskedOfAndAnEnrolledOneIsRefused() {
        XCTAssertEqual(DsseDNSProxyProvider.whenThereIsNoIdentity(wasEnrolledBefore: false), .askTheServerItAskedOf)
        XCTAssertEqual(DsseDNSProxyProvider.whenThereIsNoIdentity(wasEnrolledBefore: true), .serverFailure)
    }

    func testEnrolledBeforeIsReadFromThePointerOrTheContract() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("dsse-first-enrolment-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        XCTAssertFalse(DsseAppProxyProvider.deviceWasEnrolledBefore(configDirectory: dir, contract: nil,
                                                                    hasUnspentEnrolmentToken: false))
        let named = try JSONDecoder().decode(DsseTransportContract.self, from: Data(
            #"{"transport_tls_url":"https://agents.example.invalid","mtls_required":true,"client_identity_common_name":"mac-1"}"#.utf8))
        // A name and no token: the token was spent by an enrolment, so this device has enrolled.
        XCTAssertTrue(DsseAppProxyProvider.deviceWasEnrolledBefore(configDirectory: dir, contract: named,
                                                                   hasUnspentEnrolmentToken: false))

        let pointer = """
        {"certificate_sha256":"56617adf780576626d171737c765744227630b5f31a6930464ea873730700bed","common_name":"mac-1",
         "installed_at":"2026-12-06T01:11:43Z","not_after":"2027-02-04T01:11:43Z","private_key_tag":"dsse-device-key-1"}
        """
        try Data(pointer.utf8).write(to: dir.appendingPathComponent(DsseRenewedIdentityStore.pointerFileName))
        XCTAssertTrue(DsseAppProxyProvider.deviceWasEnrolledBefore(configDirectory: dir, contract: nil,
                                                                   hasUnspentEnrolmentToken: true),
                      "the pointer an enrolment wrote is enrolment, whatever else the configuration carries")
    }

    // The configuration the package derives before any enrolment (build_macos_ne_pkg.sh): the name the device
    // will enrol as, and the token to enrol with. Read as the provider reads it, it is a device NOT enrolled.
    func testWhatThePackageWritesBeforeEnrolmentIsADeviceNotYetEnrolled() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("dsse-first-enrolment-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("agent_config.json").path
        func write(token: String) throws {
            let cfg: [String: Any] = [
                "edge_url": "https://agents.example.invalid",
                "network_extension_transport": [
                    "transport_tls_url": "https://agents.example.invalid", "mtls_required": true,
                    "client_identity_common_name": "ShinnoMac-mini", "dns_over_tunnel_supported": true,
                ],
                "enrolment": [
                    "enrol_url": "https://agents.example.invalid/enroll", "device_id": "ShinnoMac-mini",
                    "enrolment_token": token, "tenant": "tenant_example",
                ],
            ]
            try JSONSerialization.data(withJSONObject: cfg).write(to: URL(fileURLWithPath: path))
        }
        func enrolledBefore() throws -> Bool {
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            let contract = DsseAppProxyProvider.transportContract(agentConfigPath: path, data: data)
            XCTAssertEqual(contract?.clientIdentityCommonName, "ShinnoMac-mini", "the derived name is read")
            return DsseAppProxyProvider.deviceWasEnrolledBefore(
                configDirectory: dir, contract: contract,
                hasUnspentEnrolmentToken: DsseDeviceEnrolment.readConfig(at: path) != nil)
        }
        try write(token: "one-time-token")
        XCTAssertFalse(try enrolledBefore(), "a fresh install with its token unspent has not enrolled")
        try write(token: "")
        XCTAssertTrue(try enrolledBefore(), "once the token is spent the name is an enrolled device's")
    }

    // MARK: - the query goes to the server it was asked of

    private let query: Data = {
        // ID 0x1234, RD, one question: example.com A IN
        var q: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        for label in ["example", "com"] { q.append(UInt8(label.utf8.count)); q.append(contentsOf: Array(label.utf8)) }
        q.append(contentsOf: [0, 0x00, 0x01, 0x00, 0x01])
        return Data(q)
    }()

    private func answerTo(_ query: Data) -> Data {
        var a = [UInt8](query)
        a[2] = 0x81; a[3] = 0x80
        return Data(a)
    }

    func testAQueryOverUDPGetsTheServersAnswer() throws {
        guard #available(macOS 15.0, *) else { throw XCTSkip("macOS 15") }
        let listener = try NWListener(using: .udp, on: .any)
        let reply = answerTo(query)
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            connection.receiveMessage { message, _, _, _ in
                if message != nil { connection.send(content: reply, completion: .idempotent) }
            }
        }
        let port = try start(listener)
        defer { listener.cancel() }

        let got = ask(DsseDNSAskTheServerItAskedOf.self, server: .hostPort(host: "127.0.0.1", port: port), overTCP: false)
        XCTAssertEqual(got, reply)
        XCTAssertTrue(DsseDNSProxyProvider.isResponse(got ?? Data(), to: query))
    }

    func testAQueryOverTCPIsFramedBothWays() throws {
        guard #available(macOS 15.0, *) else { throw XCTSkip("macOS 15") }
        let listener = try NWListener(using: .tcp, on: .any)
        let reply = answerTo(query)
        let expected = DsseDNSProxyProvider.framed(query)
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            connection.receive(minimumIncompleteLength: expected.count, maximumLength: expected.count) { data, _, _, _ in
                if data == expected { connection.send(content: DsseDNSProxyProvider.framed(reply), completion: .idempotent) }
            }
        }
        let port = try start(listener)
        defer { listener.cancel() }

        XCTAssertEqual(ask(DsseDNSAskTheServerItAskedOf.self, server: .hostPort(host: "127.0.0.1", port: port), overTCP: true), reply)
    }

    func testAServerThatDoesNotAnswerGivesNothingWithinTheTimeLimit() throws {
        guard #available(macOS 15.0, *) else { throw XCTSkip("macOS 15") }
        let listener = try NWListener(using: .udp, on: .any)
        listener.newConnectionHandler = { connection in connection.start(queue: .global()) }  // reads, never answers
        let port = try start(listener)
        defer { listener.cancel() }

        let began = Date()
        XCTAssertNil(ask(DsseDNSAskTheServerItAskedOf.self, server: .hostPort(host: "127.0.0.1", port: port),
                         overTCP: false, timeLimit: 0.5))
        XCTAssertLessThan(Date().timeIntervalSince(began), 3)
    }

    // MARK: - helpers

    private func start(_ listener: NWListener) throws -> NWEndpoint.Port {
        let ready = expectation(description: "listening")
        listener.stateUpdateHandler = { if case .ready = $0 { ready.fulfill() } }
        listener.start(queue: .global())
        wait(for: [ready], timeout: 5)
        return try XCTUnwrap(listener.port)
    }

    @available(macOS 15.0, *)
    private func ask(_ relay: DsseDNSAskTheServerItAskedOf.Type, server: NWEndpoint, overTCP: Bool,
                     timeLimit: TimeInterval = 5) -> Data? {
        let done = expectation(description: "answered")
        let box = Box()
        relay.ask(query, server: server, overTCP: overTCP, timeLimit: timeLimit) { response in
            box.set(response)
            done.fulfill()
        }
        wait(for: [done], timeout: timeLimit + 5)
        return box.get()
    }

    private final class Box: @unchecked Sendable {
        private let lock = NSLock()
        private var value: Data?
        func set(_ v: Data?) { lock.lock(); value = v; lock.unlock() }
        func get() -> Data? { lock.lock(); defer { lock.unlock() }; return value }
    }
}
