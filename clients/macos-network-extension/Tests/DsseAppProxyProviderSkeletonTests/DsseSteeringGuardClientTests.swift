import Darwin
import XCTest
@testable import DsseAppProxyProviderSkeleton

/// A stand-in for the guard: a socket that accepts and reads lines.
private final class GuardStandIn {
    let path: String
    private let listener: Int32

    init(path: String) throws {
        self.path = path
        unlink(path)
        listener = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(path.utf8)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard bound == 0, listen(listener, 4) == 0 else {
            throw NSError(domain: "GuardStandIn", code: Int(errno))
        }
    }

    func accept(within seconds: Double = 5) -> Int32? {
        guard ready(listener, within: seconds) else { return nil }
        let fd = Darwin.accept(listener, nil, nil)
        return fd >= 0 ? fd : nil
    }

    /// One line, without its newline; nil on a timeout; "" when the connection closed.
    func readLine(_ fd: Int32, within seconds: Double = 5) -> String? {
        var line = [UInt8]()
        while true {
            guard ready(fd, within: seconds) else { return nil }
            var byte: UInt8 = 0
            let n = read(fd, &byte, 1)
            if n <= 0 { return line.isEmpty ? "" : String(decoding: line, as: UTF8.self) }
            if byte == UInt8(ascii: "\n") { return String(decoding: line, as: UTF8.self) }
            line.append(byte)
        }
    }

    private func ready(_ fd: Int32, within seconds: Double) -> Bool {
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        return poll(&p, 1, Int32(seconds * 1000)) > 0
    }

    func answer(_ fd: Int32, _ text: String = "heard\n") {
        _ = text.withCString { Darwin.write(fd, $0, strlen($0)) }
    }

    func stop() {
        Darwin.close(listener)
        unlink(path)
    }
}

final class DsseSteeringGuardClientTests: XCTestCase {
    private var path: String!

    override func setUp() {
        // Short: a socket path holds about a hundred bytes.
        path = "/tmp/dsse-sgc-\(UUID().uuidString.prefix(8)).sock"
    }

    override func tearDown() {
        unlink(path)
    }

    /// The guard reads exactly these (clients/macos/steeringguard/guard.go, ParseLine).
    func testTheLinesAreTheGuards() {
        XCTAssertEqual(DsseSteeringGuardClient.State.steering(failOpen: false).line, "steering fail_open=false")
        XCTAssertEqual(DsseSteeringGuardClient.State.steering(failOpen: true).line, "steering fail_open=true")
        // With the version, which an upgrade's hold waits for (the form DsseDeviceHeartbeat.agentVersion() gives).
        XCTAssertEqual(DsseSteeringGuardClient.State.steering(failOpen: false, version: "0.5.1+20261205035942").line,
                       "steering fail_open=false version=0.5.1+20261205035942")
        XCTAssertEqual(DsseSteeringGuardClient.State.standingAside.line, "standing_aside")
        XCTAssertEqual(DsseSteeringGuardClient.State.stopping(reason: 9).line, "stopping reason=9")
        XCTAssertEqual(DsseSteeringGuardClient.socketPath, "/var/run/dsse-steering-guard/guard.sock")
    }

    func testItSaysWhatItIsDoingAndSaysItAgainWhenTheGuardComesBack() throws {
        let standIn = try GuardStandIn(path: path)
        defer { standIn.stop() }
        let client = DsseSteeringGuardClient(path: path, retryInterval: 0.05, now: { Date(timeIntervalSince1970: 0) }, log: { _ in })
        client.say(.steering(failOpen: false))
        let first = try XCTUnwrap(standIn.accept())
        XCTAssertEqual(standIn.readLine(first), "steering fail_open=false")

        // The guard restarts: the connection closes, and the extension says it again on a new one.
        Darwin.close(first)
        let second = try XCTUnwrap(standIn.accept(), "the extension did not connect again")
        XCTAssertEqual(standIn.readLine(second), "steering fail_open=false")

        // An administrator's stop is said before stopProxy returns, and then the connection closes.
        client.sayNow(.stopping(reason: 9))
        XCTAssertEqual(standIn.readLine(second), "stopping reason=9")
        XCTAssertEqual(standIn.readLine(second), "", "the connection stays open after stopping")

        // Nothing more is said by an extension that is ending.
        client.say(.steering(failOpen: false))
        client.flush()
        XCTAssertNil(standIn.accept(within: 0.3))
        Darwin.close(second)
    }

    func testAGuardThatIsNotYetListeningIsTriedUntilItIs() throws {
        let client = DsseSteeringGuardClient(path: path, retryInterval: 0.05, now: { Date(timeIntervalSince1970: 0) }, log: { _ in })
        client.say(.standingAside)
        client.flush()
        Thread.sleep(forTimeInterval: 0.2)
        let standIn = try GuardStandIn(path: path)
        defer { standIn.stop() }
        let fd = try XCTUnwrap(standIn.accept(), "never connected once the guard listened")
        XCTAssertEqual(standIn.readLine(fd), "standing_aside")
        Darwin.close(fd)
    }

    func testTheLatestStateIsWhatIsSaidOnANewConnection() throws {
        let standIn = try GuardStandIn(path: path)
        defer { standIn.stop() }
        let client = DsseSteeringGuardClient(path: path, retryInterval: 0.05, now: { Date(timeIntervalSince1970: 0) }, log: { _ in })
        client.say(.standingAside)
        let first = try XCTUnwrap(standIn.accept())
        XCTAssertEqual(standIn.readLine(first), "standing_aside")
        client.say(.steering(failOpen: true))
        XCTAssertEqual(standIn.readLine(first), "steering fail_open=true")
        Darwin.close(first)
        let second = try XCTUnwrap(standIn.accept())
        XCTAssertEqual(standIn.readLine(second), "steering fail_open=true")
        Darwin.close(second)
    }

    /// The guard writes {"count": n, "last_at": "..."}; the report carries it only when there has been a stop.
    func testTheGuardsCountReachesTheReport() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".json")
        defer { try? FileManager.default.removeItem(at: file) }
        XCTAssertNil(DsseSteeringGuardClient.unexpectedStops(path: file.path), "no file is no stop")

        try Data(#"{"count":2,"last_at":"2026-12-01T01:02:03Z"}"#.utf8).write(to: file)
        let stops = try XCTUnwrap(DsseSteeringGuardClient.unexpectedStops(path: file.path))
        XCTAssertEqual(stops, .init(count: 2, lastAt: "2026-12-01T01:02:03Z"))
        var body: [String: Any] = [:]
        DsseAgentPolicyPoller.attachUnexpectedStops(&body, stops: stops)
        XCTAssertEqual(body["extension_unexpected_stops"] as? Int, 2)
        XCTAssertEqual(body["extension_last_unexpected_stop_at"] as? String, "2026-12-01T01:02:03Z")

        var none: [String: Any] = [:]
        DsseAgentPolicyPoller.attachUnexpectedStops(&none, stops: nil)
        XCTAssertTrue(none.isEmpty)
        for junk in [#"{"count":0,"last_at":"2026-12-01T01:02:03Z"}"#, #"{"count":"2"}"#, "not json"] {
            try Data(junk.utf8).write(to: file)
            XCTAssertNil(DsseSteeringGuardClient.unexpectedStops(path: file.path), junk)
        }

        // The report reads the guard's own file.
        let poller = try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/DsseAppProxyProviderSkeleton/DsseAgentPolicyPoller.swift"), encoding: .utf8)
        let report = try XCTUnwrap(poller.range(of: "public func reportEffective("))
        XCTAssertTrue(poller[report.upperBound...].prefix(6000).contains(
            "Self.attachUnexpectedStops(&body, stops: DsseSteeringGuardClient.unexpectedStops())"))
        XCTAssertEqual(DsseSteeringGuardClient.unexpectedStopsPath,
                       "/Library/Application Support/Dsse/steering-guard/unexpected_stops.json")
    }

    // 2026-12-07 (sixth and seventh reviews): an extension about to end itself said its last line to a guard that
    // was not there at that instant, left it to a retry, and ended. It now says it until the guard ANSWERS.
    func testALineSaidUntilHeardReachesAGuardThatComesBackAMomentLater() throws {
        let client = DsseSteeringGuardClient(path: path, retryInterval: 60, now: { Date(timeIntervalSince1970: 0) }, log: { _ in })
        let comesBack = DispatchQueue(label: "guard-comes-back")
        var heardLine: String?
        let done = expectation(description: "the guard read the line")
        comesBack.asyncAfter(deadline: .now() + 0.6) {
            guard let stand = try? GuardStandIn(path: self.path), let fd = stand.accept() else { return }
            heardLine = stand.readLine(fd)
            stand.answer(fd)
            done.fulfill()
            Thread.sleep(forTimeInterval: 0.5)
            stand.stop()
        }
        let started = Date()
        XCTAssertTrue(client.sayUntilHeard(.steering(failOpen: false, version: "0.5.1+1"), within: 5, pause: 0.1),
                      "the line was not answered although the guard came back within the wait")
        XCTAssertGreaterThan(Date().timeIntervalSince(started), 0.4, "it returned before any guard could have heard it")
        wait(for: [done], timeout: 5)
        XCTAssertEqual(heardLine, "steering fail_open=false version=0.5.1+1")
    }

    // Written is not heard: a guard that accepts the line and never answers (it is going away) has not taken it.
    func testALineTheGuardDoesNotAnswerIsNotHeard() throws {
        let stand = try GuardStandIn(path: path)
        defer { stand.stop() }
        let client = DsseSteeringGuardClient(path: path, retryInterval: 60, now: { Date(timeIntervalSince1970: 0) }, log: { _ in })
        let accepting = DispatchQueue(label: "accepts-and-says-nothing")
        accepting.async { while let fd = stand.accept(within: 2) { _ = stand.readLine(fd, within: 1) } }
        XCTAssertFalse(client.sayUntilHeard(.steering(failOpen: false), within: 1, pause: 0.1, answerWait: 0.3),
                       "a line that was written and never answered was taken as heard")
    }

    func testALineNoGuardTakesIsReportedAsNotHeard() {
        let client = DsseSteeringGuardClient(path: path, retryInterval: 60, now: { Date(timeIntervalSince1970: 0) }, log: { _ in })
        let started = Date()
        XCTAssertFalse(client.sayUntilHeard(.steering(failOpen: false), within: 0.5, pause: 0.1))
        XCTAssertGreaterThanOrEqual(Date().timeIntervalSince(started), 0.5)
    }

    // The line says when what it says began, and a reconnection repeats it unchanged: that is how the guard tells
    // the instance an upgrade is replacing from the one that replaced it.
    func testTheLineSaysWhenItBeganAndARepeatDoesNotMoveIt() throws {
        let stand = try GuardStandIn(path: path)
        defer { stand.stop() }
        let clock = Clock()
        let client = DsseSteeringGuardClient(path: path, retryInterval: 0.1, now: { clock.now }, log: { _ in })
        client.sayNow(.steering(failOpen: false, version: "0.5.1+1"))
        let first = try XCTUnwrap(stand.accept())
        XCTAssertEqual(stand.readLine(first), "steering fail_open=false version=0.5.1+1 since=1796620000")
        // The guard is replaced: the connection drops, time passes, and the same extension says the same thing.
        clock.now = Date(timeIntervalSince1970: 1_796_620_900)
        Darwin.close(first)
        let second = try XCTUnwrap(stand.accept())
        XCTAssertEqual(stand.readLine(second), "steering fail_open=false version=0.5.1+1 since=1796620000",
                       "a repeated line moved its beginning: the guard would take the old instance for a new one")
        // Something different begins now.
        client.sayNow(.standingAside)
        XCTAssertEqual(stand.readLine(second), "standing_aside since=1796620900")
    }

    // "heard" answers every other line and is NOT an answer to "cannot carry": that one is answered by name, with
    // its own `since`, when the Mac is closed.
    func testCannotCarryIsHeardOnlyWhenTheGuardSaysTheMacIsClosedForThisLine() throws {
        let stand = try GuardStandIn(path: path)
        defer { stand.stop() }
        let clock = Clock()
        let client = DsseSteeringGuardClient(path: path, retryInterval: 60, now: { clock.now }, log: { _ in })
        let guardSide = DispatchQueue(label: "guard")
        var lines: [String] = []
        guardSide.async {
            guard let fd = stand.accept() else { return }
            // A stale "heard" for something earlier, then an answer for another line, then the right one.
            if let line = stand.readLine(fd) { lines.append(line) }
            stand.answer(fd, "heard\n")
            Thread.sleep(forTimeInterval: 0.3)
            stand.answer(fd, "closed since=1\n")
            Thread.sleep(forTimeInterval: 0.3)
            stand.answer(fd, "closed since=1796620000\n")
            Thread.sleep(forTimeInterval: 0.5)
        }
        let started = Date()
        XCTAssertTrue(client.sayUntilHeard(.cannotCarry(failOpen: false, version: "0.5.1+1"), within: 5, pause: 0.1,
                                           answerWait: 3))
        XCTAssertGreaterThan(Date().timeIntervalSince(started), 0.5,
                             "an answer that was not for this line (\"heard\", or another line's) was taken for it")
        guardSide.sync {}
        XCTAssertEqual(lines.first, "cannot_carry fail_open=false version=0.5.1+1 since=1796620000")
    }

    final class Clock: @unchecked Sendable { var now = Date(timeIntervalSince1970: 1_796_620_000) }
}
