import Darwin
import Foundation

/// Tells the root steering guard (`dsse-steering-guard`) what this extension is doing.
///
/// When this process stops unexpectedly, macOS lets new connections leave the Mac directly after a few seconds,
/// unsteered, until the agent app starts the tunnel again — about 6 s measured on a real Mac (2026-11-25), also
/// on a device that fails closed. The guard closes that window: this extension keeps a connection open to it,
/// and when the connection closes without this extension having said it was told to stop, the guard refuses
/// what this extension carries (new TCP connections and UDP 443) until an extension says it carries traffic
/// again. The connection closes when this process ends, whatever ends it — that is the whole signal.
///
/// The lines are the guard's (clients/macos/steeringguard/guard.go); a test on each side holds them together.
public final class DsseSteeringGuardClient: @unchecked Sendable {
    public static let socketPath = "/var/run/dsse-steering-guard/guard.sock"
    /// What the guard counts: each time this extension ended without having said it was told to stop.
    public static let unexpectedStopsPath = "/Library/Application Support/Dsse/steering-guard/unexpected_stops.json"

    public struct UnexpectedStops: Equatable, Sendable {
        public let count: Int
        public let lastAt: String
    }

    /// The guard's count, nil when there has been none (or the guard has never written one).
    public static func unexpectedStops(path: String = DsseSteeringGuardClient.unexpectedStopsPath) -> UnexpectedStops? {
        guard let data = FileManager.default.contents(atPath: path),
              let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let count = object["count"] as? Int, count > 0,
              let lastAt = object["last_at"] as? String, !lastAt.isEmpty else { return nil }
        return UnexpectedStops(count: count, lastAt: lastAt)
    }

    public enum State: Equatable, Sendable {
        /// Carrying this Mac's traffic now. `failOpen`: installed to let traffic out when no Edge answers.
        /// `version`: this extension's version, "<short>+<build>" (DsseDeviceHeartbeat.agentVersion()). While an
        /// upgrade holds the Mac closed, only the version the package installs opens it again (guard.go).
        case steering(failOpen: Bool, version: String = "")
        /// Started, and carrying nothing on purpose (not enrolled, a key that cannot be used).
        case standingAside
        /// macOS told this extension to stop (NEProviderStopReason).
        case stopping(reason: Int)
        /// Enrolled, and could not take this Mac's traffic; about to end so that it is started again. The guard
        /// closes a Mac that fails closed WHEN IT HEARS THIS and answers only once it is closed (guard.go).
        case cannotCarry(failOpen: Bool, version: String = "")

        public var line: String {
            switch self {
            case .steering(let failOpen, let version):
                return version.isEmpty ? "steering fail_open=\(failOpen)" : "steering fail_open=\(failOpen) version=\(version)"
            case .standingAside: return "standing_aside"
            case .stopping(let reason): return "stopping reason=\(reason)"
            case .cannotCarry(let failOpen, let version):
                return version.isEmpty ? "cannot_carry fail_open=\(failOpen)" : "cannot_carry fail_open=\(failOpen) version=\(version)"
            }
        }
    }

    private let path: String
    private let retryInterval: TimeInterval
    private let log: @Sendable (String) -> Void
    private let queue = DispatchQueue(label: "com.lantern.dsse.steering-guard-client")
    private var fd: Int32 = -1
    private var source: DispatchSourceRead?
    private var current: State?
    /// When `current` began, in seconds since 1970. Sent with the line and repeated unchanged on every new
    /// connection, so the guard can tell a line that began before an upgrade's hold — the instance being
    /// replaced, reconnecting — from one that began after it (guard.go, said).
    private var since = 0
    private let now: @Sendable () -> Date
    private var retryPending = false
    private var failures = 0

    public init(path: String = DsseSteeringGuardClient.socketPath, retryInterval: TimeInterval = 1,
                now: @escaping @Sendable () -> Date = Date.init,
                log: @escaping @Sendable (String) -> Void) {
        self.now = now
        self.path = path
        self.retryInterval = retryInterval
        self.log = log
    }

    /// Says `state` now, and again on every new connection while it holds. After `.stopping` the connection is
    /// closed and nothing more is said: this instance of the extension is ending.
    public func say(_ state: State) {
        queue.async { self.sayLocked(state) }
    }

    /// Says `state` before returning. For `.stopping`: the process may end as soon as stopProxy returns, and a
    /// line still queued then would never reach the guard, which would take an administrator's stop for a crash.
    public func sayNow(_ state: State) {
        queue.sync { self.sayLocked(state) }
    }

    /// Says `state` and does not return until the guard has ANSWERED that it took the line ("heard"), trying
    /// again until `within` has passed. Returns whether it answered. For a process about to end ITSELF: `say` and
    /// `sayNow` leave a line that did not get through to a retry in this process, and a process that then ends
    /// takes the retry with it; and a line that was only written to the socket may sit unread in a guard that
    /// is itself going away. The guard answers each line once it is part of its decision (guard.go, Heard).
    public func sayUntilHeard(_ state: State, within: TimeInterval, pause: TimeInterval = 0.25,
                              answerWait: TimeInterval = 2) -> Bool {
        let deadline = Date().addingTimeInterval(within)
        while true {
            let heard: Bool = queue.sync {
                if case .stopping = self.current { return false }
                self.setCurrentLocked(state)
                if self.fd < 0, !self.connectLocked() { return false }
                guard self.writeLocked(self.lineLocked() + "\n"), self.answeredLocked(within: answerWait) else {
                    self.closeLocked()
                    return false
                }
                return true
            }
            if heard { return true }
            if Date() >= deadline { return false }
            Thread.sleep(forTimeInterval: pause)
        }
    }

    /// What the guard answers the line now being said (guard.go). A line that says this extension cannot carry
    /// is answered by name — "closed" or, on a device installed to fail open, "left_open", with the line's own
    /// `since` — and only once the Mac is closed; "heard", which answers every other line, is not an answer to
    /// it, so the answer to something said earlier on the connection cannot be taken for it.
    private func expectedAnswersLocked() -> [String] {
        guard case .cannotCarry = current else { return ["heard"] }
        let suffix = since > 0 ? " since=\(since)" : ""
        return ["closed" + suffix, "left_open" + suffix]
    }

    /// Waits for the guard's answer to the line now being said, on the open connection.
    private func answeredLocked(within: TimeInterval) -> Bool {
        let until = Date().addingTimeInterval(within)
        var seen = [UInt8]()
        while true {
            let left = until.timeIntervalSinceNow
            guard left > 0 else { return false }
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&p, 1, Int32(left * 1000)) > 0 else { return false }
            var buffer = [UInt8](repeating: 0, count: 64)
            let n = Darwin.read(fd, &buffer, buffer.count)
            guard n > 0 else { return false }
            seen.append(contentsOf: buffer[0..<n])
            let text = String(decoding: seen, as: UTF8.self)
            if expectedAnswersLocked().contains(where: { text.hasSuffix($0 + "\n") }) { return true }
        }
    }

    /// For tests: waits until what was asked before this call has been done.
    public func flush() { queue.sync {} }

    /// The line as it is sent: the state, and when it began (see `since`).
    private func lineLocked() -> String {
        guard let current else { return "" }
        switch current {
        case .steering, .standingAside, .cannotCarry: return since > 0 ? "\(current.line) since=\(since)" : current.line
        case .stopping: return current.line
        }
    }

    /// Takes `state` as what this extension says now. A state said again is the same state, begun when it was
    /// first said; a different one begins now.
    private func setCurrentLocked(_ state: State) {
        if current != state {
            since = Int(now().timeIntervalSince1970)
        }
        current = state
    }

    private func sayLocked(_ state: State) {
        if case .stopping = current { return }
        setCurrentLocked(state)
        if fd < 0, !connectLocked() {
            scheduleRetryLocked()
            return
        }
        guard writeLocked(lineLocked() + "\n") else {
            closeLocked()
            scheduleRetryLocked()
            return
        }
        if case .stopping = state {
            closeLocked()
        }
    }

    private func connectLocked() -> Bool {
        let s = socket(AF_UNIX, SOCK_STREAM, 0)
        guard s >= 0 else { return false }
        // A write to a guard that went away must not end this process: that is the very event being guarded.
        var on: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_un()
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
            Darwin.close(s)
            return false
        }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(s, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0 else {
            if failures % 60 == 0 {
                log("steering_guard connect_failed errno=\(errno) attempts=\(failures + 1) — the guard is not answering; a stop of this extension would not be guarded")
            }
            failures += 1
            Darwin.close(s)
            return false
        }
        if failures > 0 {
            log("steering_guard connected after \(failures) failed attempts")
        }
        failures = 0
        fd = s
        // The guard sends nothing; readable means it went away.
        let source = DispatchSource.makeReadSource(fileDescriptor: s, queue: queue)
        source.setEventHandler { [weak self] in self?.readableLocked(s) }
        source.setCancelHandler { Darwin.close(s) }
        source.resume()
        self.source = source
        return true
    }

    private func readableLocked(_ s: Int32) {
        guard s == fd else { return }
        var buffer = [UInt8](repeating: 0, count: 64)
        let n = Darwin.read(s, &buffer, buffer.count)
        if n > 0 { return }
        log("steering_guard the guard closed the connection; connecting again")
        closeLocked()
        scheduleRetryLocked()
    }

    private func writeLocked(_ line: String) -> Bool {
        var bytes = Array(line.utf8)
        var offset = 0
        while offset < bytes.count {
            let n = bytes.withUnsafeMutableBytes { Darwin.write(fd, $0.baseAddress! + offset, $0.count - offset) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return false }
            offset += n
        }
        return true
    }

    private func closeLocked() {
        source?.cancel()
        source = nil
        fd = -1
    }

    private func scheduleRetryLocked() {
        guard !retryPending, let state = current else { return }
        if case .stopping = state { return }
        retryPending = true
        queue.asyncAfter(deadline: .now() + retryInterval) { [weak self] in
            guard let self else { return }
            self.retryPending = false
            guard self.fd < 0, let state = self.current else { return }
            self.sayLocked(state)
        }
    }

    deinit {
        source?.cancel()
    }
}
