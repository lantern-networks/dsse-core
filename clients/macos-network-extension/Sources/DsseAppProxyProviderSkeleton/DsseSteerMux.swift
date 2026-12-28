import Foundation
import Network
import os

// Tunnel multiplexing (NE side). One mTLS transport connection to the Edge carries MANY browser flows via
// custom framing, instead of one CONNECT /steer NWConnection per flow. A heavy page opens ~80 flows at once;
// ~80 concurrent NWConnections overwhelm Network.framework's callback delivery and stall interception
// handshakes mid-ServerHello. Collapsing to ONE connection (a single receive loop, a single TLS context)
// removes that limit — the flows are unchanged, only their carriage is. Wire protocol matches steer_mux.go:
//   [flowID uint32 BE][type uint8][length uint32 BE][payload...]   OPEN=0 (authority) / DATA=1 / CLOSE=2

private let dsseMuxLogger = Logger(subsystem: "dsse.ne.flowdiag", category: "mux")

// The Edge and Windows peer already enforce this wire-format bound. It prevents a
// malformed length header or a stalled flow from retaining unbounded process memory.
enum DsseMuxFrameSafety {
    static let maxPayload = 1 << 20
    static let flowBufferCap = 1 << 20

    static func acceptsFrameLength(_ length: Int) -> Bool {
        length >= 0 && length <= maxPayload
    }

    static func acceptsInbound(buffered: Int, incoming: Int) -> Bool {
        buffered < flowBufferCap && acceptsFrameLength(incoming)
    }
}

enum DsseMuxFrameType: UInt8 {
    case open = 0
    case data = 1
    case close = 2
    case stepUp = 3  // Edge->NE: payload = a step-up portal URL to open OOB in a browser (native flow can't 302)
    case warn = 4    // Edge->NE: payload = JSON {message,destination,service}. NON-HOLDING learning-lifecycle Warn
                     // notice — the flow is allowed; surface a passive "monitored; auth soon required" message only.
    case authResult = 5 // Edge->NE: authenticated mux result for this held flow; not a browser callback verdict.
    case authQuery = 6  // NE->Edge: requery a final result after a lost mux notification.
    case window = 7     // both: payload = UInt32 BE, how many more DATA bytes the sender of the frame takes for this flow.
}

// How much of a flow each side will take, as edgeplane/steer_mux_flow_control.go does it. A reader slower than its
// sender cannot be held back by TCP here, because the connection carries every other flow too: without this a paused
// download was ended once flowBufferCap was full. Used only when the Edge answers the CONNECT with the header; with an
// Edge that does not, flows are carried as they were.
//
// The window is memory for an application that has stopped reading, not a speed: it doubles while the application takes
// everything that arrives, and never for one that is behind.
struct DsseMuxFlowControl {
    static let header = "X-Dsse-Mux-Flow-Control"
    static let version = "1"
    static let initialWindow = 1 << 20
    static let maximumWindow = 16 << 20
    static let maximumCredit = Int(Int32.max)

    private(set) var credit = initialWindow   // what may still be sent to the Edge
    private(set) var window = initialWindow   // what the Edge may have sent and the application not yet taken
    private(set) var granted = initialWindow  // what the Edge may still send
    private var taken = 0                     // taken by the application and not yet granted again

    // Whether the Edge's answer to the CONNECT agrees to it.
    static func agreed(responseHead: Data) -> Bool {
        guard let head = String(data: responseHead, encoding: .utf8) else { return false }
        return head.components(separatedBy: "\r\n").dropFirst().contains { line in
            guard let colon = line.firstIndex(of: ":") else { return false }
            return line[..<colon].lowercased() == header.lowercased() &&
                line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces) == version
        }
    }

    // Takes up to `want` bytes of what may be sent.
    mutating func take(_ want: Int) -> Int {
        let n = min(want, credit)
        credit -= n
        return n
    }

    // Records a WINDOW frame. False for one that no correct Edge sends.
    mutating func add(_ payload: Data) -> Bool {
        guard payload.count == 4 else { return false }
        let n = payload.reduce(0) { $0 << 8 | Int($1) }
        guard n > 0, credit + n <= Self.maximumCredit else { return false }
        credit += n
        return true
    }

    // Records DATA from the Edge. False when it is more than was granted.
    mutating func arrived(_ n: Int) -> Bool {
        guard n <= granted else { return false }
        granted -= n
        return true
    }

    // Records n bytes the application took, and returns what to grant now, 0 for nothing yet. keepingUp: nothing more
    // is waiting for it.
    mutating func took(_ n: Int, keepingUp: Bool) -> UInt32 {
        taken += n
        guard taken > 0, taken >= window / 2 else { return 0 }
        var grant = taken
        taken = 0
        if keepingUp, window < Self.maximumWindow {
            grant += window
            window *= 2
        }
        granted += grant
        return UInt32(grant)
    }
}

// A held flow has one non-renewable authentication window. Use monotonic time:
// wall-clock changes and repeated STEPUP frames must not keep a flow alive forever.
struct DsseMuxAuthenticationWait {
    private var beganAt: TimeInterval?
    private var ended = false

    mutating func begin(at uptime: TimeInterval) {
        guard beganAt == nil, !ended else { return }
        beganAt = uptime
    }

    mutating func end() { ended = true }

    func isPending(at uptime: TimeInterval) -> Bool {
        guard !ended, let beganAt, uptime >= beganAt else { return false }
        return uptime - beganAt < 120 // Same upper bound as the Edge/Portal request.
    }
}

// Per-flow stream over the shared mux. Conforms to DsseRuntimeCopyTunnelStream so the existing full-duplex
// pump drives it UNCHANGED (send/receive/close) — it just talks frames on the shared connection.
public final class DsseMuxFlowStream: DsseRuntimeCopyTunnelStream, @unchecked Sendable {
    let flowID: UInt32
 let authOwner: DsseAuthOwner?
    private weak var mux: DsseSteerMux?
    private let lock = NSLock()
    private var inbound = Data()
    private var flowControl: DsseMuxFlowControl? // nil when the Edge did not agree to it; guarded by lock
    private var waiting: [Data] = []             // with flow control, what arrived and was not yet asked for
    private var waitingFrom = 0                  // the first of `waiting` that is still there
    private var handedOver = 0                   // given to the pump by the last receive, and being written to the application
    private var unsent: (data: Data, completion: @Sendable (Error?) -> Void)? // waiting for the Edge to take more
    private var pendingReceive: (@Sendable (Data?, Error?) -> Void)?
    private var eof = false
    private var failure: Error?
    private var closed = false
    private var authenticationWait = DsseMuxAuthenticationWait()

    init(flowID: UInt32, mux: DsseSteerMux, authOwner: DsseAuthOwner?, flowControlled: Bool = false) {
 self.authOwner = authOwner
        flowControl = flowControlled ? DsseMuxFlowControl() : nil
        self.flowID = flowID
        self.mux = mux
    }

    public var authenticationWaitPending: Bool {
        lock.lock(); defer { lock.unlock() }
        return !closed && !eof && failure == nil &&
            authenticationWait.isPending(at: ProcessInfo.processInfo.systemUptime)
    }

    func beginAuthenticationWait() {
        lock.lock(); defer { lock.unlock() }
        guard !closed, !eof, failure == nil else { return }
        authenticationWait.begin(at: ProcessInfo.processInfo.systemUptime)
    }

    public func send(_ data: Data, completion: @escaping @Sendable (Error?) -> Void) {
        guard let mux else { completion(DsseRuntimeCopyTunnelError.closed); return }
        lock.lock()
        guard flowControl != nil else {
            lock.unlock()
            mux.sendFrame(flowID: flowID, type: .data, payload: data, completion: completion)
            return
        }
        // The pump sends one piece and waits for its completion before the next.
        if unsent != nil {
            lock.unlock()
            completion(DsseRuntimeCopyTunnelError.connectionFailed("mux flow send overlaps"))
            return
        }
        sendWhatIsTaken(data, over: mux, completion: completion)
    }

    // Sends as much of data as the Edge takes and keeps the rest until it takes more. The completion comes with the last
    // of it, which is what holds the application back. Called with the lock held; releases it.
    private func sendWhatIsTaken(_ data: Data, over mux: DsseSteerMux, completion: @escaping @Sendable (Error?) -> Void) {
        if closed || eof || failure != nil {
            // The Edge has finished with this flow and drops what still comes, as it did without flow control.
            lock.unlock()
            completion(closed ? DsseRuntimeCopyTunnelError.closed : failure)
            return
        }
        let n = flowControl?.take(min(data.count, DsseMuxFrameSafety.maxPayload)) ?? data.count
        if n == data.count {
            lock.unlock()
            mux.sendFrame(flowID: flowID, type: .data, payload: data, completion: completion)
            return
        }
        unsent = (Data(data.dropFirst(n)), completion)
        if n > 0 {
            // Handed to the connection before the lock is given up: a WINDOW for earlier data may be arriving, and it
            // sends the rest. Nothing is waited for here. A failure of the connection reaches this flow through
            // deliverFailure.
            mux.sendFrame(flowID: flowID, type: .data, payload: Data(data.prefix(n)), completion: { _ in })
        }
        lock.unlock()
    }

    // Called by the mux when the Edge takes more of this flow. False for a frame that no correct Edge sends.
    func deliverWindow(_ payload: Data) -> Bool {
        lock.lock()
        guard flowControl != nil else { lock.unlock(); return true }
        guard flowControl!.add(payload) else { lock.unlock(); return false }
        guard let rest = unsent, let mux else { lock.unlock(); return true }
        unsent = nil
        sendWhatIsTaken(rest.data, over: mux, completion: rest.completion)
        return true
    }

    // With flow control: up to one frame's worth of what is waiting, whole pieces at a time. Called with the lock held.
    private func nextWaiting() -> Data? {
        guard waitingFrom < waiting.count else { return nil }
        var out = waiting[waitingFrom]
        waiting[waitingFrom] = Data()
        waitingFrom += 1
        while waitingFrom < waiting.count, out.count + waiting[waitingFrom].count <= DsseMuxFrameSafety.maxPayload {
            out.append(waiting[waitingFrom])
            waiting[waitingFrom] = Data()
            waitingFrom += 1
        }
        if waitingFrom == waiting.count {
            waiting.removeAll()
            waitingFrom = 0
        } else if waitingFrom > 256 {
            waiting.removeFirst(waitingFrom)
            waitingFrom = 0
        }
        return out
    }

    public func receive(completion: @escaping @Sendable (Data?, Error?) -> Void) {
        lock.lock()
        if flowControl != nil {
            // Asking for more is how the pump says that the application took what it was given.
            let took = handedOver
            handedOver = 0
            let grant = took > 0 && !closed && !eof && failure == nil
                ? flowControl!.took(took, keepingUp: waiting.isEmpty) : 0
            if grant > 0 {
                var n = grant.bigEndian
                let payload = withUnsafeBytes(of: &n) { Data($0) }
                mux?.sendFrame(flowID: flowID, type: .window, payload: payload, completion: { _ in })
            }
            if let d = nextWaiting() {
                handedOver = d.count
                lock.unlock()
                completion(d, nil)
                return
            }
        }
        if !inbound.isEmpty {
            let d = inbound
            inbound = Data()
            lock.unlock()
            completion(d, nil)
            return
        }
        if let failure {
            lock.unlock()
            completion(nil, failure)
            return
        }
        if eof {
            lock.unlock()
            completion(nil, nil) // nil, nil = clean EOF
            return
        }
        pendingReceive = completion
        lock.unlock()
    }

    public func close() {
        lock.lock()
        let alreadyClosed = closed
        closed = true
        authenticationWait.end()
        // CRITICAL: fire any receive the pump is blocked on. The copy pump's downstream thread parks in
        // `receive(completion:)` (pendingReceive set); unlike a real NWConnection, closing this virtual stream
        // cancels nothing, so without this the completion never fires and the thread blocks forever — a thread
        // leak per closed flow that degrades the whole process over a browsing session (the "it shouldn't break
        // this easily" symptom). Deliver a clean EOF so blockingTunnelReceive returns and the thread exits.
        let p = pendingReceive
        pendingReceive = nil
        eof = true
        let held = unsent
        unsent = nil
        lock.unlock()
        held?.completion(DsseRuntimeCopyTunnelError.closed)
        if !alreadyClosed {
            mux?.closeFlow(flowID: flowID)
        }
        p?(nil, nil)
    }

    // ---- called by the mux demux loop ----
    func deliverInbound(_ data: Data) -> Bool {
        lock.lock()
        if closed || eof || failure != nil {
            lock.unlock()
            return true
        }
        if !data.isEmpty { authenticationWait.end() }
        if flowControl != nil {
            if !flowControl!.arrived(data.count) {
                failure = DsseRuntimeCopyTunnelError.connectionFailed("mux flow over its window")
                closed = true
                let p = pendingReceive
                pendingReceive = nil
                let held = unsent
                unsent = nil
                let error = failure
                lock.unlock()
                p?(nil, error)
                held?.completion(error)
                return false
            }
            if data.isEmpty { lock.unlock(); return true }
            if pendingReceive == nil {
                waiting.append(data)
                lock.unlock()
                return true
            }
            handedOver = data.count
        }
        if let p = pendingReceive {
            pendingReceive = nil
            lock.unlock()
            p(data, nil)
            return true
        }
        if !DsseMuxFrameSafety.acceptsInbound(buffered: inbound.count, incoming: data.count) {
            failure = DsseRuntimeCopyTunnelError.connectionFailed("mux flow inbound overflow")
            closed = true
            lock.unlock()
            return false
        }
        inbound.append(data)
        lock.unlock()
        return true
    }

    func deliverEOF() {
        lock.lock()
        authenticationWait.end()
        eof = true
        let held = unsent
        unsent = nil
        defer { held?.completion(nil) } // the Edge has finished with this flow: dropped, as what is sent after it is
        if let p = pendingReceive {
            pendingReceive = nil
            lock.unlock()
            p(nil, nil)
            return
        }
        lock.unlock()
    }

    func deliverFailure(_ error: Error) {
        lock.lock()
        authenticationWait.end()
        if failure == nil { failure = error }
        let held = unsent
        unsent = nil
        defer { held?.completion(error) }
        if let p = pendingReceive {
            pendingReceive = nil
            lock.unlock()
            p(nil, error)
            return
        }
        lock.unlock()
    }
}

public final class DsseSteerMux: @unchecked Sendable {
    private static let queryLeaderLock = NSLock()
    nonisolated(unsafe) private static var queryLeader: DsseSteerMux? // guarded by queryLeaderLock
    private let connection: NWConnection
    private let queue: DispatchQueue
    private let stateLock = NSLock()
    private var flows: [UInt32: DsseMuxFlowStream] = [:]
    private var nextFlowID: UInt32 = 1
    private var readBuffer = Data()
    private var readOffset = 0 // consumed prefix of readBuffer (serial-queue-confined, no lock)
    private let muxHeaderLen = 9 // flowID(4) + type(1) + length(4)
    private var torndown = false
    private var flowControlled = false // agreed on the CONNECT, before the first flow; guarded by stateLock

    private init(connection: NWConnection, queue: DispatchQueue) {
        self.connection = connection
        self.queue = queue
    }

    // Opens ONE mux transport connection: mTLS dial + `CONNECT /steer-mux` + 200, then starts the demux loop.
    public static func open(
        edgeHost: String,
        edgePort: Int,
        tlsSecurity: DsseTransportSecurity?,
        completion: @escaping @Sendable (Result<DsseSteerMux, Error>) -> Void
    ) {
        let trimmed = edgeHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, edgePort > 0, edgePort <= 65535,
              let port = NWEndpoint.Port(rawValue: UInt16(edgePort)) else {
            completion(.failure(DsseRuntimeCopyTunnelError.invalidEdgeAuthority))
            return
        }
        let queue = DispatchQueue(label: "dsse.steer-mux", qos: .userInitiated)
        let parameters: NWParameters
        if let tlsSecurity {
            parameters = DsseTransportTLS.makeTunnelParameters(security: tlsSecurity)
        } else {
            let tcp = NWProtocolTCP.Options()
            tcp.noDelay = true
            parameters = NWParameters(tls: nil, tcp: tcp)
        }
        let connection = NWConnection(host: NWEndpoint.Host(trimmed), port: port, using: parameters)
        let mux = DsseSteerMux(connection: connection, queue: queue)
        // Report basic device posture (disk encryption + firewall) on the CONNECT — per connection ≈ per device,
        // the right granularity. Best-effort; omits any signal it could not read.
        let posture = DsseDevicePosture.collect().connectHeaderLines()
        let request = Data("CONNECT /steer-mux HTTP/1.1\r\nHost: \(trimmed)\r\n\(DsseMuxFlowControl.header): \(DsseMuxFlowControl.version)\r\n\(posture)\r\n".utf8)
        let completed = DsseAtomicFlag()
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                connection.send(content: request, completion: .contentProcessed { error in
                    if let error {
                        if completed.set() { completion(.failure(DsseRuntimeCopyTunnelError.connectionFailed("\(error)"))) }
                        connection.cancel()
                        return
                    }
                    mux.readHandshakeResponse(accumulated: Data()) { result in
                        guard completed.set() else { return }
                        switch result {
                        case .success:
                            mux.startReadLoop()
                            mux.scheduleAuthRequery()
                            completion(.success(mux))
                        case .failure(let err):
                            connection.cancel()
                            completion(.failure(err))
                        }
                    }
                })
            case .failed(let error):
                if completed.set() { completion(.failure(DsseRuntimeCopyTunnelError.connectionFailed("\(error)"))) }
                connection.cancel()
            case .cancelled:
                if completed.set() { completion(.failure(DsseRuntimeCopyTunnelError.closed)) }
            case .waiting(let error):
                // The Edge is unreachable right now — the usual case is it is RESTARTING (connection refused).
                // NWConnection would sit in .waiting retrying indefinitely, so if we ignore it the open never
                // completes: the pool's muxOpeningCount never clears and every flow parks forever = the wedge
                // that used to require an agent restart. Fail fast instead; the caller retries on the next flow,
                // and once the Edge is back the next open reaches .ready on its own (auto-recovery, no restart).
                if completed.set() {
                    connection.cancel()
                    completion(.failure(DsseRuntimeCopyTunnelError.connectionFailed("waiting: \(error)")))
                }
            default:
                break
            }
        }
        connection.start(queue: queue)
        // Backstop: if the connection never reaches .ready and never surfaces .failed/.waiting (a silent stall
        // in .preparing), still fail the open so muxOpeningCount is released and flows retry — never hang the pool.
        queue.asyncAfter(deadline: .now() + 8) {
            if completed.set() {
                connection.cancel()
                completion(.failure(DsseRuntimeCopyTunnelError.connectionFailed("open timeout")))
            }
        }
    }

    private func readHandshakeResponse(accumulated: Data, completion: @escaping @Sendable (Result<Void, Error>) -> Void) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [self] data, _, isComplete, error in
            if let error {
                completion(.failure(DsseRuntimeCopyTunnelError.connectionFailed("\(error)")))
                return
            }
            var acc = accumulated
            if let data { acc.append(data) }
            if isComplete {
                completion(.failure(DsseRuntimeCopyTunnelError.handshakeFailed("mux_handshake_closed")))
                return
            }
            guard let headerEnd = acc.range(of: Data("\r\n\r\n".utf8)) else {
                if acc.count > 64 * 1024 {
                    completion(.failure(DsseRuntimeCopyTunnelError.handshakeFailed("mux_header_too_large")))
                    return
                }
                readHandshakeResponse(accumulated: acc, completion: completion)
                return
            }
            guard headerEnd.lowerBound <= 64 * 1024 else {
                completion(.failure(DsseRuntimeCopyTunnelError.handshakeFailed("mux_header_too_large")))
                return
            }
            let head = Data(acc[..<headerEnd.lowerBound])
            guard DsseRuntimeCopyTunnel.handshakeStatusCode(head) == 200 else {
                completion(.failure(DsseRuntimeCopyTunnelError.handshakeFailed("mux_non_200")))
                return
            }
            if DsseMuxFlowControl.agreed(responseHead: head) {
                stateLock.lock(); flowControlled = true; stateLock.unlock()
            }
            // Any bytes past the header terminator are the first mux frames — seed the demux buffer.
            let leftover = acc[headerEnd.upperBound...]
            if !leftover.isEmpty {
                stateLock.lock(); readBuffer.append(leftover); stateLock.unlock()
            }
            completion(.success(()))
        }
    }

    // Registers a new flow, sends OPEN(authority), returns the per-flow stream.
    public func openFlow(authority: String, authOwner: DsseAuthOwner? = nil) -> DsseMuxFlowStream {
        stateLock.lock()
        let id = nextFlowID
        nextFlowID &+= 1
        let flow = DsseMuxFlowStream(flowID: id, mux: self, authOwner: authOwner, flowControlled: flowControlled)
        flows[id] = flow
        stateLock.unlock()
        sendFrame(flowID: id, type: .open, payload: Data((authOwner?.appendingIdentity(to: authority) ?? authority).utf8), completion: { _ in })
        return flow
    }

    func closeFlow(flowID: UInt32) {
        stateLock.lock()
        flows[flowID] = nil
        stateLock.unlock()
        sendFrame(flowID: flowID, type: .close, payload: Data(), completion: { _ in })
    }

    private func lookup(_ flowID: UInt32) -> DsseMuxFlowStream? {
        stateLock.lock(); defer { stateLock.unlock() }
        return flows[flowID]
    }

    private func removeFlow(_ flowID: UInt32) {
        stateLock.lock()
        flows[flowID] = nil
        stateLock.unlock()
    }

    // For a test that has to act just before a frame is handed to the connection.
    var beforeSending: ((DsseMuxFrameType, Data) -> Void)?

    func sendFrame(flowID: UInt32, type: DsseMuxFrameType, payload: Data, completion: @escaping @Sendable (Error?) -> Void) {
        beforeSending?(type, payload)
        guard DsseMuxFrameSafety.acceptsFrameLength(payload.count) else {
            completion(DsseRuntimeCopyTunnelError.connectionFailed("mux frame too large"))
            return
        }
        var frame = Data(capacity: 9 + payload.count)
        var fid = flowID.bigEndian
        withUnsafeBytes(of: &fid) { frame.append(contentsOf: $0) }
        frame.append(type.rawValue)
        var len = UInt32(payload.count).bigEndian
        withUnsafeBytes(of: &len) { frame.append(contentsOf: $0) }
        frame.append(payload)
        // NO lock: NWConnection.send already delivers sends in order, and each call sends ONE whole frame
        // (header+payload) atomically, so frames never interleave. Holding a lock across the async completion
        // would serialize ALL flows' writes to one in-flight send and collapse throughput / risk deadlock.
        connection.send(content: frame, completion: .contentProcessed { error in
            completion(error.map { DsseRuntimeCopyTunnelError.connectionFailed("\($0)") })
        })
    }

    private func startReadLoop() {
        if parseFrames() { readMore() } // drain any leftover seeded during the handshake
    }

    private func scheduleAuthRequery() {
        guard isHealthy else { return }
        Self.queryLeaderLock.lock()
        if Self.queryLeader == nil || Self.queryLeader?.isHealthy == false { Self.queryLeader = self }
        let leader = Self.queryLeader === self
        Self.queryLeaderLock.unlock()
        if leader {
            DispatchQueue.global(qos: .utility).async { [self] in
                for query in DsseAuthHandoff.resultQueries() {
                    guard isHealthy else { return }
                    let fields = ["request_id": query.id, "os_principal": query.principal, "os_session": query.session]
                    guard let payload = try? JSONSerialization.data(withJSONObject: fields), payload.count <= 256 else { continue }
                    sendFrame(flowID: 0, type: .authQuery, payload: payload, completion: { _ in })
                }
            }
        }
        queue.asyncAfter(deadline: .now() + 15) { [self] in scheduleAuthRequery() }
    }

    private func readMore() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [self] data, _, isComplete, error in
            if let data, !data.isEmpty {
                stateLock.lock(); readBuffer.append(data); stateLock.unlock()
                if !parseFrames() { return }
            }
            if let error {
                teardown(DsseRuntimeCopyTunnelError.connectionFailed("\(error)"))
                return
            }
            if isComplete {
                teardown(DsseRuntimeCopyTunnelError.closed)
                return
            }
            readMore()
        }
    }

    // Parses whole frames out of readBuffer using a read OFFSET, then compacts ONCE. readBuffer/readOffset are
    // touched only on the mux serial queue (readMore's callback + the handshake seed) so they need no lock; the
    // flows map does (pump threads touch it). CRITICAL: the previous version did `readBuffer.removeFirst(total)`
    // per frame — O(n) each, so a large download (e.g. 2.4 MB) made the single receive loop O(n^2). That slow
    // drain backpressured the one shared tunnel, the Edge held its per-frame write lock, and small latency-
    // sensitive frames (a new flow's ServerHello, getAsins, passkey/gapi) stalled behind it (down=1563/0) → the
    // browser timed out → heavy pages skeletoned. Offset + single compaction keeps the drain O(n).
    private func parseFrames() -> Bool {
        var batch: [(UInt32, UInt8, Data)] = []
        var oversizedFrame = false
        if !readBuffer.isEmpty {
            readBuffer.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
                let count = raw.count
                while count - readOffset >= muxHeaderLen {
                    let fid = UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: readOffset, as: UInt32.self))
                    let rawType = raw.load(fromByteOffset: readOffset + 4, as: UInt8.self)
                    let len = Int(UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: readOffset + 5, as: UInt32.self)))
                    if !DsseMuxFrameSafety.acceptsFrameLength(len) {
                        oversizedFrame = true
                        break
                    }
                    if count - readOffset < muxHeaderLen + len { break }
                    let payload = len > 0 ? Data(bytes: raw.baseAddress! + readOffset + muxHeaderLen, count: len) : Data()
                    batch.append((fid, rawType, payload))
                    readOffset += muxHeaderLen + len
                }
            }
            if readOffset > 0 {
                // Rebuild readBuffer as a FRESH, zero-based Data from the unconsumed tail. Front-removal on a Data
                // (removeFirst/removeAll/replaceSubrange) advances its START INDEX — the value stays a slice over
                // the original storage — and across edge churn that index drift eventually makes removeAll/
                // replaceSubrange trap (EXC_BREAKPOINT on the dsse.steer-mux queue), crashing the provider so it
                // never recovers. Copying the (small) leftover tail into a fresh Data re-bases the indices and
                // keeps the drain O(n). Never front-mutate readBuffer in place.
                if readOffset >= readBuffer.count {
                    readBuffer = Data()
                } else {
                    readBuffer = Data(readBuffer.dropFirst(readOffset))
                }
                readOffset = 0
            }
        }
        if oversizedFrame {
            teardown(DsseRuntimeCopyTunnelError.connectionFailed("mux frame too large"))
            return false
        }
        for (fid, rawType, payload) in batch {
            guard let type = DsseMuxFrameType(rawValue: rawType) else { continue }
            switch type {
            case .data:
                if let flow = lookup(fid), !flow.deliverInbound(payload) {
                    closeFlow(flowID: fid)
                }
            case .window:
                if let flow = lookup(fid), !flow.deliverWindow(payload) {
                    teardown(DsseRuntimeCopyTunnelError.connectionFailed("mux window malformed"))
                    return false
                }
            case .close:
                if let flow = lookup(fid) { flow.deliverEOF() }
                removeFlow(fid)
            case .open:
                break // Edge never initiates OPEN
            case .stepUp:
                if let flow = lookup(fid), let url = String(data: payload, encoding: .utf8),
                   DsseAuthHandoff.enqueue(url: url, owner: flow.authOwner) {
                    flow.beginAuthenticationWait()
                    // The bounded worker validates and notifies off the mux reader.
                } else {
                    dsseMuxLogger.error("mux stepup: no trusted Portal or originating user session")
                }
            case .warn:
                // NON-HOLDING Warn-stage notice (S3). The flow is ALREADY allowed/forwarded; this only informs the
                // user. Keep it in the same originating OS session as STEPUP; the GUI reads a protected
                // root-owned record after the payload-free Darwin notification.
                if let flow = lookup(fid), DsseAuthHandoff.enqueueWarn(payload: payload, owner: flow.authOwner) {
                    dsseMuxLogger.info("mux warn: handed monitored-notice to the agent app for flow \(fid)")
                } else {
                    dsseMuxLogger.error("mux warn: no validated notice or originating user session")
                }
            case .authResult:
                if fid == 0, DsseAuthHandoff.enqueueQueriedResult(payload: payload) {
                    // The protected request file supplies the originating login.
                } else if let flow = lookup(fid), DsseAuthHandoff.enqueueResult(payload: payload, owner: flow.authOwner) {
                    // The root-owned, session-specific handoff delivers a bounded
                    // result to the originating user's GUI, not to another login.
                } else {
                    dsseMuxLogger.error("mux auth result: no matching request in originating session")
                }
            case .authQuery:
                break // Edge never queries the endpoint.
            }
        }
        return true
    }

    private func teardown(_ error: Error) {
        stateLock.lock()
        if torndown { stateLock.unlock(); return }
        torndown = true
        let all = Array(flows.values)
        flows.removeAll()
        stateLock.unlock()
        Self.queryLeaderLock.lock()
        if Self.queryLeader === self { Self.queryLeader = nil }
        Self.queryLeaderLock.unlock()
        for f in all { f.deliverFailure(error) }
        connection.cancel()
        dsseMuxLogger.error("mux torn down: \(String(describing: error), privacy: .public)")
    }

    public var isHealthy: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return !torndown
    }

    // Number of flows currently open on this connection. The adaptive pool uses it to load-balance new flows
    // onto the least-loaded connection and to decide when to grow/shrink the pool.
    public var activeFlowCount: Int {
        stateLock.lock(); defer { stateLock.unlock() }
        return flows.count
    }

    // Closes this whole mux connection (pool shrink of an idle slot). Any flows still on it fail (the browser
    // retries onto a fresh flow). Idempotent.
    public func shutdown() {
        teardown(DsseRuntimeCopyTunnelError.closed)
    }
}
