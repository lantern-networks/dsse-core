import Foundation
import Network
import XCTest
@testable import DsseAppProxyProviderSkeleton

// The agent's side of edgeplane/steer_mux_flow_control.go, against a small Edge on this machine.
final class DsseSteerMuxFlowControlTests: XCTestCase {
    private var edge: SmallEdge!

    override func tearDown() {
        edge?.stop()
        edge = nil
        super.tearDown()
    }

    // An application that stops reading loses nothing: the Edge is held to the window, the flow stays open, another flow
    // on the connection goes on, and everything arrives in order once the application reads again.
    func testAPausedApplicationKeepsItsFlow() throws {
        let mux = try open(agrees: true)
        let paused = mux.openFlow(authority: "paused.test:443")
        let other = mux.openFlow(authority: "other.test:443")
        let total = 5 << 20
        edge.serve(flow: paused.flowID, bytes: total)
        XCTAssertTrue(eventually { self.edge.sent(paused.flowID) == DsseMuxFlowControl.initialWindow })
        Thread.sleep(forTimeInterval: 0.3)
        XCTAssertEqual(edge.sent(paused.flowID), DsseMuxFlowControl.initialWindow, "the Edge was let past the window")
        edge.serve(flow: other.flowID, bytes: 100_000)
        XCTAssertEqual(read(other, 100_000).count, 100_000)
        let got = read(paused, total)
        XCTAssertEqual(got.count, total)
        XCTAssertTrue(got == SmallEdge.pattern(0..<total), "what arrived is not what was sent")
    }

    // Without the Edge's agreement nothing is counted and no WINDOW is sent.
    func testAnEdgeThatDoesNotAnswerWithTheHeaderIsServedAsBefore() throws {
        let mux = try open(agrees: false)
        let flow = mux.openFlow(authority: "a.test:443")
        edge.serve(flow: flow.flowID, bytes: 512 << 10)
        XCTAssertEqual(read(flow, 512 << 10).count, 512 << 10)
        XCTAssertEqual(edge.windowFrames, 0)
        let sent = expectation(description: "sent")
        flow.send(Data(count: 1 << 20)) { XCTAssertNil($0); sent.fulfill() }
        wait(for: [sent], timeout: 5)
        XCTAssertTrue(eventually { self.edge.received(flow.flowID) == 1 << 20 })
    }

    // An upload waits for the Edge to take more, and its completion, which lets the application go on, waits with it.
    func testAnUploadWaitsForTheEdge() throws {
        let mux = try open(agrees: true)
        let flow = mux.openFlow(authority: "a.test:443")
        let first = expectation(description: "the window")
        flow.send(Data(count: DsseMuxFlowControl.initialWindow - 10)) { XCTAssertNil($0); first.fulfill() }
        wait(for: [first], timeout: 5)
        let done = Flag()
        flow.send(Data(count: 1000)) { error in XCTAssertNil(error); done.set() }
        XCTAssertTrue(eventually { self.edge.received(flow.flowID) == DsseMuxFlowControl.initialWindow })
        Thread.sleep(forTimeInterval: 0.2)
        XCTAssertFalse(done.value, "the application was let on before the Edge took what it sent")
        edge.grant(flow: flow.flowID, 500)
        XCTAssertTrue(eventually { self.edge.received(flow.flowID) == DsseMuxFlowControl.initialWindow + 500 })
        XCTAssertFalse(done.value)
        edge.grant(flow: flow.flowID, 5000)
        XCTAssertTrue(eventually { done.value })
        XCTAssertEqual(edge.received(flow.flowID), DsseMuxFlowControl.initialWindow - 10 + 1000)
    }

    // A piece that has to be split goes out in order although the Edge takes more, for what it had before, at the very
    // moment its first part is on the way.
    func testASplitUploadKeepsItsOrder() throws {
        let mux = try open(agrees: true)
        let flow = mux.openFlow(authority: "a.test:443")
        edge.record(flow: flow.flowID)
        let first = DsseMuxFlowControl.initialWindow - 10, total = first + 1000
        let sent = expectation(description: "the window")
        flow.send(SmallEdge.pattern(0..<first)) { XCTAssertNil($0); sent.fulfill() }
        wait(for: [sent], timeout: 5)
        let taken = DispatchSemaphore(value: 0)
        mux.beforeSending = { type, payload in
            guard type == .data, payload.count == 10 else { return }
            Thread.detachNewThread {
                XCTAssertTrue(flow.deliverWindow(Data([0, 8, 0, 0])))
                taken.signal()
            }
            _ = taken.wait(timeout: .now() + 0.5) // it goes on only when this part has been handed over
        }
        let done = expectation(description: "the rest")
        flow.send(SmallEdge.pattern(first..<total)) { XCTAssertNil($0); done.fulfill() }
        wait(for: [done], timeout: 5)
        XCTAssertTrue(eventually { self.edge.received(flow.flowID) == total })
        XCTAssertTrue(edge.recorded(flow.flowID) == SmallEdge.pattern(0..<total), "out of order")
    }

    // An upload that waits is let go however the flow ends.
    func testAWaitingUploadEndsWithTheFlow() throws {
        let ends: [(String, (DsseSteerMux, DsseMuxFlowStream) -> Void)] = [
            ("the application closes", { _, flow in flow.close() }),
            ("the Edge closes the flow", { _, flow in self.edge.close(flow: flow.flowID) }),
            ("the connection ends", { mux, _ in mux.shutdown() }),
        ]
        for (name, end) in ends {
            let mux = try open(agrees: true)
            let flow = mux.openFlow(authority: "a.test:443")
            let done = Flag()
            flow.send(Data(count: DsseMuxFlowControl.initialWindow)) { _ in }
            flow.send(Data(count: 1)) { _ in done.set() }
            XCTAssertTrue(eventually { self.edge.received(flow.flowID) == DsseMuxFlowControl.initialWindow }, name)
            XCTAssertFalse(done.value, name)
            end(mux, flow)
            XCTAssertTrue(eventually { done.value }, "\(name): the upload is still waiting")
            edge.stop()
        }
    }

    // What is held for an application is bounded even when the Edge ignores the window: the flow ends, not the connection.
    func testAnEdgeThatIgnoresTheWindowLosesTheFlow() throws {
        let mux = try open(agrees: true)
        let flow = mux.openFlow(authority: "a.test:443")
        let other = mux.openFlow(authority: "b.test:443")
        edge.sendData(flow: flow.flowID, Data(count: DsseMuxFlowControl.initialWindow))
        edge.sendData(flow: flow.flowID, Data(count: 1))
        XCTAssertTrue(eventually { self.edge.closed(flow.flowID) })
        edge.serve(flow: other.flowID, bytes: 1000)
        XCTAssertEqual(read(other, 1000).count, 1000)
        XCTAssertTrue(mux.isHealthy)
    }

    func testTheWindowGrowsOnlyForAnApplicationThatKeepsUp() {
        var quick = DsseMuxFlowControl(), slow = DsseMuxFlowControl()
        for _ in 0..<4096 {
            XCTAssertTrue(quick.arrived(256 << 10))
            _ = quick.took(256 << 10, keepingUp: true)
            XCTAssertTrue(slow.arrived(256 << 10))
            _ = slow.took(256 << 10, keepingUp: false)
            XCTAssertLessThanOrEqual(quick.granted, quick.window)
        }
        XCTAssertEqual(quick.window, DsseMuxFlowControl.maximumWindow)
        XCTAssertEqual(slow.window, DsseMuxFlowControl.initialWindow)
    }

    func testTheAnswerIsReadFromItsHeaderOnly() {
        func agreed(_ head: String) -> Bool { DsseMuxFlowControl.agreed(responseHead: Data(head.utf8)) }
        XCTAssertTrue(agreed("HTTP/1.1 200 OK\r\nx-dsse-mux-flow-control: 1"))
        XCTAssertFalse(agreed("HTTP/1.1 200 X-Dsse-Mux-Flow-Control: 1"))
        XCTAssertFalse(agreed("HTTP/1.1 200 OK\r\nX-Dsse-Mux-Flow-Control: 2"))
        XCTAssertFalse(agreed("HTTP/1.1 200 OK"))
    }

    // MARK: -

    private func open(agrees: Bool) throws -> DsseSteerMux {
        edge = try SmallEdge(agrees: agrees)
        let opened = expectation(description: "opened")
        let box = Box<DsseSteerMux?>(nil)
        DsseSteerMux.open(edgeHost: "127.0.0.1", edgePort: edge.port, tlsSecurity: nil) { result in
            if case .success(let mux) = result { box.value = mux }
            opened.fulfill()
        }
        wait(for: [opened], timeout: 5)
        let mux = try XCTUnwrap(box.value)
        XCTAssertTrue(edge.asked, "the agent did not ask for flow control")
        addTeardownBlock { mux.shutdown() }
        return mux
    }

    // Reads as the copy loop does: one receive at a time.
    private func read(_ flow: DsseMuxFlowStream, _ want: Int) -> Data {
        var got = Data()
        while got.count < want {
            let one = DispatchSemaphore(value: 0)
            let box = Box<Data?>(nil)
            flow.receive { data, _ in box.value = data; one.signal() }
            guard one.wait(timeout: .now() + 5) == .success, let data = box.value, !data.isEmpty else { break }
            got.append(data)
        }
        return got
    }

    private func eventually(_ condition: () -> Bool) -> Bool {
        let until = Date().addingTimeInterval(5)
        while Date() < until {
            if condition() { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return condition()
    }
}

private final class Box<T>: @unchecked Sendable {
    var value: T
    init(_ value: T) { self.value = value }
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var isSet = false
    var value: Bool { lock.lock(); defer { lock.unlock() }; return isSet }
    func set() { lock.lock(); isSet = true; lock.unlock() }
}

// An Edge that answers one CONNECT /steer-mux and then speaks frames, keeping to the window when it agreed to one.
private final class SmallEdge: @unchecked Sendable {
    private let queue = DispatchQueue(label: "test.small-edge")
    private let listener: NWListener
    private let agrees: Bool
    private var connection: NWConnection?
    private var buffer = Data()
    private var handshakeDone = false
    private var askedForFlowControl = false
    private var windows = 0
    private var credit: [UInt32: Int] = [:]
    private var owed: [UInt32: Range<Int>] = [:]
    private var sentBytes: [UInt32: Int] = [:]
    private var receivedBytes: [UInt32: Int] = [:]
    private var closedFlows: Set<UInt32> = []
    private var records: [UInt32: Data] = [:]
    private(set) var port = 0

    static func pattern(_ range: Range<Int>) -> Data { Data(range.map { UInt8(truncatingIfNeeded: $0 / 251 &+ $0) }) }

    init(agrees: Bool) throws {
        self.agrees = agrees
        listener = try NWListener(using: .tcp, on: .any)
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
        listener.newConnectionHandler = { [weak self] c in
            guard let self else { return }
            self.connection = c
            c.start(queue: self.queue)
            self.readMore(c)
        }
        listener.start(queue: queue)
        guard ready.wait(timeout: .now() + 5) == .success, let p = listener.port?.rawValue else { throw URLError(.cannotConnectToHost) }
        port = Int(p)
    }

    var asked: Bool { queue.sync { askedForFlowControl } }
    var windowFrames: Int { queue.sync { windows } }
    func sent(_ flow: UInt32) -> Int { queue.sync { sentBytes[flow] ?? 0 } }
    func received(_ flow: UInt32) -> Int { queue.sync { receivedBytes[flow] ?? 0 } }
    func closed(_ flow: UInt32) -> Bool { queue.sync { closedFlows.contains(flow) } }
    func stop() { listener.cancel(); queue.sync { connection?.cancel() } }
    func serve(flow: UInt32, bytes: Int) { queue.sync { owed[flow] = 0..<bytes; push(flow) } }
    func close(flow: UInt32) { queue.sync { frame(flow, 2, Data()) } }
    func sendData(flow: UInt32, _ data: Data) { queue.sync { frame(flow, 1, data) } }
    func record(flow: UInt32) { queue.sync { records[flow] = Data() } }
    func recorded(_ flow: UInt32) -> Data { queue.sync { records[flow] ?? Data() } }
    func grant(flow: UInt32, _ n: UInt32) {
        queue.sync { frame(flow, 7, withUnsafeBytes(of: n.bigEndian) { Data($0) }) }
    }

    private func push(_ flow: UInt32) {
        while let rest = owed[flow], !rest.isEmpty {
            let may = agrees ? (credit[flow] ?? 1 << 20) : Int.max
            let n = min(32 << 10, rest.count, may)
            if n == 0 { return }
            if agrees { credit[flow] = may - n }
            frame(flow, 1, Self.pattern(rest.lowerBound..<rest.lowerBound + n))
            sentBytes[flow, default: 0] += n
            owed[flow] = rest.lowerBound + n..<rest.upperBound
        }
    }

    private func frame(_ flow: UInt32, _ type: UInt8, _ payload: Data) {
        var out = withUnsafeBytes(of: flow.bigEndian) { Data($0) }
        out.append(type)
        out.append(withUnsafeBytes(of: UInt32(payload.count).bigEndian) { Data($0) })
        out.append(payload)
        connection?.send(content: out, completion: .contentProcessed { _ in })
    }

    private func readMore(_ c: NWConnection) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] data, _, done, error in
            guard let self else { return }
            if let data { self.buffer.append(data); self.parse() }
            if !done, error == nil { self.readMore(c) }
        }
    }

    private func parse() {
        if !handshakeDone {
            guard let end = buffer.range(of: Data("\r\n\r\n".utf8)) else { return }
            let head = String(decoding: buffer[..<end.lowerBound], as: UTF8.self)
            askedForFlowControl = head.contains("\r\nX-Dsse-Mux-Flow-Control: 1\r\n")
            buffer = Data(buffer[end.upperBound...])
            handshakeDone = true
            let answer = "HTTP/1.1 200 Connection Established\r\n" + (agrees ? "X-Dsse-Mux-Flow-Control: 1\r\n" : "") + "\r\n"
            connection?.send(content: Data(answer.utf8), completion: .contentProcessed { _ in })
        }
        var at = buffer.startIndex
        func number(_ from: Int) -> UInt32 { buffer[from..<from + 4].reduce(0) { $0 << 8 | UInt32($1) } }
        while buffer.endIndex - at >= 9 {
            let flow = number(at), type = buffer[at + 4], length = Int(number(at + 5))
            guard buffer.endIndex - at >= 9 + length else { break }
            switch type {
            case 1:
                receivedBytes[flow, default: 0] += length
                records[flow]?.append(buffer[at + 9..<at + 9 + length])
            case 2: closedFlows.insert(flow)
            case 7:
                windows += 1
                credit[flow] = (credit[flow] ?? 1 << 20) + Int(number(at + 9))
                push(flow)
            default: break
            }
            at += 9 + length
        }
        buffer = Data(buffer[at...])
    }
}
