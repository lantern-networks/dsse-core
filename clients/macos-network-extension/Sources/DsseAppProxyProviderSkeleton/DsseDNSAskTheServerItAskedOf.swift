import Foundation
import Network

// One DNS query, sent to the server the Mac sent it to, for a device that has never enrolled
// (DsseDNSProxyProvider.whenThereIsNoIdentity). The provider's own connections are not handed back to it, so this
// is the query going out as it would have without DSSE: same server, same protocol, one answer or none.
//
// It answers at most once — the first of the server's reply, a failure of the connection, or the time limit —
// and closes the connection either way.
@available(macOS 15.0, *)
enum DsseDNSAskTheServerItAskedOf {
    static let timeLimit: TimeInterval = 5

    static func ask(_ query: Data, server: NWEndpoint, overTCP: Bool, timeLimit: TimeInterval = timeLimit,
                    answer: @escaping @Sendable (Data?) -> Void) {
        let connection = NWConnection(to: server, using: overTCP ? .tcp : .udp)
        let once = Once()
        let finish: @Sendable (Data?) -> Void = { response in
            guard once.take() else { return }
            connection.cancel()
            answer(response)
        }
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let payload = overTCP ? DsseDNSProxyProvider.framed(query) : query
                connection.send(content: payload, completion: .contentProcessed { error in
                    if error != nil { finish(nil) }
                })
                if overTCP {
                    // RFC 1035 4.2.2: a two-byte length, then the message.
                    connection.receive(minimumIncompleteLength: 2, maximumLength: 2) { header, _, _, error in
                        guard error == nil, let header, header.count == 2 else { finish(nil); return }
                        let length = Int(header[header.startIndex]) << 8 | Int(header[header.startIndex + 1])
                        guard length > 0 else { finish(nil); return }
                        connection.receive(minimumIncompleteLength: length, maximumLength: length) { body, _, _, error in
                            finish(error == nil ? body : nil)
                        }
                    }
                } else {
                    connection.receiveMessage { message, _, _, error in
                        finish(error == nil ? message : nil)
                    }
                }
            case .failed, .cancelled:
                finish(nil)
            default:
                break
            }
        }
        let queue = DispatchQueue.global(qos: .userInitiated)
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + timeLimit) { finish(nil) }
    }

    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var taken = false
        func take() -> Bool {
            lock.lock(); defer { lock.unlock() }
            if taken { return false }
            taken = true
            return true
        }
    }
}
