import Foundation
import XCTest
@testable import DsseAppProxyProviderSkeleton
import DsseNetworkExtensionContract

/// Whatever reaches the extension from outside it must not end its process.
///
/// When the extension's process ends, the Mac is closed by the root guard until the agent app starts it again
/// (about 6 s measured, 2026-11-25) — and before the guard, it was unsteered for that long. A program that can
/// make it end on demand, by sending it something it cannot read, can do that as often as it likes. Swift does
/// not overrun a buffer; it stops the process instead (an index out of range, an arithmetic overflow, a forced
/// unwrap of nothing), which here is the same outcome an attacker wants.
///
/// So every reader of outside input is fed random bytes and mutations of what it normally reads, from a fixed
/// seed so a failure is reproducible. A trap ends this test process, which fails the run and names the reader in
/// the last line printed before it. Two kinds of outside:
///   - from another program on this Mac, with no privilege: DNS queries (UDP and TCP), and the names and ports it
///     connects to;
///   - from an Edge, over the authenticated transport, carrying what a remote site chose: HTTP answers, the
///     step-up result, the monitored-notice payload, the step-up address.
final class DsseUntrustedInputDoesNotStopTheExtensionTests: XCTestCase {
    /// SplitMix64: small, deterministic, and good enough to wander a parser's branches.
    private struct Seeded {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
        mutating func below(_ n: Int) -> Int { n <= 0 ? 0 : Int(next() % UInt64(n)) }
        mutating func byte() -> UInt8 { UInt8(truncatingIfNeeded: next()) }
    }

    private static let iterations = 4000

    /// Bytes that turn a parser's head: separators, digits, hex, signs, and the values at the edges.
    private static let interesting: [[UInt8]] = [
        Array("\r\n".utf8), Array("\r\n\r\n".utf8), Array(":".utf8), Array(" ".utf8), Array(";".utf8),
        Array("0".utf8), Array("ffffffffffffffff".utf8), Array("7fffffffffffffff".utf8), Array("-1".utf8),
        Array("99999999999999999999".utf8), [0x00], [0xFF], [0xC0], [0x3F], [0x80], [0xC0, 0x0C],
        Array("Content-Length: ".utf8), Array("Transfer-Encoding: chunked".utf8), Array("HTTP/1.1 ".utf8),
        Array("\"".utf8), Array("{".utf8), Array("}".utf8), Array("[".utf8), Array("]".utf8), Array(".".utf8),
    ]

    private func inputs(seed: UInt64, from samples: [[UInt8]], _ body: ([UInt8]) -> Void) {
        var rng = Seeded(state: seed)
        for round in 0..<Self.iterations {
            var bytes: [UInt8]
            if round % 4 == 0 {
                bytes = (0..<rng.below(600)).map { _ in rng.byte() }
            } else {
                bytes = samples[rng.below(samples.count)]
                for _ in 0...rng.below(6) {
                    switch rng.below(6) {
                    case 0 where !bytes.isEmpty: bytes[rng.below(bytes.count)] = rng.byte()
                    case 1: bytes.insert(contentsOf: Self.interesting[rng.below(Self.interesting.count)], at: rng.below(bytes.count + 1))
                    case 2 where !bytes.isEmpty: bytes.removeSubrange(rng.below(bytes.count)..<bytes.count)
                    case 3 where !bytes.isEmpty:
                        let at = rng.below(bytes.count)
                        bytes.removeSubrange(at..<min(bytes.count, at + 1 + rng.below(8)))
                    case 4 where bytes.count > 1:
                        let at = rng.below(bytes.count)
                        bytes.insert(contentsOf: bytes[at..<min(bytes.count, at + 1 + rng.below(32))], at: rng.below(bytes.count + 1))
                    default: bytes.append(rng.byte())
                    }
                }
            }
            body(bytes)
        }
    }

    // MARK: - From another program on this Mac

    private static let dnsQuery: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                            7] + Array("example".utf8) + [3] + Array("com".utf8) + [0, 0x00, 0x01, 0x00, 0x01]

    func testDNSQueriesFromAnyProgram() {
        let twoQuestions: [UInt8] = { var q = Self.dnsQuery; q[5] = 2; return q + Array(Self.dnsQuery[12...]) }()
        let compressed: [UInt8] = Array(Self.dnsQuery[0..<12]) + [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]
        let samples = [Self.dnsQuery, twoQuestions, compressed, Array(Self.dnsQuery[0..<12])]
        inputs(seed: 1, from: samples) { bytes in
            let query = Data(bytes)
            if let answer = DsseDNSProxyProvider.serverFailure(for: query) {
                XCTAssertGreaterThanOrEqual(answer.count, 12)
                XCTAssertLessThanOrEqual(answer.count, query.count)
            }
            _ = DsseDNSProxyProvider.isResponse(query, to: Data(Self.dnsQuery))
            _ = DsseDNSProxyProvider.isResponse(Data(Self.dnsQuery), to: query)
            var framed = DsseDNSProxyProvider.framed(query)
            framed.append(contentsOf: bytes)
            _ = DsseDNSProxyProvider.takeFramedMessages(&framed)
            var raw = query
            _ = DsseDNSProxyProvider.takeFramedMessages(&raw)
        }
    }

    func testNamesAndPortsAnyProgramConnectsTo() throws {
        let rules = try JSONDecoder().decode(NetworkExtensionRules.self, from: Data("""
        {"schema_version": "network_extension_steering_rules.v1", "tenant_id": "tenant_lab_001",
         "version": "fuzz", "source_protected_app_map": "admin_console_policy_snapshot",
         "generated_at": "2026-06-12T08:30:00Z", "default_action": "tunnel", "rules": []}
        """.utf8))
        let samples: [[UInt8]] = ["example.com", "[::1]", "172.217.221.84", "*.example.com.", "a..b", "xn--bcher-kva.example",
                                  "\u{30C9}\u{30E1}\u{30A4}\u{30F3}.\u{4F8B}", "[", "]", ".", "", String(repeating: "a.", count: 200)].map { Array($0.utf8) }
        var rng = Seeded(state: 2)
        inputs(seed: 3, from: samples) { bytes in
            let host = String(decoding: bytes, as: UTF8.self)
            _ = normalizeHost(host)
            _ = DsseRuntimeCopyPassthroughEndpoint.normalizeHost(host)
            let ports = [0, 1, 443, 65535, 65536, -1, Int.max, Int.min, rng.below(70000)]
            _ = NetworkExtensionFlowEvaluator.evaluate(rules, host: host, port: ports[rng.below(ports.count)])
        }
    }

    // MARK: - From an Edge, carrying what a remote site chose

    func testHTTPAnswersAnEdgeCarries() {
        let samples: [[UInt8]] = [
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n0\r\nTrailer: v\r\n\r\n",
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 Connection established\r\n\r\n",
            // A chunked body on its own, sizes at the edge of an Int: the size is added to a position.
            "5\r\nhello\r\n0\r\n\r\n", "7fffffffffffffff\r\nab\r\n0\r\n\r\n", "8000000000000000\r\n\r\n",
        ].map { Array($0.utf8) }
        inputs(seed: 4, from: samples) { bytes in
            let raw = Data(bytes)
            _ = try? DsseSingleRequestOverNW.parse(raw)
            _ = try? DsseSingleRequestOverNW.dechunk(raw)
            _ = DsseDNSKeptConnection.parse(raw)
            _ = DsseRuntimeCopyTunnel.handshakeStatusCode(raw)
            // The same bytes as a slice that does not start at zero: Data's indices are its own, and a reader that
            // assumed zero would read the wrong bytes or trap.
            let offset = Data([0x41, 0x42, 0x43] + bytes).dropFirst(3)
            _ = try? DsseSingleRequestOverNW.parse(offset)
            _ = DsseDNSKeptConnection.parse(offset)
            _ = DsseRuntimeCopyTunnel.handshakeStatusCode(offset)
        }
    }

    func testWhatAnEdgeSaysAboutASignIn() {
        let owner = DsseAuthOwner(uid: 501, session: 100001)
        let samples: [[UInt8]] = [
            #"{"request_id":"0123456789abcdef0123456789abcdef","result":"resumed"}"#,
            #"{"message":"monitored","destination":"example.com","service":"Example"}"#,
            "https://auth.example.test/step-up?return_to=https%3A%2F%2Fexample.com%2F&request_id=abc",
            "https://[::1]:8443/",
        ].map { Array($0.utf8) }
        inputs(seed: 5, from: samples) { bytes in
            let payload = Data(bytes)
            _ = DsseAuthHandoff.validatedResult(payload)
            _ = DsseAuthHandoff.validatedWarnPayload(payload, owner: owner)
            let text = String(decoding: bytes, as: UTF8.self)
            _ = DsseAuthHandoff.validatedURL(text, origins: ["https://auth.example.test"])
            _ = DsseAuthHandoff.validatedStartURL(text, origins: ["https://auth.example.test"], observedUptime: 100)
        }
    }
}
