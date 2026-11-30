import Foundation
import FlowAggregation
import PolicyEngine
import Testing

// Every construction of a FlowAggregation value goes through this file, so a signature mismatch is a one-place fix.
// Assumed: public memberwise inits `FlowKey(origin:endpoint:port:transport:direction:)`,
// `FlowStats(bytesOut:bytesIn:allowedFlows:blockedFlows:wouldBlockFlows:firstSeen:lastSeen:)` and
// `FlowDelta(key:stats:)`, declared in that order.
//
// Fold contract the tests pin: a key folded by a cap keeps the origin, transport and direction, gets
// endpoint "(other)" and port 0.

let otherEndpoint = "(other)"

func ts(_ seconds: Int) -> Date { Date(timeIntervalSince1970: TimeInterval(seconds)) }

func flowID(_ n: Int) -> UUID {
    let hi = UInt8(truncatingIfNeeded: n >> 8)
    let lo = UInt8(truncatingIfNeeded: n)
    return UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo))
}

func process(_ name: String, path: String? = nil) -> ProcessIdentity {
    var p = ProcessIdentity.unknown(uid: 501)
    p.signingID = "com.test.\(name)"
    p.path = path ?? "/usr/bin/\(name)"
    return p
}

func origin(_ name: String, app: String? = nil) -> FlowOrigin {
    FlowOrigin(process: process(name), app: app.map { process($0) })
}

func key(
    _ endpoint: String, port: Int = 443, transport: FlowTransport = .tcp, direction: FlowDirection = .outbound,
    origin: FlowOrigin = origin("curl")
) -> FlowKey {
    FlowKey(origin: origin, endpoint: endpoint, port: port, transport: transport, direction: direction)
}

func foldedKey(
    of k: FlowKey
) -> FlowKey {
    FlowKey(origin: k.origin, endpoint: otherEndpoint, port: 0, transport: k.transport, direction: k.direction)
}

func stats(
    out: UInt64 = 0, in bytesIn: UInt64 = 0, allowed: UInt64 = 0, blocked: UInt64 = 0, wouldBlock: UInt64 = 0,
    first: Date = ts(0), last: Date = ts(0)
) -> FlowStats {
    FlowStats(
        bytesOut: out, bytesIn: bytesIn, allowedFlows: allowed, blockedFlows: blocked, wouldBlockFlows: wouldBlock,
        firstSeen: first, lastSeen: last)
}

func delta(_ k: FlowKey, _ s: FlowStats) -> FlowDelta { FlowDelta(key: k, stats: s) }

/// Indexes deltas by key and fails when a drain returned the same key twice.
func index(_ deltas: [FlowDelta], sourceLocation: SourceLocation = #_sourceLocation) -> [FlowKey: FlowStats] {
    let dict = Dictionary(deltas.map { ($0.key, $0.stats) }, uniquingKeysWith: { first, _ in first })
    #expect(dict.count == deltas.count, "drain returned more than one delta for a key", sourceLocation: sourceLocation)
    return dict
}

func totalBytes(_ deltas: [FlowDelta]) -> (in: UInt64, out: UInt64) {
    deltas.reduce((0, 0)) { ($0.0 + $1.stats.bytesIn, $0.1 + $1.stats.bytesOut) }
}

func identity(path: String, signingID: String? = nil) -> ProcessIdentity {
    var p = ProcessIdentity.unknown(uid: 501)
    p.path = path
    p.signingID = signingID
    return p
}

struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

extension SeededGenerator {
    mutating func pick<T>(_ items: [T]) -> T { items[Int.random(in: 0..<items.count, using: &self)] }
    mutating func chance(_ percent: Int) -> Bool { Int.random(in: 0..<100, using: &self) < percent }
}
