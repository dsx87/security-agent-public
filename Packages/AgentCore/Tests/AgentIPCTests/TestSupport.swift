import Foundation
import AgentIPC
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing

// Every construction of an AgentIPC value goes through this file, so a signature mismatch is a one-place fix.
// Assumed: public memberwise inits, with properties in the declared order:
// `XPCError(code:message:)`, `PolicySnapshot(revision:policies:)`,
// `FilterHello(appliedRevision:pid:lastStopReason:)`,
// `DaemonStatus(version:snapshotRevision:extensionConnected:extensionAppliedRevision:lastExtensionContact:lastFilterStopReason:)`,
// `LiveRow(key:stats:)`, `LiveUpdate(rows:isFullSnapshot:)` and `Empty()`, and for the M2A messages
// `AuditCount(rule:count:)`, `DecisionEvent(at:key:kind:rule:)`, `FilterReport(at:deltas:decisions:auditCounts:)`,
// `AskPrompt(id:origin:destination:port:rule:timeoutSeconds:defaultAnswer:openedAt:)` and `AskReply(promptID:answer:)`
// (all Codable, Sendable and Equatable).
// `XPCCodec.decode(_:from:)` is `throws(XPCError)`. `DaemonStatus`, `FilterHello`, `LiveUpdate`, `Empty` and
// `XPCResponse` are not assumed to be Equatable, so the tests compare fields.

let allErrorCodes: [XPCError.Code] = [.notAuthorized, .invalidInput, .storageFailed, .unavailable, .internalError]

func ts(_ seconds: Double) -> Date { Date(timeIntervalSince1970: seconds) }

func processIdentity(_ name: String, uid: UInt32 = 501) -> ProcessIdentity {
    var p = ProcessIdentity.unknown(uid: uid)
    p.signingID = "com.test.\(name)"
    p.teamID = "ABCDE12345"
    p.cdhash = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    p.isPlatform = false
    p.path = "/usr/bin/\(name)"
    return p
}

func flowKey(
    _ endpoint: String, port: Int = 443, transport: FlowTransport = .tcp, direction: FlowDirection = .outbound,
    process: ProcessIdentity = processIdentity("curl"), app: ProcessIdentity? = nil
) -> FlowKey {
    FlowKey(
        origin: FlowOrigin(process: process, app: app), endpoint: endpoint, port: port, transport: transport,
        direction: direction)
}

func flowStats(
    out: UInt64 = 0, in bytesIn: UInt64 = 0, allowed: UInt64 = 0, blocked: UInt64 = 0, wouldBlock: UInt64 = 0,
    first: Date = ts(0), last: Date = ts(0)
) -> FlowStats {
    FlowStats(
        bytesOut: out, bytesIn: bytesIn, allowedFlows: allowed, blockedFlows: blocked, wouldBlockFlows: wouldBlock,
        firstSeen: first, lastSeen: last)
}

func status(
    version: String = "1.2.3", revision: UInt64 = 4, connected: Bool = true, applied: UInt64? = 4,
    contact: Date? = ts(1_700_000_000), stopReason: String? = nil
) -> DaemonStatus {
    DaemonStatus(
        version: version, snapshotRevision: revision, extensionConnected: connected, extensionAppliedRevision: applied,
        lastExtensionContact: contact, lastFilterStopReason: stopReason)
}

/// Same as `status(...)`, for call sites where a method named `status` shadows it.
func makeStatus() -> DaemonStatus { status() }

func expectSame(
    _ a: DaemonStatus, _ b: DaemonStatus, _ note: @autoclosure () -> String = "",
    sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(a.version == b.version, "version \(note())", sourceLocation: sourceLocation)
    #expect(a.snapshotRevision == b.snapshotRevision, "snapshotRevision \(note())", sourceLocation: sourceLocation)
    #expect(a.extensionConnected == b.extensionConnected, "extensionConnected \(note())", sourceLocation: sourceLocation)
    #expect(
        a.extensionAppliedRevision == b.extensionAppliedRevision, "extensionAppliedRevision \(note())",
        sourceLocation: sourceLocation)
    #expect(a.lastExtensionContact == b.lastExtensionContact, "lastExtensionContact \(note())", sourceLocation: sourceLocation)
    #expect(a.lastFilterStopReason == b.lastFilterStopReason, "lastFilterStopReason \(note())", sourceLocation: sourceLocation)
}

func expectSame(
    _ a: FilterHello, _ b: FilterHello, _ note: @autoclosure () -> String = "",
    sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(a.appliedRevision == b.appliedRevision, "appliedRevision \(note())", sourceLocation: sourceLocation)
    #expect(a.pid == b.pid, "pid \(note())", sourceLocation: sourceLocation)
    #expect(a.lastStopReason == b.lastStopReason, "lastStopReason \(note())", sourceLocation: sourceLocation)
}

func expectSame(
    _ a: [FlowDelta], _ b: [FlowDelta], _ note: @autoclosure () -> String = "",
    sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(a.count == b.count, "count \(note())", sourceLocation: sourceLocation)
    for (x, y) in zip(a, b) {
        #expect(x.key == y.key, "key \(note())", sourceLocation: sourceLocation)
        #expect(x.stats == y.stats, "stats \(note())", sourceLocation: sourceLocation)
    }
}

let allDecisionKinds: [DecisionKind] = [.blocked, .askAllowed, .askBlocked, .askTimedOutAllowed, .askTimedOutBlocked]

func ruleRef(
    _ n: UInt8 = 1, name: String = "Policy One", rule: String = "r1"
) -> RuleRef {
    RuleRef(policyID: UUID(uuid: (n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)), policyName: name, ruleID: rule)
}

func decisionEvent(
    _ endpoint: String = "a.example", kind: DecisionKind = .blocked, at: Date = ts(1_700_000_000.5),
    rule: RuleRef = ruleRef()
) -> DecisionEvent {
    DecisionEvent(at: at, key: flowKey(endpoint), kind: kind, rule: rule)
}

func filterReport(
    at: Date = ts(1_700_000_000.25), deltas: [FlowDelta] = [], decisions: [DecisionEvent] = [],
    audits: [AuditCount] = []
) -> FilterReport {
    FilterReport(at: at, deltas: deltas, decisions: decisions, auditCounts: audits)
}

let samplePromptID = UUID(uuidString: "0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D")!

func askPrompt(
    id: UUID = samplePromptID, destination: String = "example.com", port: Int = 443, rule: RuleRef = ruleRef(),
    timeoutSeconds: Int = 30, defaultAnswer: AskAnswer = .block, openedAt: Date = ts(1_700_000_000.75),
    process: ProcessIdentity = processIdentity("curl"), app: ProcessIdentity? = nil
) -> AskPrompt {
    AskPrompt(
        id: id, origin: FlowOrigin(process: process, app: app), destination: destination, port: port, rule: rule,
        timeoutSeconds: timeoutSeconds, defaultAnswer: defaultAnswer, openedAt: openedAt)
}

struct UnwrapFailure: Error {}

/// For nesting inside `#require`, which Swift 6.4 rejects as a recursive macro expansion.
func unwrap<T>(_ value: T?) throws -> T {
    guard let value else {
        Issue.record("unexpected nil")
        throw UnwrapFailure()
    }
    return value
}

func okValue<T>(_ response: XPCResponse<T>) -> T? {
    if case .ok(let value) = response { value } else { nil }
}

func failureValue<T>(_ response: XPCResponse<T>) -> XPCError? {
    if case .failure(let error) = response { error } else { nil }
}

/// The error `XPCCodec.decode` throws, or nil when it succeeds.
func decodeFailure<T: Decodable>(_ type: T.Type, _ data: Data) -> XPCError? {
    do {
        _ = try XPCCodec.decode(type, from: data)
        return nil
    } catch {
        return error
    }
}

func decoded<T: Decodable>(_ type: T.Type, _ data: Data, sourceLocation: SourceLocation = #_sourceLocation) -> T? {
    do {
        return try XPCCodec.decode(type, from: data)
    } catch {
        Issue.record("decode failed: \(error)", sourceLocation: sourceLocation)
        return nil
    }
}

func roundTrip<T: Codable>(_ value: T, sourceLocation: SourceLocation = #_sourceLocation) -> T? {
    decoded(T.self, XPCCodec.encode(value), sourceLocation: sourceLocation)
}

func json(_ text: String) -> Data { Data(text.utf8) }

/// Built inline: this target cannot load the PolicyModel fixtures. Valid under the M1 rules
/// (network `block`, file rules `audit: true`).
func policyJSON(
    id: String = "6f1c2e0a-5b3d-4e7a-9c11-2a8b7d4f0e33", name: String = "Slack: no finance docs, no trackers",
    revision: Int = 7
) -> Data {
    json(
        """
        {
          "schema_version": 1,
          "id": "\(id)",
          "name": \(String(decoding: (try? JSONEncoder().encode(name)) ?? Data(), as: UTF8.self)),
          "revision": \(revision),
          "enabled": true,
          "acknowledge_platform": true,
          "target": {
            "match": [
              { "signing_id": "com.tinyspeck.slackmacgap", "team_id": "BQR82RBBHL" },
              { "signing_id": "com.apple.curl", "platform": true },
              { "path": "/opt/tools/unsigned-bin", "cdhash": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678" }
            ]
          },
          "file_rules": [{
            "id": "r1",
            "paths": ["~/Documents/finance/**"],
            "except": ["~/Documents/finance/public/**"],
            "ops": ["read", "write"],
            "action": "block",
            "audit": true
          }],
          "network_rules": [{
            "id": "r2",
            "dest": { "hosts": ["*.tracker.example"], "cidrs": ["10.0.0.0/8"], "ports": [80, 443], "protocol": "tcp" },
            "except": { "hosts": ["ok.tracker.example"] },
            "direction": "outbound",
            "action": "block"
          }]
        }
        """)
}

func makePolicy(
    id: String = "6f1c2e0a-5b3d-4e7a-9c11-2a8b7d4f0e33", name: String = "Slack: no finance docs, no trackers",
    revision: Int = 7
) throws -> Policy {
    try PolicyCodec.decode(policyJSON(id: id, name: name, revision: revision))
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

    mutating func counter() -> UInt64 {
        chance(50) ? pick([0, 1, 2, .max, .max - 1, 1 << 32, 1 << 53, (1 << 53) + 1, 1 << 63]) : next()
    }

    mutating func string() -> String {
        pick([
            "", " ", "a", "curl", "example.com", "Ünïcödé", "日本語のホスト", "emoji 😀🏳️‍🌈", "quote \" back\\slash",
            "line\nbreak\ttab", "nul\u{0}byte", "\u{2028}\u{2029}", "slash/ and </script>", String(repeating: "x", count: 5000),
            "e\u{301}",
        ])
    }

    mutating func date() -> Date {
        // Millisecond steps are not exact in binary, so a lossy date strategy shows up.
        Date(timeIntervalSinceReferenceDate: Double(Int.random(in: -4_000_000_000_000...4_000_000_000_000, using: &self)) / 1000)
    }

    mutating func process() -> ProcessIdentity {
        var p = ProcessIdentity.unknown(uid: UInt32.random(in: 0...UInt32.max, using: &self))
        if chance(60) { p.signingID = string() }
        if chance(60) { p.teamID = string() }
        if chance(40) { p.cdhash = string() }
        p.isPlatform = chance(30)
        p.path = string()
        return p
    }

    mutating func key() -> FlowKey {
        FlowKey(
            origin: FlowOrigin(process: process(), app: chance(50) ? process() : nil), endpoint: string(),
            port: pick([0, 1, 443, 65535, Int.random(in: 0...65535, using: &self)]),
            transport: pick([.tcp, .udp]), direction: pick([.outbound, .inbound]))
    }

    mutating func stats() -> FlowStats {
        FlowStats(
            bytesOut: counter(), bytesIn: counter(), allowedFlows: counter(), blockedFlows: counter(),
            wouldBlockFlows: counter(), firstSeen: date(), lastSeen: date())
    }

    mutating func deltas() -> [FlowDelta] {
        (0..<Int.random(in: 0...6, using: &self)).map { _ in FlowDelta(key: key(), stats: stats()) }
    }

    mutating func ruleRef() -> RuleRef {
        RuleRef(policyID: UUID(), policyName: string(), ruleID: string())
    }

    mutating func decisionEvent() -> DecisionEvent {
        DecisionEvent(at: date(), key: key(), kind: pick(allDecisionKinds), rule: ruleRef())
    }

    mutating func filterReport() -> FilterReport {
        FilterReport(
            at: date(), deltas: deltas(), decisions: (0..<Int.random(in: 0...4, using: &self)).map { _ in decisionEvent() },
            auditCounts: (0..<Int.random(in: 0...4, using: &self)).map { _ in AuditCount(rule: ruleRef(), count: counter()) })
    }

    mutating func askPrompt() -> AskPrompt {
        AskPrompt(
            id: UUID(), origin: FlowOrigin(process: process(), app: chance(50) ? process() : nil), destination: string(),
            port: pick([0, 1, 443, 65535]), rule: ruleRef(), timeoutSeconds: pick([5, 30, 60, Int.max, 0, -1]),
            defaultAnswer: pick([.block, .allow]), openedAt: date())
    }

    mutating func status() -> DaemonStatus {
        DaemonStatus(
            version: string(), snapshotRevision: counter(), extensionConnected: chance(50),
            extensionAppliedRevision: chance(50) ? counter() : nil, lastExtensionContact: chance(50) ? date() : nil,
            lastFilterStopReason: chance(50) ? string() : nil)
    }
}
