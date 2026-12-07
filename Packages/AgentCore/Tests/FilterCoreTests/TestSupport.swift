import AgentIPC
import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Synchronization
import Testing
import FilterCore

// Assumed public FilterCore shapes (the brief lists them without labels): FlowTokens(processToken:appToken:),
// FlowRequest(id:tokens:facts:), ReportBuffer(capacity:deltaLimit:deltaTotalLimit:decisionLimit:), IdentityCache(limit:), AppBundle.outermost, and
// FilterEngine(resolve:resume:sendNow:now:pendingPerTokenLimit:pendingLimit:), with `FilterReport(at:deltas:decisions:auditCounts:)`.
// IdentityCacheTests and AppBundleTests still use `@testable` for the initialiser and static members the brief does
// not spell out as public.

// MARK: - Waiting without sleeping

private enum WaitOutcome { case satisfied, registered(UInt64) }

/// Collects events from callbacks that fire on other threads. `wait` suspends until a condition holds or the timeout
/// passes; it never sleeps and never hangs.
final class EventLog<Event: Sendable>: Sendable {
    private struct Waiter {
        let isSatisfied: @Sendable ([Event]) -> Bool
        let continuation: CheckedContinuation<Bool, Never>
    }

    private struct State {
        var events: [Event] = []
        var waiters: [UInt64: Waiter] = [:]
        var nextID: UInt64 = 0
    }

    private let state = Mutex(State())

    var events: [Event] { state.withLock { $0.events } }

    func record(_ event: Event) {
        let ready = state.withLock { s -> [CheckedContinuation<Bool, Never>] in
            s.events.append(event)
            var ready: [CheckedContinuation<Bool, Never>] = []
            for (id, waiter) in s.waiters where waiter.isSatisfied(s.events) {
                ready.append(waiter.continuation)
                s.waiters[id] = nil
            }
            return ready
        }
        for continuation in ready { continuation.resume(returning: true) }
    }

    /// True when the condition held before the timeout.
    func wait(timeout: TimeInterval = 10, until isSatisfied: @escaping @Sendable ([Event]) -> Bool) async -> Bool {
        await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let outcome = state.withLock { s -> WaitOutcome in
                if isSatisfied(s.events) { return .satisfied }
                let id = s.nextID
                s.nextID += 1
                s.waiters[id] = Waiter(isSatisfied: isSatisfied, continuation: continuation)
                return .registered(id)
            }
            switch outcome {
            case .satisfied:
                continuation.resume(returning: true)
            case .registered(let id):
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [self] in
                    state.withLock { $0.waiters.removeValue(forKey: id) }?.continuation.resume(returning: false)
                }
            }
        }
    }

    func waitForCount(_ count: Int, timeout: TimeInterval = 10) async -> Bool {
        await wait(timeout: timeout) { $0.count >= count }
    }
}

/// Blocks callers until `open()`. Waiters give up after `timeout`, so a failing test cannot hang the run.
final class Gate: Sendable {
    private let group = DispatchGroup()
    private let isOpen = Mutex(false)

    init() { group.enter() }

    func open() {
        let shouldLeave = isOpen.withLock { open -> Bool in
            defer { open = true }
            return !open
        }
        if shouldLeave { group.leave() }
    }

    func wait(timeout: TimeInterval = 30) { _ = group.wait(timeout: .now() + timeout) }
}

// MARK: - Fakes

struct Resume: Equatable, Sendable {
    let id: UUID
    let verdict: EngineVerdict
}

final class TestClock: Sendable {
    private let current: Mutex<Date>
    init(_ date: Date = Date(timeIntervalSince1970: 1_700_000_000)) { current = Mutex(date) }
    var now: Date { current.withLock { $0 } }
    func set(_ date: Date) { current.withLock { $0 = date } }
}

/// Counts resolutions per token value, can hold every resolution behind a gate, and can answer per token.
final class FakeResolver: Sendable {
    private struct State {
        var overrides: [FlowTokens: FlowOrigin?] = [:]
        var fallback: FlowOrigin?
    }

    private let state: Mutex<State>
    private let gate: Gate?
    /// One entry per `resolve` call, recorded before the gate is awaited.
    let calls = EventLog<FlowTokens>()

    init(origin: FlowOrigin?, gate: Gate? = nil) {
        state = Mutex(State(fallback: origin))
        self.gate = gate
    }

    func set(_ tokens: FlowTokens, _ origin: FlowOrigin?) { state.withLock { $0.overrides[tokens] = .some(origin) } }
    func setFallback(_ origin: FlowOrigin?) { state.withLock { $0.fallback = origin } }

    func resolve(_ tokens: FlowTokens) -> FlowOrigin? {
        calls.record(tokens)
        gate?.wait()
        return state.withLock { $0.overrides[tokens] ?? $0.fallback }
    }

    var callCount: Int { calls.events.count }
    func callCount(for tokens: FlowTokens) -> Int { calls.events.filter { $0 == tokens }.count }
}

/// An engine wired to recording fakes.
final class EngineRig: Sendable {
    let engine: FilterEngine
    let resolver: FakeResolver
    let clock: TestClock
    let resumes = EventLog<Resume>()
    /// The deltas of every report sent at once, one batch per call.
    let blocks = EventLog<[FlowDelta]>()
    /// Every report sent at once, whole.
    let reports = EventLog<FilterReport>()

    init(
        resolver: FakeResolver, clock: TestClock = TestClock(), pendingPerTokenLimit: Int = 256,
        pendingLimit: Int = 4096
    ) {
        let resumes = resumes
        let blocks = blocks
        let reports = reports
        self.resolver = resolver
        self.clock = clock
        engine = FilterEngine(
            resolve: { resolver.resolve($0) },
            resume: { resumes.record(Resume(id: $0, verdict: $1)) },
            sendNow: { report in
                blocks.record(report.deltas)
                reports.record(report)
            },
            now: { clock.now }, pendingPerTokenLimit: pendingPerTokenLimit, pendingLimit: pendingLimit)
    }

    convenience init(
        origin: FlowOrigin? = Fixtures.chromeOrigin, gate: Gate? = nil, pendingPerTokenLimit: Int = 256,
        pendingLimit: Int = 4096
    ) {
        self.init(
            resolver: FakeResolver(origin: origin, gate: gate), pendingPerTokenLimit: pendingPerTokenLimit,
            pendingLimit: pendingLimit)
    }

    func apply(_ policies: [Policy], revision: UInt64 = 1) {
        engine.apply(PolicySnapshot(revision: revision, policies: policies))
    }

    /// Sends a flow and returns its verdict, waiting for the resume callback when the engine pauses it.
    @discardableResult
    func settle(
        _ tokens: FlowTokens = Fixtures.tokens(1), facts: FlowFacts? = nil, id: UUID = UUID(),
        sourceLocation: SourceLocation = #_sourceLocation
    ) async throws -> EngineVerdict {
        let request = FlowRequest(id: id, tokens: tokens, facts: try facts ?? Fixtures.facts())
        switch engine.newFlow(request) {
        case .decided(let verdict):
            return verdict
        case .pending:
            let arrived = await resumes.wait { $0.contains { $0.id == id } }
            try #require(arrived, "no resume for a pending flow", sourceLocation: sourceLocation)
            return try #require(resumes.events.first { $0.id == id }, sourceLocation: sourceLocation).verdict
        }
    }

    /// Barrier: a flow with a fresh token is paused and resumed after everything recorded so far, so the logs can be
    /// asserted in full. Returns the sentinel's id so the caller can leave it out of its checks.
    @discardableResult
    func barrier(sourceLocation: SourceLocation = #_sourceLocation) async throws -> UUID {
        let id = UUID()
        let tokens = FlowTokens(processToken: Data("barrier-\(id)".utf8), appToken: nil)
        resolver.set(tokens, FlowOrigin(process: Fixtures.identity(signingID: Self.barrierSigningID), app: nil))
        try await settle(tokens, id: id, sourceLocation: sourceLocation)
        return id
    }

    func resumed(except ignored: Set<UUID> = []) -> [Resume] { resumes.events.filter { !ignored.contains($0.id) } }
    var blockedDeltas: [FlowDelta] { blocks.events.flatMap { $0 } }
}

// MARK: - Fixtures

enum Fixtures {
    static let chromeMatch = #"{"signing_id":"com.google.Chrome","team_id":"EQHXZ8M8AV"}"#
    static let chromePath = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

    static func identity(
        signingID: String? = nil, teamID: String? = nil, path: String = "", uid: UInt32 = 501
    ) -> ProcessIdentity {
        var p = ProcessIdentity.unknown(uid: uid)
        p.signingID = signingID
        p.teamID = teamID
        p.path = path
        return p
    }

    static var chrome: ProcessIdentity {
        identity(signingID: "com.google.Chrome", teamID: "EQHXZ8M8AV", path: chromePath)
    }

    static var chromeHelper: ProcessIdentity {
        identity(
            signingID: "com.google.Chrome.helper", teamID: "EQHXZ8M8AV",
            path: "/Applications/Google Chrome.app/Contents/Frameworks/Helper")
    }

    static var chromeOrigin: FlowOrigin { FlowOrigin(process: chrome, app: nil) }

    static func tokens(_ n: UInt8, app: UInt8? = nil) -> FlowTokens {
        FlowTokens(processToken: Data([n]), appToken: app.map { Data([$0]) })
    }

    static func facts(
        host: String? = "example.com", ip: String = "93.184.215.14", port: Int = 443,
        transport: FlowTransport = .tcp, direction: FlowDirection = .outbound
    ) throws -> FlowFacts {
        FlowFacts(
            hostname: host, ip: try #require(IPAddress(ip), "unparseable IP \(ip)"), port: port, transport: transport,
            direction: direction)
    }

    static func key(
        _ origin: FlowOrigin = chromeOrigin, endpoint: String = "example.com", port: Int = 443,
        transport: FlowTransport = .tcp, direction: FlowDirection = .outbound
    ) -> FlowKey {
        FlowKey(origin: origin, endpoint: endpoint, port: port, transport: transport, direction: direction)
    }

    static func quoted(_ s: String) -> String {
        (try? JSONEncoder().encode(s)).flatMap { String(data: $0, encoding: .utf8) } ?? "\"\""
    }

    static func rule(
        id: String, hosts: [String] = [], cidrs: [String] = [], ports: [Int] = [], proto: String? = nil,
        action: String = "block", askDefault: String? = nil, audit: Bool = false
    ) -> String {
        var dest = [
            #""hosts":[\#(hosts.map(quoted).joined(separator: ","))]"#,
            #""cidrs":[\#(cidrs.map(quoted).joined(separator: ","))]"#,
            #""ports":[\#(ports.map(String.init).joined(separator: ","))]"#,
        ]
        if let proto { dest.append(#""protocol":\#(quoted(proto))"#) }
        var fields = [#""id":\#(quoted(id))"#, #""dest":{\#(dest.joined(separator: ","))}"#, #""action":\#(quoted(action))"#]
        if let askDefault { fields.append(#""ask":{"timeout_s":30,"default":\#(quoted(askDefault))}"#) }
        fields.append(#""audit":\#(audit)"#)
        return "{" + fields.joined(separator: ",") + "}"
    }

    static func policyData(
        n: UInt8 = 1, name: String = "Alpha", match: String = chromeMatch, rules: [String]
    ) -> Data {
        let id = String(format: "%02x000000-0000-4000-8000-000000000000", n)
        let fields = [
            #""schema_version":1"#, #""id":\#(quoted(id))"#, #""name":\#(quoted(name))"#, #""enabled":true"#,
            #""acknowledge_platform":false"#, #""target":{"match":[\#(match)]}"#, #""file_rules":[]"#,
            #""network_rules":[\#(rules.joined(separator: ","))]"#,
        ]
        return Data(("{" + fields.joined(separator: ",") + "}").utf8)
    }

    static func policy(
        n: UInt8 = 1, name: String = "Alpha", match: String = chromeMatch, rules: [String]
    ) throws -> Policy {
        try PolicyCodec.decode(policyData(n: n, name: name, match: match, rules: rules))
    }

    /// Blocks every flow of the Chrome process.
    static func blockAll() throws -> Policy { try policy(rules: [rule(id: "block-all", hosts: ["*"])]) }

    /// 32 bytes laid out as an `audit_token_t` (eight native-endian `UInt32`s), each slot given its own value.
    static func auditToken(_ values: [UInt32]) -> Data {
        values.withUnsafeBytes { Data($0) }
    }

    /// Slot i holds 1000 + i, so the effective uid (slot 1) is 1001.
    static let distinctAuditToken = auditToken((0..<8).map { UInt32(1000 + $0) })
}

/// Saturating sum of one counter over every delta, so the helper itself cannot trap.
func total(_ deltas: [FlowDelta], _ field: KeyPath<FlowStats, UInt64>) -> UInt64 {
    deltas.reduce(0) { sum, delta in
        let (next, overflow) = sum.addingReportingOverflow(delta.stats[keyPath: field])
        return overflow ? .max : next
    }
}

extension EngineRig {
    static let barrierSigningID = "com.test.barrier"

    /// Pending deltas without the ones the barrier flows added.
    func drain() -> [FlowDelta] {
        engine.drainReport().deltas.filter { $0.key.origin.process.signingID != Self.barrierSigningID }
    }
}

// MARK: - Files

struct TempDir {
    let url: URL

    init() throws {
        url = FileManager.default.temporaryDirectory
            .appendingPathComponent("FilterCoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    }

    func sub(_ name: String) -> URL { url.appendingPathComponent(name) }

    func remove() {
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
        try? FileManager.default.removeItem(at: url)
    }
}

func fileMode(_ url: URL) -> Int? {
    guard let attributes = try? FileManager.default.attributesOfItem(atPath: url.path),
          let number = attributes[.posixPermissions] as? NSNumber
    else { return nil }
    return number.intValue & 0o777
}

func entryNames(_ url: URL) -> [String] {
    ((try? FileManager.default.contentsOfDirectory(atPath: url.path)) ?? []).sorted()
}

// MARK: - Seeded randomness

/// SplitMix64: fully deterministic, so a failing seed replays exactly.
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
