import AgentIPC
import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Synchronization
import Testing
import FilterCore

// Assumed public FilterCore shapes (the brief lists them without labels): FlowTokens(processToken:appToken:),
// FlowRequest(id:tokens:facts:), ReportBuffer(capacity:deltaLimit:deltaTotalLimit:decisionLimit:), IdentityCache(limit:), AppBundle.outermost (now in PolicyEngine), and
// FilterEngine(resolve:resume:sendNow:prompt:promptClosed:schedule:now:clock:pendingPerTokenLimit:pendingLimit:broker:),
// FlowRequest(id:tokens:facts:hostnameFinal:), EngineVerdict.peek, FilterEngine.openPrompts() and
// FilterEngine.answer(_:) -> Bool, with `FilterReport(at:deltas:decisions:auditCounts:)`.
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

/// A monotonic clock the test moves by hand.
final class ManualClock: Sendable {
    private let current: Mutex<ContinuousClock.Instant>
    init(_ start: ContinuousClock.Instant = .now) { current = Mutex(start) }
    var now: ContinuousClock.Instant { current.withLock { $0 } }
    func advance(by duration: Duration) { current.withLock { $0 = $0.advanced(by: duration) } }
    func advance(toAtLeast instant: ContinuousClock.Instant) { current.withLock { $0 = max($0, instant) } }
}

/// The engine's `schedule` hook: stores every timer and runs it only when the test fires it. Firing moves the manual
/// clock to the timer's due time, like a real timer. A timer can be fired again to model a stale timer.
final class ScheduleFake: Sendable {
    private struct Timer: Sendable {
        let delay: Duration
        let dueAt: ContinuousClock.Instant
        let action: @Sendable () -> Void
    }

    private struct State {
        var timers: [Timer] = []
        var fired: Set<Int> = []
        var immediate = false
    }

    private let state = Mutex(State())
    private let clock: ManualClock
    private let onSchedule: @Sendable () -> Void
    /// One entry per `schedule` call: the requested delay.
    let scheduled = EventLog<Duration>()

    init(clock: ManualClock, onSchedule: @escaping @Sendable () -> Void = {}) {
        self.clock = clock
        self.onSchedule = onSchedule
    }

    var count: Int { state.withLock { $0.timers.count } }
    var delays: [Duration] { scheduled.events }
    var unfiredCount: Int { state.withLock { $0.timers.count - $0.fired.count } }

    /// While on, every timer fires inside the `schedule` call itself.
    func fireImmediately(_ on: Bool = true) { state.withLock { $0.immediate = on } }

    func schedule(_ delay: Duration, _ action: @escaping @Sendable () -> Void) {
        let start = clock.now
        let (index, immediate) = state.withLock { s -> (Int, Bool) in
            s.timers.append(Timer(delay: delay, dueAt: start.advanced(by: delay), action: action))
            return (s.timers.count - 1, s.immediate)
        }
        scheduled.record(delay)
        onSchedule()
        if immediate { fire(index) }
    }

    /// Runs timer `index` outside this fake's lock; may be called any number of times.
    func fire(_ index: Int) {
        let timer = state.withLock { s -> Timer? in
            guard s.timers.indices.contains(index) else { return nil }
            s.fired.insert(index)
            return s.timers[index]
        }
        guard let timer else { return }
        clock.advance(toAtLeast: timer.dueAt)
        timer.action()
    }

    /// Fires the oldest timer nobody has fired yet; false when there is none.
    @discardableResult
    func fireNext() -> Bool {
        let next = state.withLock { s in s.timers.indices.first { !s.fired.contains($0) } }
        guard let next else { return false }
        fire(next)
        return true
    }
}

private final class PromptHook: Sendable {
    private let hook = Mutex<(@Sendable (AskPrompt) -> Void)?>(nil)
    func set(_ new: (@Sendable (AskPrompt) -> Void)?) { hook.withLock { $0 = new } }
    func call(_ prompt: AskPrompt) { hook.withLock { $0 }?(prompt) }
}

/// An engine wired to recording fakes.
final class EngineRig: Sendable {
    let engine: FilterEngine
    let resolver: FakeResolver
    /// Wall-clock time for records and display.
    let clock: TestClock
    /// Monotonic time for timeouts and the decision cache.
    let monotonic: ManualClock
    let schedule: ScheduleFake
    let resumes = EventLog<Resume>()
    /// The deltas of every report sent at once, one batch per call.
    let blocks = EventLog<[FlowDelta]>()
    /// Every report sent at once, whole.
    let reports = EventLog<FilterReport>()
    let prompts = EventLog<AskPrompt>()
    let closedPrompts = EventLog<UUID>()
    /// One entry per resume and per scheduled timer, so a waiter can sleep until either happens.
    let activity = EventLog<Void>()
    private let promptHook = PromptHook()

    init(
        resolver: FakeResolver, clock: TestClock = TestClock(), monotonic: ManualClock = ManualClock(),
        pendingPerTokenLimit: Int = 256, pendingLimit: Int = 4096, broker: AskBroker = AskBroker()
    ) {
        let resumes = resumes
        let blocks = blocks
        let reports = reports
        let prompts = prompts
        let closedPrompts = closedPrompts
        let activity = activity
        let promptHook = promptHook
        let schedule = ScheduleFake(clock: monotonic, onSchedule: { activity.record(()) })
        self.resolver = resolver
        self.clock = clock
        self.monotonic = monotonic
        self.schedule = schedule
        let onResume: @Sendable (UUID, EngineVerdict) -> Void = { id, verdict in
            resumes.record(Resume(id: id, verdict: verdict))
            activity.record(())
        }
        let onSend: @Sendable (FilterReport) -> Void = { report in
            blocks.record(report.deltas)
            reports.record(report)
        }
        let onPrompt: @Sendable (AskPrompt) -> Void = { prompt in
            prompts.record(prompt)
            promptHook.call(prompt)
        }
        let onClosed: @Sendable (UUID) -> Void = { closedPrompts.record($0) }
        let onSchedule: @Sendable (Duration, @escaping @Sendable () -> Void) -> Void = { delay, action in
            schedule.schedule(delay, action)
        }
        let wallNow: @Sendable () -> Date = { clock.now }
        let monotonicNow: @Sendable () -> ContinuousClock.Instant = { monotonic.now }
        engine = FilterEngine(
            resolve: { resolver.resolve($0) }, resume: onResume, sendNow: onSend, prompt: onPrompt,
            promptClosed: onClosed, schedule: onSchedule, now: wallNow, clock: monotonicNow,
            pendingPerTokenLimit: pendingPerTokenLimit, pendingLimit: pendingLimit, broker: broker)
    }

    convenience init(
        origin: FlowOrigin? = Fixtures.chromeOrigin, gate: Gate? = nil, pendingPerTokenLimit: Int = 256,
        pendingLimit: Int = 4096, broker: AskBroker = AskBroker()
    ) {
        self.init(
            resolver: FakeResolver(origin: origin, gate: gate), pendingPerTokenLimit: pendingPerTokenLimit,
            pendingLimit: pendingLimit, broker: broker)
    }

    func apply(_ policies: [Policy], revision: UInt64 = 1) {
        engine.apply(PolicySnapshot(revision: revision, policies: policies))
    }

    /// Runs `hook` on every prompt, inside the engine's `prompt` callback.
    func onPrompt(_ hook: @escaping @Sendable (AskPrompt) -> Void) { promptHook.set(hook) }

    /// Sends a flow without waiting. `hostnameFinal` defaults to true so host rules keep their M1 meaning; pass false
    /// to let the engine answer `.peek`.
    @discardableResult
    func send(
        _ tokens: FlowTokens = Fixtures.tokens(1), facts: FlowFacts? = nil, id: UUID = UUID(), hostnameFinal: Bool = true
    ) throws -> NewFlowResult {
        engine.newFlow(FlowRequest(id: id, tokens: tokens, facts: try facts ?? Fixtures.facts(), hostnameFinal: hostnameFinal))
    }

    /// Sends a flow and returns its verdict, waiting for the resume callback when the engine pauses it. Never use it
    /// for a flow that waits on a prompt; see `settleAsk`.
    @discardableResult
    func settle(
        _ tokens: FlowTokens = Fixtures.tokens(1), facts: FlowFacts? = nil, id: UUID = UUID(),
        hostnameFinal: Bool = true, sourceLocation: SourceLocation = #_sourceLocation
    ) async throws -> EngineVerdict {
        switch try send(tokens, facts: facts, id: id, hostnameFinal: hostnameFinal) {
        case .decided(let verdict):
            return verdict
        case .pending:
            let arrived = await resumes.wait { $0.contains { $0.id == id } }
            try #require(arrived, "no resume for a pending flow", sourceLocation: sourceLocation)
            return try #require(resumes.events.first { $0.id == id }, sourceLocation: sourceLocation).verdict
        }
    }

    /// Like `settle`, but a flow that waits on an ask prompt is settled by firing the oldest unfired timer, so the
    /// ask resolves to its rule's default. Timers of other waiting flows can fire too.
    @discardableResult
    func settleAsk(
        _ tokens: FlowTokens = Fixtures.tokens(1), facts: FlowFacts? = nil, id: UUID = UUID(),
        hostnameFinal: Bool = true, sourceLocation: SourceLocation = #_sourceLocation
    ) async throws -> EngineVerdict {
        if case .decided(let verdict) = try send(tokens, facts: facts, id: id, hostnameFinal: hostnameFinal) {
            return verdict
        }
        while true {
            let seen = activity.events.count
            if let resume = resumes.events.first(where: { $0.id == id }) { return resume.verdict }
            if schedule.fireNext() { continue }
            let progressed = await activity.wait { $0.count > seen }
            try #require(progressed, "the flow neither resumed nor scheduled a timeout", sourceLocation: sourceLocation)
        }
    }

    /// Caches the identity of `tokens` so later flows with them are decided inline. Call it before applying the
    /// policy under test; it applies an empty policy and leaves nothing in the next drain.
    func warmIdentity(_ tokens: FlowTokens = Fixtures.tokens(1)) async throws {
        apply([], revision: 0)
        try await settle(tokens)
        _ = engine.drainReport()
    }

    /// Waits until `count` prompts have been delivered and as many timeouts scheduled, and returns all prompts. Firing
    /// a timer that is not registered yet is a silent no-op, so tests wait here before they fire.
    @discardableResult
    func waitForPrompts(_ count: Int, sourceLocation: SourceLocation = #_sourceLocation) async throws -> [AskPrompt] {
        let arrived = await prompts.waitForCount(count)
        try #require(arrived, "expected \(count) prompts, got \(prompts.events.count)", sourceLocation: sourceLocation)
        let scheduled = await schedule.scheduled.waitForCount(count)
        try #require(scheduled, "expected \(count) timeouts, got \(schedule.count)", sourceLocation: sourceLocation)
        return prompts.events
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
    /// Every decision record sent so far, oldest first.
    var decisions: [DecisionEvent] { reports.events.flatMap(\.decisions) }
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
        action: String = "block", askDefault: String? = nil, audit: Bool = false, askTimeout: Int = 30
    ) -> String {
        var dest = [
            #""hosts":[\#(hosts.map(quoted).joined(separator: ","))]"#,
            #""cidrs":[\#(cidrs.map(quoted).joined(separator: ","))]"#,
            #""ports":[\#(ports.map(String.init).joined(separator: ","))]"#,
        ]
        if let proto { dest.append(#""protocol":\#(quoted(proto))"#) }
        var fields = [#""id":\#(quoted(id))"#, #""dest":{\#(dest.joined(separator: ","))}"#, #""action":\#(quoted(action))"#]
        if let askDefault {
            fields.append(#""ask":{"timeout_s":\#(askTimeout),"default":\#(quoted(askDefault))}"#)
        }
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

    static func ref(_ policy: Policy, _ ruleID: String) -> RuleRef {
        RuleRef(policyID: policy.id, policyName: policy.name, ruleID: ruleID)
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

/// Sum of the audit counts per rule; the order and the split into entries are the engine's business.
func auditTotals(_ report: FilterReport) -> [RuleRef: UInt64] {
    report.auditCounts.reduce(into: [:]) { sums, entry in
        let (next, overflow) = sums[entry.rule, default: 0].addingReportingOverflow(entry.count)
        sums[entry.rule] = overflow ? .max : next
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
