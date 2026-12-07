import AgentIPC
import Darwin
import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Synchronization

public struct FlowTokens: Hashable, Sendable {
    public var processToken: Data
    /// Nil when equal to `processToken`.
    public var appToken: Data?

    public init(processToken: Data, appToken: Data?) {
        self.processToken = processToken
        self.appToken = appToken == processToken ? nil : appToken
    }
}

public struct FlowRequest: Sendable {
    public var id: UUID
    public var tokens: FlowTokens
    public var facts: FlowFacts
    /// The adapter already has the final hostname answer (SNI parsed, or none to be had), so the engine never peeks.
    public var hostnameFinal: Bool

    public init(id: UUID, tokens: FlowTokens, facts: FlowFacts, hostnameFinal: Bool = false) {
        self.id = id
        self.tokens = tokens
        self.facts = facts
        self.hostnameFinal = hostnameFinal
    }
}

public enum EngineVerdict: Equatable, Sendable {
    case allow, drop
    /// The hostname could change the verdict: the adapter peeks the outbound bytes for the SNI and asks again with
    /// `hostnameFinal`. Nothing is recorded for the flow until then.
    case peek
}

public enum NewFlowResult: Equatable, Sendable {
    case decided(EngineVerdict)
    /// The adapter pauses the flow until `resume` is called with its id. `resume` can fire before `newFlow` returns,
    /// so the adapter registers the flow id before calling `newFlow`.
    case pending
}

public final class FilterEngine: Sendable {
    /// A flow waiting on an ask prompt, kept for its record once the prompt settles.
    private struct Waiting {
        let request: FlowRequest
        let origin: FlowOrigin
        let rule: RuleRef
        let auditHits: [RuleRef]
    }

    private struct State {
        var policies = CompiledPolicySet(policies: [])
        var enforced: [Policy] = []
        var revision: UInt64?
        var aggregator = FlowAggregator()
        /// Flows waiting for their tokens to resolve; one resolution runs per key.
        var pending: [FlowTokens: [FlowRequest]] = [:]
        var pendingCount = 0
        var cache = IdentityCache()
        var broker: AskBroker
        /// Bounded by the broker's prompt and flows-per-prompt limits.
        var waiting: [UUID: Waiting] = [:]
        /// Bounded by the number of audit rules.
        var auditCounts: [RuleRef: UInt64] = [:]
    }

    /// Callbacks collected under the lock and run after it is released, so each may call back into the engine.
    private struct Effects {
        var deltas: [FlowDelta] = []
        var decisions: [DecisionEvent] = []
        var closed: [UUID] = []
        var resumes: [(UUID, EngineVerdict)] = []
        var opened: [AskPrompt] = []
    }

    private enum Admission {
        case decided(EngineVerdict)
        case waiting
        case pending(startResolution: Bool)
    }

    private let resolve: @Sendable (FlowTokens) -> FlowOrigin?
    private let resume: @Sendable (UUID, EngineVerdict) -> Void
    private let sendNow: @Sendable (FilterReport) -> Void
    private let prompt: @Sendable (AskPrompt) -> Void
    private let promptClosed: @Sendable (UUID) -> Void
    private let schedule: @Sendable (Duration, @escaping @Sendable () -> Void) -> Void
    private let now: @Sendable () -> Date
    private let clock: @Sendable () -> ContinuousClock.Instant
    private let pendingPerTokenLimit: Int
    private let pendingLimit: Int
    /// `resolve` makes blocking code-signing calls, which would starve the Swift cooperative pool.
    private let resolutionQueue = DispatchQueue(label: "FilterEngine.resolve", qos: .utility, attributes: .concurrent)
    private let state: Mutex<State>

    public init(
        resolve: @escaping @Sendable (FlowTokens) -> FlowOrigin?,
        resume: @escaping @Sendable (UUID, EngineVerdict) -> Void,
        sendNow: @escaping @Sendable (FilterReport) -> Void,
        prompt: @escaping @Sendable (AskPrompt) -> Void,
        promptClosed: @escaping @Sendable (UUID) -> Void,
        schedule: @escaping @Sendable (Duration, @escaping @Sendable () -> Void) -> Void,
        now: @escaping @Sendable () -> Date = Date.init,
        clock: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
        pendingPerTokenLimit: Int = 256,
        pendingLimit: Int = 4096,
        broker: AskBroker = AskBroker()
    ) {
        self.resolve = resolve
        self.resume = resume
        self.sendNow = sendNow
        self.prompt = prompt
        self.promptClosed = promptClosed
        self.schedule = schedule
        self.now = now
        self.clock = clock
        self.pendingPerTokenLimit = pendingPerTokenLimit
        self.pendingLimit = pendingLimit
        state = Mutex(State(broker: broker))
    }

    /// Replaces the policy for flows decided from now on, whatever the revision. Only a change in policy content
    /// forgets the cached answers and closes the open prompts; their flows are decided again under the new policy.
    public func apply(_ snapshot: PolicySnapshot) {
        let compiled = CompiledPolicySet(policies: snapshot.policies)
        let at = now()
        let instant = clock()
        let effects = state.withLock { s -> Effects in
            let changed = s.enforced != snapshot.policies
            s.policies = compiled
            s.enforced = snapshot.policies
            s.revision = snapshot.revision
            var effects = Effects()
            guard changed else { return effects }
            for (promptID, flows) in s.broker.policiesChanged() {
                effects.closed.append(promptID)
                for id in flows {
                    guard let waiting = s.waiting.removeValue(forKey: id) else { continue }
                    let result = Self.decide(
                        waiting.request, origin: waiting.origin, at: at, instant: instant, in: &s, effects: &effects)
                    if case .decided(let verdict) = result { effects.resumes.append((id, verdict)) }
                }
            }
            return effects
        }
        perform(effects, at: at)
    }

    public var appliedRevision: UInt64? { state.withLock { $0.revision } }

    /// Never blocks. A token pair not yet in the identity cache returns `.pending` and resolves in the background.
    /// When the paused flows reach a limit, an uncached flow is decided inline as an unknown process instead.
    /// A TCP flow that raises or joins an ask prompt also returns `.pending`.
    public func newFlow(_ request: FlowRequest) -> NewFlowResult {
        let at = now()
        let instant = clock()
        let (admission, effects) = state.withLock { s -> (Admission, Effects) in
            var effects = Effects()
            if let origin = s.cache.get(request.tokens) {
                let result = Self.decide(request, origin: origin, at: at, instant: instant, in: &s, effects: &effects)
                return (Self.admission(result), effects)
            }
            let waiting = s.pending[request.tokens]?.count ?? 0
            if waiting >= pendingPerTokenLimit || s.pendingCount >= pendingLimit {
                let result = Self.decide(
                    request, origin: Self.unknownOrigin(request.tokens), at: at, instant: instant, in: &s,
                    effects: &effects)
                return (Self.admission(result), effects)
            }
            let isFirst = waiting == 0
            s.pendingCount += 1
            s.pending[request.tokens, default: []].append(request)
            return (.pending(startResolution: isFirst), effects)
        }
        perform(effects, at: at)
        switch admission {
        case .decided(let verdict):
            return .decided(verdict)
        case .waiting:
            return .pending
        case .pending(let startResolution):
            if startResolution {
                let tokens = request.tokens
                resolutionQueue.async { self.complete(tokens, origin: self.resolve(tokens)) }
            }
            return .pending
        }
    }

    /// Prompts not yet answered or timed out, oldest first.
    public func openPrompts() -> [AskPrompt] {
        state.withLock { $0.broker.openPrompts }
    }

    /// Settles every flow waiting on the prompt and remembers the answer. False when the prompt is no longer open.
    public func answer(_ reply: AskReply) -> Bool {
        let at = now()
        let instant = clock()
        let effects = state.withLock { s -> Effects? in
            guard let answered = s.broker.answer(promptID: reply.promptID, reply.answer, now: instant) else {
                return nil
            }
            var effects = Effects()
            effects.closed.append(reply.promptID)
            let kind: DecisionKind = answered.answer == .allow ? .askAllowed : .askBlocked
            for id in answered.flows {
                Self.settle(id, answered.answer, kind: kind, at: at, in: &s, effects: &effects)
            }
            return effects
        }
        guard let effects else { return false }
        perform(effects, at: at)
        return true
    }

    public func statistics(id: UUID, totalIn: UInt64, totalOut: UInt64) {
        let at = now()
        state.withLock { $0.aggregator.statistics(id: id, totalIn: totalIn, totalOut: totalOut, at: at) }
    }

    public func flowClosed(id: UUID, totalIn: UInt64, totalOut: UInt64) {
        let at = now()
        state.withLock { $0.aggregator.flowClosed(id: id, totalIn: totalIn, totalOut: totalOut, at: at) }
    }

    /// Carries deltas and audit counts, never decisions; those go out at once through `sendNow`.
    public func drainReport() -> FilterReport {
        let at = now()
        let (deltas, audits) = state.withLock { s -> ([FlowDelta], [RuleRef: UInt64]) in
            defer { s.auditCounts = [:] }
            return (s.aggregator.drain(), s.auditCounts)
        }
        let auditCounts = audits.map { AuditCount(rule: $0.key, count: $0.value) }
        return FilterReport(at: at, deltas: deltas, decisions: [], auditCounts: auditCounts)
    }

    /// Settles the flows of a prompt nobody answered with each flow's own rule default; nothing is cached.
    private func timeOut(_ promptID: UUID) {
        let at = now()
        let effects = state.withLock { s -> Effects? in
            guard let flows = s.broker.timeOut(promptID: promptID) else { return nil }
            var effects = Effects()
            effects.closed.append(promptID)
            for (id, answer) in flows {
                let kind: DecisionKind = answer == .allow ? .askTimedOutAllowed : .askTimedOutBlocked
                Self.settle(id, answer, kind: kind, at: at, in: &s, effects: &effects)
            }
            return effects
        }
        if let effects { perform(effects, at: at) }
    }

    /// Decides every flow paused on `tokens` against the current policy. A failed resolution is not cached and
    /// decides as an unknown process, which matches no target.
    private func complete(_ tokens: FlowTokens, origin: FlowOrigin?) {
        let at = now()
        let instant = clock()
        let effective = origin ?? Self.unknownOrigin(tokens)
        let effects = state.withLock { s -> Effects in
            if let origin { s.cache.put(tokens, origin) }
            var effects = Effects()
            let waiting = s.pending.removeValue(forKey: tokens) ?? []
            s.pendingCount -= waiting.count
            for request in waiting {
                let result = Self.decide(
                    request, origin: effective, at: at, instant: instant, in: &s, effects: &effects)
                if case .decided(let verdict) = result { effects.resumes.append((request.id, verdict)) }
            }
            return effects
        }
        perform(effects, at: at)
    }

    /// Enforced records first, then closed prompts, resumes and new prompts with their timeouts.
    private func perform(_ effects: Effects, at: Date) {
        if !effects.deltas.isEmpty || !effects.decisions.isEmpty {
            sendNow(FilterReport(at: at, deltas: effects.deltas, decisions: effects.decisions, auditCounts: []))
        }
        for id in effects.closed { promptClosed(id) }
        for (id, verdict) in effects.resumes { resume(id, verdict) }
        for opened in effects.opened {
            prompt(opened)
            let id = opened.id
            schedule(.seconds(opened.timeoutSeconds)) { [weak self] in self?.timeOut(id) }
        }
    }

    private static func admission(_ result: NewFlowResult) -> Admission {
        switch result {
        case .decided(let verdict): .decided(verdict)
        case .pending: .waiting
        }
    }

    /// `.pending` when the flow waits on an ask prompt; `.peek` when the hostname could still change the verdict.
    private static func decide(
        _ request: FlowRequest, origin: FlowOrigin, at: Date, instant: ContinuousClock.Instant, in s: inout State,
        effects: inout Effects
    ) -> NewFlowResult {
        let decision = s.policies.evaluate(origin: origin, flow: request.facts)
        if decision.hostnameMatters && !request.hostnameFinal { return .decided(.peek) }
        let hits = decision.auditHits
        switch decision.verdict {
        case .allow:
            finish(
                request, origin: origin, drop: false, record: nil, auditHits: hits, at: at, in: &s, effects: &effects)
            return .decided(.allow)
        case .block(let rule):
            finish(
                request, origin: origin, drop: true, record: (.blocked, rule), auditHits: hits, at: at, in: &s,
                effects: &effects)
            return .decided(.drop)
        case .ask(let rule, let settings):
            let answer: AskAnswer
            let kind: DecisionKind
            if request.facts.transport == .udp {
                answer = settings.defaultAnswer
                kind = answer == .allow ? .askTimedOutAllowed : .askTimedOutBlocked
            } else {
                let admission = s.broker.admit(
                    flowID: request.id, key: AskKey(origin: origin, facts: request.facts), rule: rule,
                    settings: settings, origin: origin, port: request.facts.port, now: instant, wallNow: at)
                switch admission {
                case .cached(let cached):
                    answer = cached
                    kind = cached == .allow ? .askAllowed : .askBlocked
                case .overLimit(let fallback):
                    answer = fallback
                    kind = fallback == .allow ? .askTimedOutAllowed : .askTimedOutBlocked
                case .opened(let opened):
                    effects.opened.append(opened)
                    s.waiting[request.id] = Waiting(request: request, origin: origin, rule: rule, auditHits: hits)
                    return .pending
                case .joined:
                    s.waiting[request.id] = Waiting(request: request, origin: origin, rule: rule, auditHits: hits)
                    return .pending
                }
            }
            finish(
                request, origin: origin, drop: answer == .block, record: (kind, rule), auditHits: hits, at: at,
                in: &s, effects: &effects)
            return .decided(answer == .allow ? .allow : .drop)
        }
    }

    private static func settle(
        _ id: UUID, _ answer: AskAnswer, kind: DecisionKind, at: Date, in s: inout State, effects: inout Effects
    ) {
        guard let waiting = s.waiting.removeValue(forKey: id) else { return }
        finish(
            waiting.request, origin: waiting.origin, drop: answer == .block, record: (kind, waiting.rule),
            auditHits: waiting.auditHits, at: at, in: &s, effects: &effects)
        effects.resumes.append((id, answer == .allow ? .allow : .drop))
    }

    /// The flow's final verdict: counts its audit hits once, records an allowed or would-block flow in the aggregator,
    /// and gives a dropped flow only a delta for `sendNow`, so it never drains twice and takes no open-flow slot.
    private static func finish(
        _ request: FlowRequest, origin: FlowOrigin, drop: Bool, record: (DecisionKind, RuleRef)?,
        auditHits: [RuleRef], at: Date, in s: inout State, effects: inout Effects
    ) {
        for hit in auditHits {
            let (sum, overflow) = s.auditCounts[hit, default: 0].addingReportingOverflow(1)
            s.auditCounts[hit] = overflow ? .max : sum
        }
        let facts = request.facts
        let endpoint = facts.hostname.flatMap { $0.isEmpty ? nil : $0 } ?? facts.ip.description
        let key = FlowKey(
            origin: origin, endpoint: endpoint, port: facts.port, transport: facts.transport,
            direction: facts.direction)
        if let (kind, rule) = record {
            effects.decisions.append(DecisionEvent(at: at, key: key, kind: kind, rule: rule))
        }
        if drop {
            let stats = FlowStats(
                bytesOut: 0, bytesIn: 0, allowedFlows: 0, blockedFlows: 1, wouldBlockFlows: 0, firstSeen: at,
                lastSeen: at)
            effects.deltas.append(FlowDelta(key: key, stats: stats))
            return
        }
        let flowOutcome: FlowOutcome = auditHits.isEmpty ? .allowed : .wouldBlock
        s.aggregator.flowOpened(id: request.id, key: key, outcome: flowOutcome, at: at)
    }

    /// The uid is the process token's effective uid, `audit_token_t.val[1]`; any other token length gives 0.
    private static func unknownOrigin(_ tokens: FlowTokens) -> FlowOrigin {
        let token = tokens.processToken
        let uid = token.count == MemoryLayout<audit_token_t>.size
            ? token.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: MemoryLayout<UInt32>.size, as: UInt32.self) }
            : 0
        return FlowOrigin(process: .unknown(uid: uid), app: nil)
    }
}
