import AgentIPC
import Darwin
import Foundation
import FlowAggregation
import PolicyEngine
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

    public init(id: UUID, tokens: FlowTokens, facts: FlowFacts) {
        self.id = id
        self.tokens = tokens
        self.facts = facts
    }
}

public enum EngineVerdict: Equatable, Sendable {
    case allow, drop
}

public enum NewFlowResult: Equatable, Sendable {
    case decided(EngineVerdict)
    /// The adapter pauses the flow until `resume` is called with its id. `resume` can fire before `newFlow` returns,
    /// so the adapter registers the flow id before calling `newFlow`.
    case pending
}

public final class FilterEngine: Sendable {
    private struct State {
        var policies = CompiledPolicySet(policies: [])
        var revision: UInt64?
        var aggregator = FlowAggregator()
        /// Flows waiting for their tokens to resolve; one resolution runs per key.
        var pending: [FlowTokens: [FlowRequest]] = [:]
        var pendingCount = 0
        var cache = IdentityCache()
    }

    private enum Admission {
        case decided(EngineVerdict, blocked: FlowDelta?)
        case pending(startResolution: Bool)
    }

    private let resolve: @Sendable (FlowTokens) -> FlowOrigin?
    private let resume: @Sendable (UUID, EngineVerdict) -> Void
    private let sendNow: @Sendable (FilterReport) -> Void
    private let now: @Sendable () -> Date
    private let pendingPerTokenLimit: Int
    private let pendingLimit: Int
    /// `resolve` makes blocking code-signing calls, which would starve the Swift cooperative pool.
    private let resolutionQueue = DispatchQueue(label: "FilterEngine.resolve", qos: .utility, attributes: .concurrent)
    private let state: Mutex<State> = Mutex(State())

    public init(
        resolve: @escaping @Sendable (FlowTokens) -> FlowOrigin?,
        resume: @escaping @Sendable (UUID, EngineVerdict) -> Void,
        sendNow: @escaping @Sendable (FilterReport) -> Void,
        now: @escaping @Sendable () -> Date = Date.init,
        pendingPerTokenLimit: Int = 256,
        pendingLimit: Int = 4096
    ) {
        self.resolve = resolve
        self.resume = resume
        self.sendNow = sendNow
        self.now = now
        self.pendingPerTokenLimit = pendingPerTokenLimit
        self.pendingLimit = pendingLimit
    }

    /// Replaces the policy for flows decided from now on, whatever the revision.
    public func apply(_ snapshot: PolicySnapshot) {
        let compiled = CompiledPolicySet(policies: snapshot.policies)
        state.withLock { s in
            s.policies = compiled
            s.revision = snapshot.revision
        }
    }

    public var appliedRevision: UInt64? { state.withLock { $0.revision } }

    /// Never blocks. A token pair not yet in the identity cache returns `.pending` and resolves in the background.
    /// When the paused flows reach a limit, an uncached flow is decided inline as an unknown process instead.
    public func newFlow(_ request: FlowRequest) -> NewFlowResult {
        let at = now()
        let admission = state.withLock { s -> Admission in
            if let origin = s.cache.get(request.tokens) {
                let (verdict, blocked) = Self.decide(request, origin: origin, at: at, in: &s)
                return .decided(verdict, blocked: blocked)
            }
            let waiting = s.pending[request.tokens]?.count ?? 0
            if waiting >= pendingPerTokenLimit || s.pendingCount >= pendingLimit {
                let (verdict, blocked) = Self.decide(request, origin: Self.unknownOrigin(request.tokens), at: at, in: &s)
                return .decided(verdict, blocked: blocked)
            }
            let isFirst = waiting == 0
            s.pendingCount += 1
            s.pending[request.tokens, default: []].append(request)
            return .pending(startResolution: isFirst)
        }
        switch admission {
        case .decided(let verdict, let blocked):
            if let blocked { sendNow(FilterReport(at: at, deltas: [blocked], decisions: [], auditCounts: [])) }
            return .decided(verdict)
        case .pending(let startResolution):
            if startResolution {
                let tokens = request.tokens
                resolutionQueue.async { self.complete(tokens, origin: self.resolve(tokens)) }
            }
            return .pending
        }
    }

    public func statistics(id: UUID, totalIn: UInt64, totalOut: UInt64) {
        let at = now()
        state.withLock { $0.aggregator.statistics(id: id, totalIn: totalIn, totalOut: totalOut, at: at) }
    }

    public func flowClosed(id: UUID, totalIn: UInt64, totalOut: UInt64) {
        let at = now()
        state.withLock { $0.aggregator.flowClosed(id: id, totalIn: totalIn, totalOut: totalOut, at: at) }
    }

    /// Carries no decisions; those go out at once through `sendNow`.
    public func drainReport() -> FilterReport {
        let at = now()
        let deltas = state.withLock { $0.aggregator.drain() }
        return FilterReport(at: at, deltas: deltas, decisions: [], auditCounts: [])
    }

    /// Decides every flow paused on `tokens` against the current policy. A failed resolution is not cached and
    /// decides as an unknown process, which matches no target.
    private func complete(_ tokens: FlowTokens, origin: FlowOrigin?) {
        let at = now()
        let effective = origin ?? Self.unknownOrigin(tokens)
        let (verdicts, blocked) = state.withLock { s -> ([(UUID, EngineVerdict)], [FlowDelta]) in
            if let origin { s.cache.put(tokens, origin) }
            var verdicts: [(UUID, EngineVerdict)] = []
            var blocked: [FlowDelta] = []
            let waiting = s.pending.removeValue(forKey: tokens) ?? []
            s.pendingCount -= waiting.count
            for request in waiting {
                let (verdict, delta) = Self.decide(request, origin: effective, at: at, in: &s)
                verdicts.append((request.id, verdict))
                if let delta { blocked.append(delta) }
            }
            return (verdicts, blocked)
        }
        if !blocked.isEmpty { sendNow(FilterReport(at: at, deltas: blocked, decisions: [], auditCounts: [])) }
        for (id, verdict) in verdicts { resume(id, verdict) }
    }

    /// Records an allowed or would-block flow in the aggregator; a dropped flow only yields its delta for
    /// `sendNow`, so it never drains twice and takes no open-flow slot.
    private static func decide(
        _ request: FlowRequest, origin: FlowOrigin, at: Date, in s: inout State
    ) -> (EngineVerdict, FlowDelta?) {
        let decision = s.policies.evaluate(origin: origin, flow: request.facts)
        let verdict: EngineVerdict = switch decision.verdict {
        case .allow: .allow
        case .block: .drop
        case .ask(_, let settings): settings.defaultAnswer == .block ? .drop : .allow
        }
        let facts = request.facts
        let endpoint = facts.hostname.flatMap { $0.isEmpty ? nil : $0 } ?? facts.ip.description
        let key = FlowKey(
            origin: origin, endpoint: endpoint, port: facts.port, transport: facts.transport,
            direction: facts.direction)
        if verdict == .drop {
            let stats = FlowStats(
                bytesOut: 0, bytesIn: 0, allowedFlows: 0, blockedFlows: 1, wouldBlockFlows: 0, firstSeen: at,
                lastSeen: at)
            return (.drop, FlowDelta(key: key, stats: stats))
        }
        let outcome: FlowOutcome = decision.auditHits.isEmpty ? .allowed : .wouldBlock
        s.aggregator.flowOpened(id: request.id, key: key, outcome: outcome, at: at)
        return (.allow, nil)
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
