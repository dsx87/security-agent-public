import AgentIPC
import Foundation
import PolicyEngine
import PolicyModel

/// What one answer settles: the responsible app (else the process), the destination host (IP when the host is unknown)
/// and the flow's process uid, which prompts are routed by; the app identity's uid can differ from it.
public struct AskKey: Hashable, Sendable {
    public var app: ProcessIdentity
    public var uid: UInt32
    public var destination: String
}

extension AskKey {
    public init(origin: FlowOrigin, facts: FlowFacts) {
        var host = facts.hostname?.lowercased() ?? ""
        if host.hasSuffix(".") { host.removeLast() }
        app = origin.app ?? origin.process
        uid = origin.process.uid
        destination = host.isEmpty ? facts.ip.description : host
    }
}

/// Open ask prompts, the flows waiting on them and the cache of user answers. A cached answer wins over every limit;
/// a flow joining an open prompt is only refused when that prompt already holds `flowsPerPromptLimit` flows.
public struct AskBroker: Sendable {
    public enum Admission: Equatable, Sendable {
        case cached(AskAnswer)
        case joined(promptID: UUID)
        case opened(AskPrompt)
        case overLimit(AskAnswer)
    }

    private struct Pending: Sendable {
        var prompt: AskPrompt
        var key: AskKey
        var flows: [(id: UUID, defaultAnswer: AskAnswer)]
        var flowIDs: Set<UUID>
    }

    private let promptLimit: Int
    private let perAppPromptLimit: Int
    private let flowsPerPromptLimit: Int
    private let cacheLimit: Int
    private let cacheLifetime: Duration

    private var pending: [UUID: Pending] = [:]
    private var openOrder: [UUID] = []
    private var promptByKey: [AskKey: UUID] = [:]

    private var cache: [AskKey: (answer: AskAnswer, expires: ContinuousClock.Instant, sequence: UInt64)] = [:]
    /// Answer order by sequence; `oldestSequence` only moves forward, so eviction is amortised O(1).
    private var cacheOrder: [UInt64: AskKey] = [:]
    private var nextSequence: UInt64 = 0
    private var oldestSequence: UInt64 = 0

    public init(
        promptLimit: Int = 32, perAppPromptLimit: Int = 8, flowsPerPromptLimit: Int = 256, cacheLimit: Int = 1024,
        cacheLifetime: Duration = .seconds(600)
    ) {
        self.promptLimit = promptLimit
        self.perAppPromptLimit = perAppPromptLimit
        self.flowsPerPromptLimit = flowsPerPromptLimit
        self.cacheLimit = cacheLimit
        self.cacheLifetime = cacheLifetime
    }

    public var openPrompts: [AskPrompt] {
        openOrder.compactMap { pending[$0]?.prompt }
    }

    public mutating func admit(
        flowID: UUID, key: AskKey, rule: RuleRef, settings: AskSettings, origin: FlowOrigin, port: Int,
        now: ContinuousClock.Instant, wallNow: Date
    ) -> Admission {
        if let hit = cache[key] {
            if now < hit.expires { return .cached(hit.answer) }
            cache[key] = nil
            cacheOrder[hit.sequence] = nil
        }

        if let promptID = promptByKey[key], var waiting = pending[promptID] {
            if waiting.flowIDs.contains(flowID) { return .joined(promptID: promptID) }
            guard waiting.flows.count < flowsPerPromptLimit else { return .overLimit(settings.defaultAnswer) }
            waiting.flows.append((flowID, settings.defaultAnswer))
            waiting.flowIDs.insert(flowID)
            pending[promptID] = waiting
            return .joined(promptID: promptID)
        }

        guard openOrder.count < promptLimit,
            pending.values.count(where: { $0.key.app == key.app }) < perAppPromptLimit
        else { return .overLimit(settings.defaultAnswer) }

        let prompt = AskPrompt(
            id: UUID(), origin: origin, destination: key.destination, port: port, rule: rule,
            timeoutSeconds: settings.timeoutSeconds, defaultAnswer: settings.defaultAnswer, openedAt: wallNow)
        pending[prompt.id] = Pending(
            prompt: prompt, key: key, flows: [(flowID, settings.defaultAnswer)], flowIDs: [flowID])
        openOrder.append(prompt.id)
        promptByKey[key] = prompt.id
        return .opened(prompt)
    }

    /// Flow ids to resume; caches the answer until now + cacheLifetime. Nil for an unknown or closed prompt.
    public mutating func answer(
        promptID: UUID, _ answer: AskAnswer, now: ContinuousClock.Instant
    ) -> (flows: [UUID], answer: AskAnswer)? {
        guard let closed = close(promptID) else { return nil }
        remember(answer, for: closed.key, expires: now.advanced(by: cacheLifetime))
        return (closed.flows.map(\.id), answer)
    }

    /// Each flow's own rule default; not cached. Nil if already answered.
    public mutating func timeOut(promptID: UUID) -> [(flow: UUID, answer: AskAnswer)]? {
        close(promptID)?.flows.map { ($0.id, $0.defaultAnswer) }
    }

    /// Forgets cached answers, closes every open prompt and returns (prompt id, its flow ids) so the engine re-decides those flows.
    public mutating func policiesChanged() -> [(promptID: UUID, flows: [UUID])] {
        let closed = openOrder.compactMap { id in pending[id].map { (promptID: id, flows: $0.flows.map(\.id)) } }
        pending = [:]
        openOrder = []
        promptByKey = [:]
        cache = [:]
        cacheOrder = [:]
        oldestSequence = nextSequence
        return closed
    }

    private mutating func close(_ promptID: UUID) -> Pending? {
        guard let closed = pending.removeValue(forKey: promptID) else { return nil }
        openOrder.removeAll { $0 == promptID }
        promptByKey[closed.key] = nil
        return closed
    }

    private mutating func remember(_ answer: AskAnswer, for key: AskKey, expires: ContinuousClock.Instant) {
        if let old = cache[key] { cacheOrder[old.sequence] = nil }
        cache[key] = (answer, expires, nextSequence)
        cacheOrder[nextSequence] = key
        nextSequence += 1
        while cache.count > cacheLimit {
            while oldestSequence < nextSequence, cacheOrder[oldestSequence] == nil { oldestSequence += 1 }
            guard let oldest = cacheOrder.removeValue(forKey: oldestSequence) else { break }
            cache[oldest] = nil
        }
    }
}
