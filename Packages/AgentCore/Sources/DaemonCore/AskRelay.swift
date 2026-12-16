import AgentIPC
import Foundation
import Synchronization

/// Routes ask prompts to host-app connections of the flow's user and decides who may answer them.
/// Prompts of root flows are not tracked: no user app may see or answer them.
public final class AskRelay: Sendable {
    public typealias Subscriber = UInt64

    private struct State {
        var subscribers: [Subscriber: UInt32] = [:]
        /// Oldest first.
        var open: [AskPrompt] = []

        func subscribers(of uid: UInt32) -> [Subscriber] {
            subscribers.compactMap { $0.value == uid ? $0.key : nil }
        }
    }

    private let openLimit: Int
    private static let blockMaxAge: TimeInterval = 60
    private let state = Mutex(State())

    public init(openLimit: Int = 64) {
        self.openLimit = max(1, openLimit)
    }

    /// Open prompts for `uid`, to show at once.
    public func subscribe(_ subscriber: Subscriber, uid: UInt32) -> [AskPrompt] {
        state.withLock { state in
            state.subscribers[subscriber] = uid
            return state.open.filter { $0.origin.process.uid == uid }
        }
    }

    public func unsubscribe(_ subscriber: Subscriber) {
        _ = state.withLock { $0.subscribers.removeValue(forKey: subscriber) }
    }

    /// Subscribers to notify: those whose uid equals `prompt.origin.process.uid`. Idempotent by id: an already open prompt returns `[]`. Past `openLimit` the oldest open prompt is forgotten.
    public func opened(_ prompt: AskPrompt) -> [Subscriber] {
        let uid = prompt.origin.process.uid
        guard uid != 0 else { return [] }
        return state.withLock { state in
            guard !state.open.contains(where: { $0.id == prompt.id }) else { return [] }
            state.open.append(prompt)
            if state.open.count > openLimit { state.open.removeFirst(state.open.count - openLimit) }
            return state.subscribers(of: uid)
        }
    }

    /// The extension sends its callbacks outside its lock, so a close can arrive before its open; the app then shows
    /// a stale row until the prompt's deadline, which is cosmetic.
    public func closed(_ id: UUID) -> [Subscriber] {
        state.withLock { state in
            guard let index = state.open.firstIndex(where: { $0.id == id }) else { return [] }
            let prompt = state.open.remove(at: index)
            return state.subscribers(of: prompt.origin.process.uid)
        }
    }

    /// Enforced blocks grouped by the subscribers whose uid equals the flow's, as prompts are routed. Root flows and
    /// blocks more than `blockMaxAge` before `now` route nowhere: the extension flushes decisions it buffered while
    /// the daemon was down, and those must not notify as new blocks.
    public func routeBlocked(_ decisions: [DecisionEvent], now: Date) -> [Subscriber: [DecisionEvent]] {
        let blocks = decisions.filter {
            $0.kind == .blocked && $0.key.origin.process.uid != 0 && now.timeIntervalSince($0.at) <= Self.blockMaxAge
        }
        guard !blocks.isEmpty else { return [:] }
        return state.withLock { state in
            var routed: [Subscriber: [DecisionEvent]] = [:]
            for block in blocks {
                for subscriber in state.subscribers(of: block.key.origin.process.uid) {
                    routed[subscriber, default: []].append(block)
                }
            }
            return routed
        }
    }

    /// True only for an open prompt whose flow uid equals `uid`.
    public func mayAnswer(_ id: UUID, uid: UInt32) -> Bool {
        state.withLock { state in state.open.contains { $0.id == id && $0.origin.process.uid == uid } }
    }

    public func isOpen(_ id: UUID) -> Bool {
        state.withLock { state in state.open.contains { $0.id == id } }
    }

    /// The extension link was lost: forgets every open prompt and returns (prompt id, subscribers) to send closes to.
    public func closeAll() -> [(UUID, [Subscriber])] {
        state.withLock { state in
            let closes = state.open.map { ($0.id, state.subscribers(of: $0.origin.process.uid)) }
            state.open = []
            return closes
        }
    }
}
