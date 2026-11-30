import Foundation
import PolicyEngine
import Synchronization

/// Resolved identities by flow tokens. At the limit the oldest insertion is evicted; `get` does not refresh an entry.
public final class IdentityCache: Sendable {
    private struct State {
        var entries: [FlowTokens: (origin: FlowOrigin, sequence: UInt64)] = [:]
        /// Insertion order by sequence; `oldestSequence` only moves forward, so eviction is amortised O(1).
        var order: [UInt64: FlowTokens] = [:]
        var nextSequence: UInt64 = 0
        var oldestSequence: UInt64 = 0
    }

    private let limit: Int
    private let state: Mutex<State> = Mutex(State())

    public init(limit: Int = 4096) {
        self.limit = limit
    }

    public func get(_ t: FlowTokens) -> FlowOrigin? {
        state.withLock { $0.entries[t]?.origin }
    }

    public func put(_ t: FlowTokens, _ o: FlowOrigin) {
        state.withLock { s in
            if let old = s.entries[t] { s.order[old.sequence] = nil }
            s.entries[t] = (o, s.nextSequence)
            s.order[s.nextSequence] = t
            s.nextSequence += 1
            while s.entries.count > limit {
                while s.oldestSequence < s.nextSequence, s.order[s.oldestSequence] == nil { s.oldestSequence += 1 }
                guard let oldest = s.order.removeValue(forKey: s.oldestSequence) else { break }
                s.entries[oldest] = nil
            }
        }
    }
}
