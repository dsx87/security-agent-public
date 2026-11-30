import Foundation
import PolicyEngine

/// Resolved identities by flow tokens. At the limit the oldest insertion is evicted; `get` does not refresh an entry.
public struct IdentityCache: Sendable {
    private var entries: [FlowTokens: (origin: FlowOrigin, sequence: UInt64)] = [:]
    /// Insertion order by sequence; `oldestSequence` only moves forward, so eviction is amortised O(1).
    private var order: [UInt64: FlowTokens] = [:]
    private var nextSequence: UInt64 = 0
    private var oldestSequence: UInt64 = 0
    private let limit: Int

    public init(limit: Int = 4096) {
        self.limit = limit
    }

    public func get(_ t: FlowTokens) -> FlowOrigin? {
        entries[t]?.origin
    }

    public mutating func put(_ t: FlowTokens, _ o: FlowOrigin) {
        if let old = entries[t] { order[old.sequence] = nil }
        entries[t] = (o, nextSequence)
        order[nextSequence] = t
        nextSequence += 1
        while entries.count > limit {
            while oldestSequence < nextSequence, order[oldestSequence] == nil { oldestSequence += 1 }
            guard let oldest = order.removeValue(forKey: oldestSequence) else { break }
            entries[oldest] = nil
        }
    }
}
