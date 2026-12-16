import Foundation
import PolicyEngine

/// Rate-limits block notices per (app, rule), leading edge only: a block posts when its key has no notice in the
/// last `interval`, else it is only counted and the count rides on the key's next notice.
public struct BlockNotifier: Sendable {
    private struct Key: Hashable, Sendable {
        let app: ProcessIdentity
        let rule: RuleRef
    }

    private struct Entry: Sendable {
        var lastPosted: ContinuousClock.Instant
        var suppressed: Int
    }

    private let interval: Duration
    private let keyLimit: Int
    private var entries: [Key: Entry] = [:]

    public init(interval: Duration = .seconds(60), keyLimit: Int = 256) {
        self.interval = interval
        self.keyLimit = max(1, keyLimit)
    }

    /// Returns nil when the block is only counted; otherwise it posts, and the value is the number of blocks
    /// counted since the key's last notice.
    public mutating func record(_ key: FlowKey, rule: RuleRef, at now: ContinuousClock.Instant) -> Int? {
        let slot = Key(app: key.origin.app ?? key.origin.process, rule: rule)
        if let entry = entries[slot], now - entry.lastPosted < interval {
            entries[slot]?.suppressed += 1
            return nil
        }
        let suppressed = entries[slot]?.suppressed ?? 0
        if entries[slot] == nil, entries.count >= keyLimit,
           let oldest = entries.min(by: { $0.value.lastPosted < $1.value.lastPosted }) {
            entries[oldest.key] = nil
        }
        entries[slot] = Entry(lastPosted: now, suppressed: 0)
        return suppressed
    }
}
