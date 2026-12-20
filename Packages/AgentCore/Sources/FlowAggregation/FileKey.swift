import Foundation
import PolicyEngine
import PolicyModel

/// A key and its stats, as live tables, history and IPC carry them.
public struct AggregatedRow<Key: AggregationKey, Stats: AggregationStats>: Codable, Sendable, Equatable, Identifiable {
    public var key: Key
    public var stats: Stats

    public init(key: Key, stats: Stats) {
        self.key = key
        self.stats = stats
    }

    public var id: Key { key }
}

public struct FileKey: AggregationKey {
    static let otherPath = "(other)"

    public var origin: FlowOrigin
    public var path: String
    public var op: FileOp

    public init(origin: FlowOrigin, path: String, op: FileOp) {
        self.origin = origin
        self.path = path
        self.op = op
    }

    public var isFolded: Bool { path == Self.otherPath }

    public var folded: FileKey {
        FileKey(origin: origin, path: Self.otherPath, op: op)
    }
}

public struct FileStats: AggregationStats {
    public var count: UInt64
    /// Events that matched at least one file rule.
    public var wouldBlock: UInt64
    /// Events on a sensitive path; display only.
    public var sensitive: UInt64
    public var firstSeen: Date
    public var lastSeen: Date

    public init(count: UInt64, wouldBlock: UInt64, sensitive: UInt64 = 0, firstSeen: Date, lastSeen: Date) {
        self.count = count
        self.wouldBlock = wouldBlock
        self.sensitive = sensitive
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }

    public mutating func merge(_ other: FileStats) {
        count = count.addingSaturating(other.count)
        wouldBlock = wouldBlock.addingSaturating(other.wouldBlock)
        sensitive = sensitive.addingSaturating(other.sensitive)
        firstSeen = min(firstSeen, other.firstSeen)
        lastSeen = max(lastSeen, other.lastSeen)
    }
}

public typealias FileRow = AggregatedRow<FileKey, FileStats>
