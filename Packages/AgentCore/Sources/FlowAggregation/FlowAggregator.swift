import Foundation
import PolicyEngine

public protocol AggregationKey: Codable, Hashable, Sendable {
    var origin: FlowOrigin { get }
    var isFolded: Bool { get }
    /// The origin's catch-all key that takes the keys past the per-origin limit.
    var folded: Self { get }
}

public protocol AggregationStats: Codable, Equatable, Sendable {
    var lastSeen: Date { get }
    mutating func merge(_ other: Self)
}

/// Stats per key with a per-origin limit on named keys, past which keys fold into the origin's folded key, and a
/// global limit, past which the least recently seen key is evicted.
public struct KeyTable<Key: AggregationKey, Stats: AggregationStats>: Sendable {
    public let perOriginLimit: Int
    public let globalLimit: Int
    public private(set) var stats: [Key: Stats] = [:]
    private var namedKeysPerOrigin: [FlowOrigin: Int] = [:]

    public init(perOriginLimit: Int, globalLimit: Int) {
        self.perOriginLimit = perOriginLimit
        self.globalLimit = globalLimit
    }

    /// Returns the key the stats landed in, which differs from `key` when folded.
    @discardableResult
    public mutating func add(_ delta: Stats, to key: Key) -> Key {
        var slot = key.isFolded ? key.folded : key
        if stats[slot] == nil, !slot.isFolded, namedKeysPerOrigin[slot.origin, default: 0] >= perOriginLimit {
            slot = slot.folded
        }
        if stats[slot] != nil {
            stats[slot]?.merge(delta)
            return slot
        }
        stats[slot] = delta
        if !slot.isFolded { namedKeysPerOrigin[slot.origin, default: 0] += 1 }
        while stats.count > globalLimit, let oldest = leastRecentlySeen() {
            remove(oldest)
        }
        return slot
    }

    /// Returns every row and empties the table.
    public mutating func drain() -> [AggregatedRow<Key, Stats>] {
        let rows = stats.map { AggregatedRow(key: $0.key, stats: $0.value) }
        self = KeyTable(perOriginLimit: perOriginLimit, globalLimit: globalLimit)
        return rows
    }

    // Scans values only; copying every key during the scan costs several times more.
    private func leastRecentlySeen() -> Key? {
        let values = stats.values
        guard let index = values.indices.min(by: { values[$0].lastSeen < values[$1].lastSeen }) else { return nil }
        return stats.keys[index]
    }

    private mutating func remove(_ key: Key) {
        stats[key] = nil
        guard !key.isFolded, let count = namedKeysPerOrigin[key.origin] else { return }
        namedKeysPerOrigin[key.origin] = count > 1 ? count - 1 : nil
    }
}

/// Extension side: tracks open flows and accumulates pending deltas until `drain`. Daemon side: `merge` folds deltas
/// into `entries`. Both key tables apply the same per-origin and global caps.
public struct FlowAggregator: Sendable {
    private struct OpenFlow: Sendable {
        let key: FlowKey
        let sequence: UInt64
        var baseIn: UInt64 = 0
        var baseOut: UInt64 = 0
    }

    private var pending: KeyTable<FlowKey, FlowStats>
    private var live: KeyTable<FlowKey, FlowStats>
    private var openFlows: [UUID: OpenFlow] = [:]
    private let openFlowLimit: Int
    private var nextSequence: UInt64 = 0
    /// Open flow ids by open sequence; `oldestSequence` only moves forward, so eviction is amortised O(1).
    private var openOrder: [UInt64: UUID] = [:]
    private var oldestSequence: UInt64 = 0

    public init(perOriginLimit: Int = 200, globalLimit: Int = 20_000, openFlowLimit: Int = 50_000) {
        pending = KeyTable(perOriginLimit: perOriginLimit, globalLimit: globalLimit)
        live = KeyTable(perOriginLimit: perOriginLimit, globalLimit: globalLimit)
        self.openFlowLimit = openFlowLimit
    }

    public var entries: [FlowKey: FlowStats] { live.stats }

    /// The daemon-side table, so a live table can start from this aggregator's limits and entries.
    public var liveTable: KeyTable<FlowKey, FlowStats> { live }

    public mutating func flowOpened(id: UUID, key: FlowKey, outcome: FlowOutcome, at: Date) {
        guard openFlows[id] == nil else { return }
        var delta = FlowStats(
            bytesOut: 0, bytesIn: 0, allowedFlows: 0, blockedFlows: 0, wouldBlockFlows: 0, firstSeen: at, lastSeen: at)
        switch outcome {
        case .allowed: delta.allowedFlows = 1
        case .blocked: delta.blockedFlows = 1
        case .wouldBlock: delta.wouldBlockFlows = 1
        }
        pending.add(delta, to: key)
        openFlows[id] = OpenFlow(key: key, sequence: nextSequence)
        openOrder[nextSequence] = id
        nextSequence += 1
        while openFlows.count > openFlowLimit {
            while oldestSequence < nextSequence, openOrder[oldestSequence] == nil { oldestSequence += 1 }
            guard let oldest = openOrder.removeValue(forKey: oldestSequence) else { break }
            openFlows[oldest] = nil
        }
    }

    public mutating func statistics(id: UUID, totalIn: UInt64, totalOut: UInt64, at: Date) {
        report(id: id, totalIn: totalIn, totalOut: totalOut, at: at)
    }

    public mutating func flowClosed(id: UUID, totalIn: UInt64, totalOut: UInt64, at: Date) {
        report(id: id, totalIn: totalIn, totalOut: totalOut, at: at)
        if let flow = openFlows.removeValue(forKey: id) { openOrder[flow.sequence] = nil }
    }

    /// Returns the keys the deltas landed in, which differ from the delta keys when folded.
    @discardableResult
    public mutating func merge(_ deltas: [FlowDelta]) -> [FlowKey] {
        deltas.map { live.add($0.stats, to: $0.key) }
    }

    public mutating func drain() -> [FlowDelta] {
        pending.drain()
    }

    /// Totals are cumulative per flow; a total below the flow's highest so far adds nothing and keeps that baseline.
    private mutating func report(id: UUID, totalIn: UInt64, totalOut: UInt64, at: Date) {
        guard var flow = openFlows[id] else { return }
        let addIn = totalIn > flow.baseIn ? totalIn - flow.baseIn : 0
        let addOut = totalOut > flow.baseOut ? totalOut - flow.baseOut : 0
        guard addIn > 0 || addOut > 0 else { return }
        flow.baseIn = max(flow.baseIn, totalIn)
        flow.baseOut = max(flow.baseOut, totalOut)
        openFlows[id] = flow
        pending.add(
            FlowStats(
                bytesOut: addOut, bytesIn: addIn, allowedFlows: 0, blockedFlows: 0, wouldBlockFlows: 0, firstSeen: at,
                lastSeen: at),
            to: flow.key)
    }
}
