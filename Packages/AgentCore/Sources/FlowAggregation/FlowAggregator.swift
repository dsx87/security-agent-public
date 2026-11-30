import Foundation
import PolicyEngine

/// Extension side: tracks open flows and accumulates pending deltas until `drain`. Daemon side: `merge` folds deltas
/// into `entries`. Both key tables apply the same per-origin and global caps.
public struct FlowAggregator: Sendable {
    private struct OpenFlow: Sendable {
        let key: FlowKey
        let sequence: UInt64
        var baseIn: UInt64 = 0
        var baseOut: UInt64 = 0
    }

    private struct KeyTable: Sendable {
        let perOriginLimit: Int
        let globalLimit: Int
        private(set) var stats: [FlowKey: FlowStats] = [:]
        private var namedKeysPerOrigin: [FlowOrigin: Int] = [:]

        init(perOriginLimit: Int, globalLimit: Int) {
            self.perOriginLimit = perOriginLimit
            self.globalLimit = globalLimit
        }

        @discardableResult
        mutating func add(_ delta: FlowStats, to key: FlowKey) -> FlowKey {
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

        // Scans values only; copying every key during the scan costs several times more.
        private func leastRecentlySeen() -> FlowKey? {
            let values = stats.values
            guard let index = values.indices.min(by: { values[$0].lastSeen < values[$1].lastSeen }) else { return nil }
            return stats.keys[index]
        }

        private mutating func remove(_ key: FlowKey) {
            stats[key] = nil
            guard !key.isFolded, let count = namedKeysPerOrigin[key.origin] else { return }
            namedKeysPerOrigin[key.origin] = count > 1 ? count - 1 : nil
        }
    }

    private var pending: KeyTable
    private var live: KeyTable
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
        let deltas = pending.stats.map { FlowDelta(key: $0.key, stats: $0.value) }
        pending = KeyTable(perOriginLimit: pending.perOriginLimit, globalLimit: pending.globalLimit)
        return deltas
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
