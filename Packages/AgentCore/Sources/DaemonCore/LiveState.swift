import AgentIPC
import FlowAggregation
import Foundation
import Synchronization

/// A daemon live table. Each merge that touches a key stamps it with a new sequence number,
/// so `changes(since:)` returns the rows updated after a client's last `latest`.
public final class LiveTable<Key: AggregationKey, Stats: AggregationStats>: Sendable {
    public typealias Row = AggregatedRow<Key, Stats>

    private struct State {
        var table: KeyTable<Key, Stats>
        var sequence: UInt64 = 0
        var touched: [Key: UInt64] = [:]
    }

    private let state: Mutex<State>

    public init(table: KeyTable<Key, Stats>) {
        state = Mutex(State(table: table))
    }

    public func merge(_ deltas: [Row]) {
        guard !deltas.isEmpty else { return }
        state.withLock { state in
            let keys = deltas.map { state.table.add($0.stats, to: $0.key) }
            let after = state.table.stats
            if state.sequence < .max { state.sequence += 1 }
            // A later delta in the batch can evict a slot an earlier one touched.
            for key in keys where after[key] != nil {
                state.touched[key] = state.sequence
            }
            if state.touched.count > after.count {
                state.touched = state.touched.filter { after[$0.key] != nil }
            }
        }
    }

    public func rows(for viewer: Viewer) -> [Row] {
        state.withLock { state in
            state.table.stats.compactMap { key, stats in
                Self.visible(key, to: viewer) ? Row(key: key, stats: stats) : nil
            }
        }
    }

    public func changes(since sequence: UInt64, for viewer: Viewer) -> (rows: [Row], latest: UInt64) {
        state.withLock { state in
            let rows = state.table.stats.compactMap { key, stats in
                Self.visible(key, to: viewer) && state.touched[key, default: 0] > sequence
                    ? Row(key: key, stats: stats) : nil
            }
            return (rows, state.sequence)
        }
    }

    private static func visible(_ key: Key, to viewer: Viewer) -> Bool {
        switch viewer {
        case .admin: true
        case .user(let uid): key.origin.process.uid == uid
        }
    }
}

/// The live flow table.
public typealias LiveState = LiveTable<FlowKey, FlowStats>

extension LiveTable where Key == FlowKey, Stats == FlowStats {
    public convenience init(aggregator: FlowAggregator = FlowAggregator()) {
        self.init(table: aggregator.liveTable)
    }
}
