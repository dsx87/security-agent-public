import AgentIPC
import FlowAggregation
import Foundation
import Synchronization

/// The daemon's live flow table. Each merge that touches a key stamps it with a new sequence number,
/// so `changes(since:)` returns the rows updated after a client's last `latest`.
public final class LiveState: Sendable {
    private struct State {
        var aggregator: FlowAggregator
        var sequence: UInt64 = 0
        var touched: [FlowKey: UInt64] = [:]
    }

    private let state: Mutex<State>

    public init(aggregator: FlowAggregator = FlowAggregator()) {
        state = Mutex(State(aggregator: aggregator))
    }

    public func merge(_ deltas: [FlowDelta]) {
        guard !deltas.isEmpty else { return }
        state.withLock { state in
            let before = state.aggregator.entries
            state.aggregator.merge(deltas)
            let after = state.aggregator.entries
            if state.sequence < .max { state.sequence += 1 }
            // The aggregator may fold a delta into another key, so a changed row identifies it; a delta that
            // changes nothing still counts as touching its own key when that key is in the table.
            for (key, stats) in after where before[key] != stats {
                state.touched[key] = state.sequence
            }
            for delta in deltas where after[delta.key] != nil {
                state.touched[delta.key] = state.sequence
            }
            if state.touched.count > after.count {
                state.touched = state.touched.filter { after[$0.key] != nil }
            }
        }
    }

    public func rows(for viewer: Viewer) -> [LiveRow] {
        state.withLock { state in
            state.aggregator.entries.compactMap { key, stats in
                Self.visible(key, to: viewer) ? LiveRow(key: key, stats: stats) : nil
            }
        }
    }

    public func changes(since sequence: UInt64, for viewer: Viewer) -> (rows: [LiveRow], latest: UInt64) {
        state.withLock { state in
            let rows = state.aggregator.entries.compactMap { key, stats in
                Self.visible(key, to: viewer) && state.touched[key, default: 0] > sequence
                    ? LiveRow(key: key, stats: stats) : nil
            }
            return (rows, state.sequence)
        }
    }

    private static func visible(_ key: FlowKey, to viewer: Viewer) -> Bool {
        switch viewer {
        case .admin: true
        case .user(let uid): key.origin.process.uid == uid
        }
    }
}
