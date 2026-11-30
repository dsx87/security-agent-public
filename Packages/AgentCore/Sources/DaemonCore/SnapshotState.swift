import AgentIPC
import PolicyModel
import Synchronization

/// Numbers policy snapshots from 0 at each daemon start; the extension gets the current snapshot on every register.
public final class SnapshotState: Sendable {
    private let state = Mutex(PolicySnapshot(revision: 0, policies: []))

    public init() {}

    public func next(policies: [Policy]) -> PolicySnapshot {
        state.withLock { current in
            current = PolicySnapshot(revision: current.revision + 1, policies: policies.filter(\.enabled))
            return current
        }
    }

    public var current: PolicySnapshot {
        state.withLock { $0 }
    }
}
