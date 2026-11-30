import AgentIPC
import Foundation
import PolicyModel
import Synchronization

/// Numbers policy snapshots; `<directory>/state.json` holds the last revision so numbering survives a restart.
public final class SnapshotState: Sendable {
    private struct StateFile: Codable {
        var revision: UInt64
    }

    private struct RevisionExhausted: Error {}

    private let file: URL
    private let state: Mutex<PolicySnapshot>

    /// A missing state file starts at revision 0; an unreadable one throws and is left in place.
    public init(directory: URL) throws {
        file = directory.appendingPathComponent("state.json")
        try OwnerOnly.directory(directory)
        var revision: UInt64 = 0
        if FileManager.default.fileExists(atPath: file.path) {
            revision = try JSONDecoder().decode(StateFile.self, from: Data(contentsOf: file)).revision
        }
        state = Mutex(PolicySnapshot(revision: revision, policies: []))
    }

    /// Persists the new revision before it becomes `current`; on failure nothing changes.
    public func next(policies: [Policy]) throws -> PolicySnapshot {
        try state.withLock { current in
            guard current.revision < .max else { throw RevisionExhausted() }
            let snapshot = PolicySnapshot(revision: current.revision + 1, policies: policies.filter(\.enabled))
            try OwnerOnly.write(JSONEncoder().encode(StateFile(revision: snapshot.revision)), to: file)
            current = snapshot
            return snapshot
        }
    }

    public var current: PolicySnapshot {
        state.withLock { $0 }
    }
}
