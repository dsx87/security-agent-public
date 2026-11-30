import AgentIPC
import Foundation
import os
import PolicyModel
import Synchronization

/// The daemon's XPC commands. Authorization is checked before any input is parsed, and mutations run one at a time
/// so revisions and snapshot numbers are assigned in the order snapshots are published.
public final class DaemonCommands: Sendable {
    private let store: PolicyStore
    private let snapshots: SnapshotState
    private let live: LiveState
    private let auth: any AuthorizationChecking
    private let ids: AgentIdentifiers
    private let publish: @Sendable (PolicySnapshot) -> Void
    private let log: Logger
    private let mutations = Mutex(())

    public init(
        store: PolicyStore, snapshots: SnapshotState, live: LiveState, auth: any AuthorizationChecking,
        ids: AgentIdentifiers, publish: @escaping @Sendable (PolicySnapshot) -> Void
    ) {
        self.store = store
        self.snapshots = snapshots
        self.live = live
        self.auth = auth
        self.ids = ids
        self.publish = publish
        log = Logger(subsystem: ids.prefix, category: "daemon")
    }

    /// A new policy keeps its file revision (at least 1); re-importing an existing id stores `stored.revision + 1`.
    public func importPolicy(json: Data, authorization: Data) -> XPCResponse<Policy> {
        guard auth.isAuthorized(externalForm: authorization, right: ids.modifyRight) else { return .failure(Self.notAuthorized) }
        var policy: Policy
        do throws(PolicyDecodeError) {
            policy = try PolicyCodec.decode(json)
        } catch {
            return .failure(XPCError(code: .invalidInput, message: Self.describe(error)))
        }
        return mutations.withLock { _ in
            do {
                if let stored = try store.all().first(where: { $0.id == policy.id }) {
                    policy.revision = stored.revision == .max ? .max : stored.revision + 1
                } else {
                    policy.revision = max(policy.revision, 1)
                }
            } catch {
                return .failure(storageFailed("read the policies", error))
            }
            do {
                try store.put(policy)
            } catch PolicyEncodeError.tooLarge {
                return .failure(XPCError(code: .invalidInput, message: "The policy is too large to store."))
            } catch {
                return .failure(storageFailed("store the policy", error))
            }
            return republish() ? .ok(policy) : .failure(Self.snapshotFailed)
        }
    }

    public func deletePolicy(id: String, authorization: Data) -> XPCResponse<Empty> {
        guard auth.isAuthorized(externalForm: authorization, right: ids.modifyRight) else { return .failure(Self.notAuthorized) }
        guard let uuid = UUID(uuidString: id) else {
            return .failure(XPCError(code: .invalidInput, message: "The policy id is not a UUID."))
        }
        return mutations.withLock { _ in
            do {
                if try store.all().contains(where: { $0.id == uuid }) {
                    try store.delete(id: uuid)
                } else if !snapshots.current.policies.contains(where: { $0.id == uuid }) {
                    return .failure(XPCError(code: .invalidInput, message: "No policy has this id."))
                }
                // Otherwise an earlier delete removed the file but failed to publish; publishing now completes it.
            } catch {
                return .failure(storageFailed("delete the policy", error))
            }
            return republish() ? .ok(Empty()) : .failure(Self.snapshotFailed)
        }
    }

    public func listPolicies() -> XPCResponse<[Policy]> {
        do {
            return .ok(try store.all())
        } catch {
            return .failure(storageFailed("read the policies", error))
        }
    }

    public func viewer(callerUID: UInt32, allUsers: Bool, authorization: Data) -> Result<Viewer, XPCError> {
        guard allUsers else { return .success(.user(callerUID)) }
        guard auth.isAuthorized(externalForm: authorization, right: ids.readAllRight) else { return .failure(Self.notAuthorized) }
        return .success(.admin)
    }

    /// Called with `mutations` held. On failure the store already holds the change; the next successful mutation
    /// publishes a snapshot that includes it.
    private func republish() -> Bool {
        do {
            publish(try snapshots.next(policies: store.all()))
            return true
        } catch {
            log.error("policy change stored but no snapshot was published")
            log.debug("snapshot failure: \(String(describing: error), privacy: .private)")
            return false
        }
    }

    private func storageFailed(_ action: String, _ error: any Error) -> XPCError {
        log.error("could not \(action, privacy: .public)")
        log.debug("storage failure: \(String(describing: error), privacy: .private)")
        return XPCError(code: .storageFailed, message: "Could not \(action).")
    }

    private static let notAuthorized = XPCError(code: .notAuthorized, message: "Not authorized.")
    private static let snapshotFailed = XPCError(
        code: .storageFailed, message: "The policy change was saved but could not be applied yet.")

    private static func describe(_ error: PolicyDecodeError) -> String {
        switch error {
        case .tooLarge: "The policy is larger than 1 MiB."
        case .malformed(let detail): "The policy is not valid JSON: \(detail)"
        case .invalid(let errors): "The policy is invalid: " + errors.map { String(describing: $0) }.joined(separator: "; ")
        }
    }
}
