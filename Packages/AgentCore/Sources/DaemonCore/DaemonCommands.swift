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
    }

    /// A new policy keeps its file revision (at least 1); re-importing an existing id stores `stored.revision + 1`.
    public func importPolicy(json: Data, authorization: Data) -> XPCResponse<Policy> {
        guard auth.isAuthorized(externalForm: authorization, right: ids.modifyRight) else { return .failure(Self.notAuthorized) }
        var policy: Policy
        do throws(PolicyDecodeError) {
            policy = try PolicyCodec.decode(json)
        } catch {
            return .failure(XPCError(code: .invalidInput, message: error.message))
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
                try republish()
            } catch PolicyEncodeError.tooLarge {
                return .failure(XPCError(code: .invalidInput, message: "The policy is too large to store."))
            } catch {
                return .failure(storageFailed("store the policy", error))
            }
            return .ok(policy)
        }
    }

    public func deletePolicy(id: String, authorization: Data) -> XPCResponse<Empty> {
        guard auth.isAuthorized(externalForm: authorization, right: ids.modifyRight) else { return .failure(Self.notAuthorized) }
        guard let uuid = UUID(uuidString: id) else {
            return .failure(XPCError(code: .invalidInput, message: "The policy id is not a UUID."))
        }
        return mutations.withLock { _ in
            do {
                guard try store.all().contains(where: { $0.id == uuid }) else {
                    return .failure(XPCError(code: .invalidInput, message: "No policy has this id."))
                }
                try store.delete(id: uuid)
                try republish()
            } catch {
                return .failure(storageFailed("delete the policy", error))
            }
            return .ok(Empty())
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

    /// Called with `mutations` held. If reading the store fails, the next successful mutation publishes the change.
    private func republish() throws {
        publish(snapshots.next(policies: try store.all()))
    }

    private func storageFailed(_ action: String, _ error: any Error) -> XPCError {
        daemonLog.error("could not \(action, privacy: .public)")
        daemonLog.debug("storage failure: \(String(describing: error), privacy: .private)")
        return XPCError(code: .storageFailed, message: "Could not \(action).")
    }

    private static let notAuthorized = XPCError(code: .notAuthorized, message: "Not authorized.")
}
