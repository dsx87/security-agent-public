import Foundation
import AgentIPC
import DaemonCore
import FlowAggregation
import PolicyModel
import Synchronization

final class FakeAuthorization: AuthorizationChecking, Sendable {
    struct Call: Equatable {
        let externalForm: Data
        let right: String
    }

    private struct State {
        var granted: Set<String>
        var calls: [Call] = []
    }

    private let state: Mutex<State>

    init(granted: Set<String>) { state = Mutex(State(granted: granted)) }

    func isAuthorized(externalForm: Data, right: String) -> Bool {
        state.withLock {
            $0.calls.append(Call(externalForm: externalForm, right: right))
            return $0.granted.contains(right)
        }
    }

    var calls: [Call] { state.withLock { $0.calls } }
    var rightsAsked: [String] { calls.map(\.right) }
    func setGranted(_ rights: Set<String>) { state.withLock { $0.granted = rights } }
    func clearCalls() { state.withLock { $0.calls = [] } }
}

final class PublishedSnapshots: Sendable {
    private let storage = Mutex<[PolicySnapshot]>([])
    var all: [PolicySnapshot] { storage.withLock { $0 } }
    var publish: @Sendable (PolicySnapshot) -> Void {
        { [self] snapshot in storage.withLock { $0.append(snapshot) } }
    }
}

struct Harness {
    static let ids = AgentIdentifiers(teamID: "ABCDE12345", prefix: "com.test.agent")

    let dir: TempDir
    let store: PolicyStore
    let snapshots: SnapshotState
    let live: LiveState
    let auth: FakeAuthorization
    let published: PublishedSnapshots
    let commands: DaemonCommands

    init(modify: Bool = true, readAll: Bool = true, live: LiveState = LiveState()) throws {
        dir = try TempDir()
        store = try PolicyStore(directory: dir.url)
        snapshots = try SnapshotState(directory: dir.url)
        self.live = live
        var granted: Set<String> = []
        if modify { granted.insert(Self.ids.modifyRight) }
        if readAll { granted.insert(Self.ids.readAllRight) }
        auth = FakeAuthorization(granted: granted)
        published = PublishedSnapshots()
        commands = DaemonCommands(
            store: store, snapshots: snapshots, live: live, auth: auth, ids: Self.ids, publish: published.publish)
    }

    func importPolicy(_ data: Data) -> XPCResponse<Policy> {
        commands.importPolicy(json: data, authorization: authForm)
    }

    func deletePolicy(_ id: String) -> XPCResponse<Empty> {
        commands.deletePolicy(id: id, authorization: authForm)
    }
}
