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

    func authorize(externalForm: Data, right: String) -> AuthorizationGrant? {
        state.withLock {
            $0.calls.append(Call(externalForm: externalForm, right: right))
            return $0.granted.contains(right) ? AuthorizationGrant(authenticatedAs: "admin") : nil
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

final class RecordedAudit: AuditRecording {
    private struct State {
        var entries: [(draft: AuditDraft, at: Date)] = []
        var failing = false
        var failingReads = false
    }

    private let state = Mutex(State())

    func append(_ draft: AuditDraft, at: Date) throws {
        try state.withLock {
            if $0.failing { throw AuditLogError.unavailable }
            $0.entries.append((draft, at))
        }
    }

    /// `seq` is the 1-based append order; reads ignore `failing` and fail under `failingReads`.
    func entries(viewer: Viewer) throws -> [AuditEntry] {
        if state.withLock({ $0.failingReads }) { throw AuditLogError.unavailable }
        return stored.filter { entry in
            switch viewer {
            case .admin: true
            case .user(let uid): entry.actorUID == nil || entry.actorUID == uid
            }
        }.reversed()
    }

    func last(_ a: String, _ b: String) throws -> AuditEntry? {
        if state.withLock({ $0.failingReads }) { throw AuditLogError.unavailable }
        return stored.last { $0.action == a || $0.action == b }
    }

    private var stored: [AuditEntry] {
        entries.enumerated().map { index, entry in
            let draft = entry.draft
            return AuditEntry(
                seq: Int64(index + 1), at: entry.at, actorUID: draft.actor.uid, actorName: draft.actor.name,
                authenticatedAs: draft.actor.authenticatedAs, action: draft.action, target: draft.target,
                revBefore: draft.revBefore, revAfter: draft.revAfter, result: draft.result,
                detail: String(decoding: draft.detail, as: UTF8.self))
        }
    }

    var entries: [(draft: AuditDraft, at: Date)] { state.withLock { $0.entries } }
    func setFailing(_ failing: Bool) { state.withLock { $0.failing = failing } }
    func setFailingReads(_ failing: Bool) { state.withLock { $0.failingReads = failing } }
}

/// A settable clock for `DaemonCommands`; starts at a fixed instant so entries never depend on the wall clock.
final class TestClock: Sendable {
    static let start = Date(timeIntervalSince1970: 1_700_000_000)

    private struct State {
        var wall = TestClock.start
        var monotonicOffset: TimeInterval = 0
    }

    private let state = Mutex(State())
    private let monotonicStart = ContinuousClock.now

    var now: Date { state.withLock { $0.wall } }
    /// Moves in step with `now` under `set` and `advance`; `advanceWall` and `advanceMonotonic` move one alone.
    var monotonic: ContinuousClock.Instant {
        monotonicStart.advanced(by: .seconds(state.withLock { $0.monotonicOffset }))
    }
    func set(_ date: Date) {
        state.withLock {
            $0.wall = date
            $0.monotonicOffset = date.timeIntervalSince(TestClock.start)
        }
    }
    func advance(by seconds: TimeInterval) {
        state.withLock {
            $0.wall = $0.wall.addingTimeInterval(seconds)
            $0.monotonicOffset += seconds
        }
    }
    func advanceWall(by seconds: TimeInterval) { state.withLock { $0.wall = $0.wall.addingTimeInterval(seconds) } }
    func advanceMonotonic(by seconds: TimeInterval) { state.withLock { $0.monotonicOffset += seconds } }
}

/// Records every `rulesChanged` call with how many snapshots had been published at that moment.
final class RulesChangedRecorder: Sendable {
    struct Call: Equatable {
        let policyID: UUID
        let ruleIDs: [String]
        let publishedCount: Int
    }

    private let storage = Mutex<[Call]>([])
    private let published: PublishedSnapshots

    init(published: PublishedSnapshots) { self.published = published }

    var calls: [Call] { storage.withLock { $0 } }
    var callback: @Sendable (UUID, [String]) -> Void {
        { [self] id, rules in
            let count = published.all.count
            storage.withLock { $0.append(Call(policyID: id, ruleIDs: rules, publishedCount: count)) }
        }
    }
}

/// The hours passed to `retentionChanged`, in call order.
final class RetentionRecorder: Sendable {
    private let storage = Mutex<[Int]>([])
    var all: [Int] { storage.withLock { $0 } }
    var callback: @Sendable (Int) -> Void { { [self] hours in storage.withLock { $0.append(hours) } } }
}

/// Every `muteChanged` call: the entries passed and how many audit entries had been written at that moment.
final class MuteRecorder: Sendable {
    struct Call {
        let entries: [MuteEntry]
        let auditCount: Int
    }

    private let storage = Mutex<[Call]>([])
    private let audit: RecordedAudit

    init(audit: RecordedAudit) { self.audit = audit }

    var calls: [Call] { storage.withLock { $0 } }
    var callback: @Sendable ([MuteEntry]) -> Void {
        { [self] entries in
            let count = audit.entries.count
            storage.withLock { $0.append(Call(entries: entries, auditCount: count)) }
        }
    }
}

/// `MuteEntry ==` ignores an app's name, so tests that care about the stored name compare these instead.
func described(_ entries: [MuteEntry]) -> [String] {
    entries.map { entry in
        switch entry {
        case .path(let pattern): "path \(pattern.debugDescription)"
        case .app(let target, let name): "app \(target) \(name.debugDescription)"
        }
    }
}

func caller(_ uid: UInt32) -> AuditActor {
    AuditActor(uid: uid, name: "user\(uid)", authenticatedAs: nil)
}

struct Harness {
    static let ids = AgentIdentifiers(teamID: "ABCDE12345", prefix: "com.test.agent")

    let dir: TempDir
    let store: PolicyStore
    let snapshots: SnapshotState
    let live: LiveState
    let auth: FakeAuthorization
    let published: PublishedSnapshots
    let audit: RecordedAudit
    let clock: TestClock
    let changes: RulesChangedRecorder
    let settings: SettingsStore
    let retentions: RetentionRecorder
    let mutes: MuteRecorder
    let commands: DaemonCommands

    init(modify: Bool = true, readAll: Bool = true, live: LiveState = LiveState()) throws {
        dir = try TempDir()
        store = try PolicyStore(directory: dir.url)
        snapshots = SnapshotState()
        self.live = live
        var granted: Set<String> = []
        if modify { granted.insert(Self.ids.modifyRight) }
        if readAll { granted.insert(Self.ids.readAllRight) }
        auth = FakeAuthorization(granted: granted)
        published = PublishedSnapshots()
        audit = RecordedAudit()
        let clock = TestClock()
        self.clock = clock
        let changes = RulesChangedRecorder(published: published)
        self.changes = changes
        settings = SettingsStore(directory: dir.url)
        let retentions = RetentionRecorder()
        self.retentions = retentions
        let mutes = MuteRecorder(audit: audit)
        self.mutes = mutes
        commands = DaemonCommands(
            store: store, snapshots: snapshots, live: live, auth: auth, ids: Self.ids,
            publish: published.publish, audit: audit, now: { clock.now }, clock: { clock.monotonic },
            rulesChanged: changes.callback, settings: settings, retentionChanged: retentions.callback,
            muteChanged: mutes.callback)
    }

    func importPolicy(_ data: Data, as actor: AuditActor = caller(501)) -> XPCResponse<Policy> {
        commands.importPolicy(json: data, authorization: authForm, caller: actor)
    }

    func deletePolicy(_ id: String, as actor: AuditActor = caller(501)) -> XPCResponse<Empty> {
        commands.deletePolicy(id: id, authorization: authForm, caller: actor)
    }

    func editPolicy(_ edit: PolicyEdit, as actor: AuditActor = caller(501)) -> XPCResponse<Policy> {
        editPolicy(data: XPCCodec.encode(edit), as: actor)
    }

    func editPolicy(data: Data, as actor: AuditActor = caller(501)) -> XPCResponse<Policy> {
        commands.editPolicy(data, authorization: authForm, caller: actor)
    }

    func setHistoryRetention(_ hours: Int, as actor: AuditActor = caller(501)) -> XPCResponse<Empty> {
        commands.setHistoryRetention(hours, authorization: authForm, caller: actor)
    }

    func editMuteList(_ edit: MuteListEdit, as actor: AuditActor = caller(501)) -> XPCResponse<[MuteEntry]> {
        editMuteList(data: XPCCodec.encode(edit), as: actor)
    }

    func editMuteList(data: Data, as actor: AuditActor = caller(501)) -> XPCResponse<[MuteEntry]> {
        commands.editMuteList(data, authorization: authForm, caller: actor)
    }

    func uninstall(owner: AskRelay.Subscriber, as actor: AuditActor = caller(501)) -> XPCResponse<Empty> {
        commands.uninstall(caller: actor, owner: owner, authorization: authForm)
    }
}
