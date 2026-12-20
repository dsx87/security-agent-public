import AgentIPC
import FlowAggregation
import Foundation
import Observation
import os
import PolicyModel

/// The app's side of the daemon's XPC service: one privileged connection, created on first use and
/// dropped on invalidation or interruption so the next call reconnects.
@MainActor @Observable final class DaemonClient {
    @ObservationIgnored private let ids: AgentIdentifiers
    @ObservationIgnored private let log: Logger
    @ObservationIgnored private var connection: NSXPCConnection?
    @ObservationIgnored private var liveHandler: (@MainActor (LiveUpdate) -> Void)?
    @ObservationIgnored private var promptHandlers: PromptHandlers?
    @ObservationIgnored private var promptRetry: Task<Void, Never>?
    /// Receives the daemon's block notices for the user's flows; they ride on the prompt subscription.
    @ObservationIgnored var onBlocked: (@MainActor ([DecisionEvent]) -> Void)?
    /// Counts dropped connections, so a call that spans a drop is detected.
    @ObservationIgnored private var drops = 0
    /// Whether the daemon holds a read-all grant for the current connection (see `readCall`).
    @ObservationIgnored private var holdsReadAllGrant = false
    /// Whether the daemon on the current connection exports `fileHistory`; nil until a `status()` reply. Calling a
    /// selector the daemon does not export invalidates the connection, with the prompt subscription and the grant.
    @ObservationIgnored private var daemonHasFiles: Bool?
    /// Whether the daemon on the current connection exports `editMuteList`; nil until a `status()` reply.
    @ObservationIgnored private var daemonHasMuteList: Bool?

    private static let promptRetryInterval = Duration.seconds(10)

    private struct PromptHandlers {
        let onSnapshot: @MainActor ([AskPrompt]) -> Void
        let onOpened: @MainActor (AskPrompt) -> Void
        let onClosed: @MainActor (UUID) -> Void
    }

    init(ids: AgentIdentifiers) {
        self.ids = ids
        log = Logger(subsystem: ids.prefix, category: "app")
    }

    func status() async throws(XPCError) -> DaemonStatus {
        let drops = self.drops
        let status = try await call(DaemonStatus.self) { service, reply in service.status(reply) }
        if drops == self.drops {
            daemonHasFiles = status.activity != nil
            daemonHasMuteList = status.muteList != nil
        }
        return status
    }

    func listPolicies() async throws(XPCError) -> [Policy] {
        try await call([Policy].self) { service, reply in service.listPolicies(reply) }
    }

    func importPolicy(_ json: Data) async throws(XPCError) -> Policy {
        let authorization = try await authorize(ids.modifyRight)
        return try await call(Policy.self) { service, reply in
            service.importPolicy(json, authorization: authorization, reply: reply)
        }
    }

    func deletePolicy(_ id: UUID) async throws(XPCError) {
        let authorization = try await authorize(ids.modifyRight)
        _ = try await call(AgentIPC.Empty.self) { service, reply in
            service.deletePolicy(id.uuidString, authorization: authorization, reply: reply)
        }
    }

    func editPolicy(_ edit: PolicyEdit) async throws(XPCError) -> Policy {
        let authorization = try await authorize(ids.modifyRight)
        let data = XPCCodec.encode(edit)
        return try await call(Policy.self) { service, reply in
            service.editPolicy(data, authorization: authorization, reply: reply)
        }
    }

    func setHistoryRetention(_ hours: Int) async throws(XPCError) {
        let authorization = try await authorize(ids.modifyRight)
        _ = try await call(AgentIPC.Empty.self) { service, reply in
            service.setHistoryRetention(hours, authorization: authorization, reply: reply)
        }
    }

    /// Replies with the user's stored entries.
    func editMuteList(_ edit: MuteListEdit) async throws(XPCError) -> [MuteEntry] {
        if daemonHasMuteList == nil { _ = try await status() }
        // Still nil: the connection dropped after the status reply.
        guard let hasMuteList = daemonHasMuteList else { throw Self.unreachable }
        guard hasMuteList else {
            throw XPCError(code: .unavailable, message: "The daemon does not support the mute list.")
        }
        let authorization = try await authorize(ids.modifyRight)
        let data = XPCCodec.encode(edit)
        return try await call([MuteEntry].self) { service, reply in
            service.editMuteList(data, authorization: authorization, reply: reply)
        }
    }

    func uninstall() async throws(XPCError) {
        let authorization = try await authorize(ids.modifyRight)
        _ = try await call(AgentIPC.Empty.self) { service, reply in
            service.uninstall(authorization: authorization, reply: reply)
        }
    }

    func cancelUninstall() async throws(XPCError) {
        _ = try await call(AgentIPC.Empty.self) { service, reply in service.cancelUninstall(reply) }
    }

    func ruleHits() async throws(XPCError) -> [RuleHits] {
        try await call([RuleHits].self) { service, reply in service.ruleHits(reply) }
    }

    /// Delivers the initial full snapshot and then every pushed update to `onUpdate`.
    func subscribeLive(allUsers: Bool, onUpdate: @escaping @MainActor (LiveUpdate) -> Void) async throws(XPCError) {
        let full = try await readCall(LiveUpdate.self, allUsers: allUsers) { service, authorization, reply in
            service.subscribeLive(allUsers: allUsers, authorization: authorization, reply: reply)
        }
        liveHandler = onUpdate
        onUpdate(full)
    }

    func unsubscribeLive() {
        liveHandler = nil
        guard let connection else { return }
        let log = log
        let proxy = connection.remoteObjectProxyWithErrorHandler { @Sendable error in
            log.error("unsubscribe failed: \(error.localizedDescription, privacy: .public)")
        }
        (proxy as? DaemonServiceProtocol)?.unsubscribeLive()
    }

    /// Replaces the app's prompt list with the subscribe reply, then delivers pushed opens and closes. While the
    /// connection is down, resubscribes at once and then every `promptRetryInterval` until it succeeds.
    func subscribePrompts(
        onSnapshot: @escaping @MainActor ([AskPrompt]) -> Void,
        onOpened: @escaping @MainActor (AskPrompt) -> Void,
        onClosed: @escaping @MainActor (UUID) -> Void
    ) {
        promptHandlers = PromptHandlers(onSnapshot: onSnapshot, onOpened: onOpened, onClosed: onClosed)
        retryPrompts()
    }

    func answerAsk(_ id: UUID, _ answer: AskAnswer) async throws(XPCError) {
        let data = XPCCodec.encode(AskReply(promptID: id, answer: answer))
        _ = try await call(AgentIPC.Empty.self) { service, reply in service.answerAsk(data, reply: reply) }
    }

    func history(_ range: HistoryRange, allUsers: Bool) async throws(XPCError) -> [LiveRow] {
        try await readCall([LiveRow].self, allUsers: allUsers) { service, authorization, reply in
            service.history(range.rawValue, allUsers: allUsers, authorization: authorization, reply: reply)
        }
    }

    /// Empty from a daemon without the file activity source.
    func fileHistory(_ range: HistoryRange, allUsers: Bool) async throws(XPCError) -> [FileRow] {
        if daemonHasFiles == nil { _ = try await status() }
        // Still nil: the connection dropped after the status reply.
        guard let hasFiles = daemonHasFiles else { throw Self.unreachable }
        guard hasFiles else { return [] }
        return try await readCall([FileRow].self, allUsers: allUsers) { service, authorization, reply in
            service.fileHistory(range.rawValue, allUsers: allUsers, authorization: authorization, reply: reply)
        }
    }

    /// The daemon keeps no grant for this read, so every all-users call authorizes.
    func auditEntries(allUsers: Bool) async throws(XPCError) -> [AuditEntry] {
        var authorization = Data()
        if allUsers { authorization = try await authorize(ids.readAllRight) }
        return try await call([AuditEntry].self) { service, reply in
            service.auditEntries(allUsers: allUsers, authorization: authorization, reply: reply)
        }
    }

    // MARK: Private

    /// The daemon keeps a read-all grant per connection until a call with `allUsers: false`, so `allUsers` calls
    /// authorize only when no grant is held, and re-authorize once if the daemon no longer has it.
    private func readCall<T: Codable & Sendable>(
        _ type: T.Type, allUsers: Bool,
        _ send: (DaemonServiceProtocol, Data, @escaping @Sendable (Data) -> Void) -> Void
    ) async throws(XPCError) -> T {
        guard allUsers else {
            holdsReadAllGrant = false
            return try await call(T.self) { service, reply in send(service, Data(), reply) }
        }
        if holdsReadAllGrant {
            do throws(XPCError) {
                return try await call(T.self) { service, reply in send(service, Data(), reply) }
            } catch where error.code == .notAuthorized {
                holdsReadAllGrant = false
            }
        }
        let authorization = try await authorize(ids.readAllRight)
        let value = try await call(T.self) { service, reply in send(service, authorization, reply) }
        holdsReadAllGrant = true
        return value
    }

    /// Fails if the connection dropped during the call, since the subscription went with it.
    private func requestPrompts() async throws(XPCError) {
        let drops = self.drops
        let prompts = try await call([AskPrompt].self) { service, reply in service.subscribePrompts(reply) }
        guard drops == self.drops else { throw Self.unreachable }
        promptHandlers?.onSnapshot(prompts)
    }

    private func retryPrompts() {
        guard promptRetry == nil, promptHandlers != nil else { return }
        promptRetry = Task {
            while true {
                do throws(XPCError) {
                    try await requestPrompts()
                    break
                } catch {
                    try? await Task.sleep(for: Self.promptRetryInterval)
                }
            }
            promptRetry = nil
        }
    }

    private func authorize(_ right: String) async throws(XPCError) -> Data {
        do {
            // AuthorizationCopyRights may block on the authorization service; keep it off the main actor.
            return try await Task.detached { try AuthorizationClient.externalForm(for: right) }.value
        } catch {
            throw XPCError(code: .notAuthorized, message: error.localizedDescription)
        }
    }

    private func call<T: Codable & Sendable>(
        _ type: T.Type, _ send: (DaemonServiceProtocol, @escaping @Sendable (Data) -> Void) -> Void
    ) async throws(XPCError) -> T {
        let connection = currentConnection()
        let log = log
        let result: Result<T, XPCError> = await withCheckedContinuation { continuation in
            // NSXPC calls exactly one of the error handler and the reply, on its own queue: without
            // `@Sendable` the closure would inherit main-actor isolation and trap there.
            let proxy = connection.remoteObjectProxyWithErrorHandler { @Sendable error in
                log.error("daemon call failed: \(error.localizedDescription, privacy: .public)")
                continuation.resume(returning: .failure(Self.unreachable))
            }
            guard let service = proxy as? DaemonServiceProtocol else {
                continuation.resume(
                    returning: .failure(XPCError(code: .internalError, message: "The daemon proxy has the wrong type.")))
                return
            }
            send(service) { data in continuation.resume(returning: Self.decode(T.self, from: data)) }
        }
        return try result.get()
    }

    private nonisolated static func decode<T: Codable & Sendable>(_ type: T.Type, from data: Data) -> Result<T, XPCError> {
        do throws(XPCError) {
            switch try XPCCodec.decode(XPCResponse<T>.self, from: data) {
            case .ok(let value): return .success(value)
            case .failure(let error): return .failure(error)
            }
        } catch {
            return .failure(error)
        }
    }

    private nonisolated static let unreachable = XPCError(
        code: .unavailable, message: "The SecurityAgent daemon is not reachable.")

    private func currentConnection() -> NSXPCConnection {
        if let connection { return connection }
        let connection = NSXPCConnection(machServiceName: ids.daemonMachService, options: .privileged)
        connection.setCodeSigningRequirement(ids.requirement(forSigningID: ids.daemon))
        connection.remoteObjectInterface = XPCInterfaces.daemonService()
        connection.exportedInterface = XPCInterfaces.hostAppCallback()
        let log = log
        connection.exportedObject = HostAppCallback(
            deliver: { [weak self] data in
                do throws(XPCError) {
                    let update = try XPCCodec.decode(LiveUpdate.self, from: data)
                    // A serial main-queue hop keeps pushed updates in order; separate Tasks would not.
                    DispatchQueue.main.async {
                        MainActor.assumeIsolated { self?.liveHandler?(update) }
                    }
                } catch {
                    log.error("daemon sent a malformed live update")
                }
            },
            opened: { [weak self] data in
                do throws(XPCError) {
                    let prompt = try XPCCodec.decode(AskPrompt.self, from: data)
                    DispatchQueue.main.async {
                        MainActor.assumeIsolated { self?.promptHandlers?.onOpened(prompt) }
                    }
                } catch {
                    log.error("daemon sent a malformed ask prompt")
                }
            },
            closed: { [weak self] id in
                guard let id = UUID(uuidString: id) else {
                    log.error("daemon closed an ask prompt with a malformed id")
                    return
                }
                DispatchQueue.main.async {
                    MainActor.assumeIsolated { self?.promptHandlers?.onClosed(id) }
                }
            },
            blocked: { [weak self] data in
                do throws(XPCError) {
                    let blocks = try XPCCodec.decode([DecisionEvent].self, from: data)
                    DispatchQueue.main.async {
                        MainActor.assumeIsolated { self?.onBlocked?(blocks) }
                    }
                } catch {
                    log.error("daemon sent malformed block notices")
                }
            })
        let id = ObjectIdentifier(connection)
        let drop: @Sendable () -> Void = { [weak self] in
            Task { @MainActor in self?.drop(id) }
        }
        connection.invalidationHandler = drop
        connection.interruptionHandler = drop
        connection.activate()
        self.connection = connection
        return connection
    }

    /// Ignores handlers of a connection that was already replaced.
    private func drop(_ id: ObjectIdentifier) {
        guard let connection, ObjectIdentifier(connection) == id else { return }
        self.connection = nil
        connection.invalidate()
        drops += 1
        holdsReadAllGrant = false
        daemonHasFiles = nil
        daemonHasMuteList = nil
        retryPrompts()
    }
}

private final class HostAppCallback: NSObject, HostAppCallbackProtocol, Sendable {
    private let deliver: @Sendable (Data) -> Void
    private let opened: @Sendable (Data) -> Void
    private let closed: @Sendable (String) -> Void
    private let blockNotices: @Sendable (Data) -> Void

    init(
        deliver: @escaping @Sendable (Data) -> Void, opened: @escaping @Sendable (Data) -> Void,
        closed: @escaping @Sendable (String) -> Void, blocked: @escaping @Sendable (Data) -> Void
    ) {
        self.deliver = deliver
        self.opened = opened
        self.closed = closed
        self.blockNotices = blocked
    }

    func liveUpdate(_ data: Data) {
        deliver(data)
    }

    func askOpened(_ data: Data) {
        opened(data)
    }

    func askClosed(_ id: String) {
        closed(id)
    }

    func blocked(_ data: Data) {
        blockNotices(data)
    }
}
