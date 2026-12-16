import AgentIPC
import DaemonCore
import FlowAggregation
import Foundation
import os

/// Accepts host-app connections; the listener has already checked the peer's code-signing requirement.
final class DaemonListenerDelegate: NSObject, NSXPCListenerDelegate {
    private let commands: DaemonCommands
    private let live: LiveState
    private let files: LiveTable<FileKey, FileStats>
    private let link: ExtensionLink
    private let activity: any ActivitySource
    private let prompts: PromptHub
    private let history: HistoryStore?
    private let ids: AgentIdentifiers
    private let version: String

    init(
        commands: DaemonCommands, live: LiveState, files: LiveTable<FileKey, FileStats>, link: ExtensionLink,
        activity: any ActivitySource, prompts: PromptHub, history: HistoryStore?, ids: AgentIdentifiers, version: String
    ) {
        self.commands = commands
        self.live = live
        self.files = files
        self.link = link
        self.activity = activity
        self.prompts = prompts
        self.history = history
        self.ids = ids
        self.version = version
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        let service = DaemonXPCService(
            connection: newConnection, commands: commands, live: live, files: files, link: link, activity: activity,
            prompts: prompts, history: history, ids: ids, version: version)
        newConnection.exportedInterface = XPCInterfaces.daemonService()
        newConnection.exportedObject = service
        newConnection.remoteObjectInterface = XPCInterfaces.hostAppCallback()
        // Strong: the cleanup (prompt unsubscribe, uninstall cancel) must run even if the connection has already
        // released its exported object. No cycle: the service holds the connection weakly.
        newConnection.invalidationHandler = { service.connectionInvalidated() }
        newConnection.activate()
        return true
    }
}

/// One per host-app connection. The live subscription and read access are confined to `queue`; prompt pushes go
/// through `promptQueue`, which an interactive authorization check on `queue` cannot hold up.
final class DaemonXPCService: NSObject, DaemonServiceProtocol, @unchecked Sendable {
    private weak var connection: NSXPCConnection?
    private let callerUID: UInt32
    private let caller: AuditActor
    private let commands: DaemonCommands
    private let live: LiveState
    private let files: LiveTable<FileKey, FileStats>
    private let link: ExtensionLink
    private let activity: any ActivitySource
    private let prompts: PromptHub
    private let promptSubscriber: AskRelay.Subscriber
    private let history: HistoryStore?
    private let version: String
    private let queue: DispatchQueue
    private let promptQueue: DispatchQueue
    /// Import, delete and edit wait here on the admin dialog, so they don't hold the connection's delivery queue and
    /// block `answerAsk` from the same app.
    private let adminQueue: DispatchQueue

    private var access: ConnectionAccess

    private var timer: DispatchSourceTimer?
    private var viewer: Viewer?
    private var sequence: UInt64 = 0
    private var fileSequence: UInt64 = 0
    private var ticks = 0

    /// `LiveState.changes` cannot report evicted rows; a periodic full snapshot lets the subscriber drop them.
    private static let fullSnapshotEveryTicks = 30

    init(
        connection: NSXPCConnection, commands: DaemonCommands, live: LiveState, files: LiveTable<FileKey, FileStats>,
        link: ExtensionLink, activity: any ActivitySource, prompts: PromptHub, history: HistoryStore?,
        ids: AgentIdentifiers, version: String
    ) {
        self.connection = connection
        callerUID = connection.effectiveUserIdentifier
        caller = AuditActor(uid: callerUID, name: Self.userName(callerUID), authenticatedAs: nil)
        self.commands = commands
        self.live = live
        self.files = files
        self.link = link
        self.activity = activity
        self.prompts = prompts
        promptSubscriber = prompts.newSubscriber()
        self.history = history
        self.version = version
        queue = DispatchQueue(label: ids.prefix + ".live-push")
        promptQueue = DispatchQueue(label: ids.prefix + ".prompt-push")
        adminQueue = DispatchQueue(label: ids.prefix + ".admin")
        access = ConnectionAccess(caller: caller)
    }

    func status(_ reply: @escaping @Sendable (Data) -> Void) {
        var status = link.status(version: version)
        status.historyRetentionHours = commands.historyRetentionHours
        status.activity = activity.status
        reply(XPCCodec.encode(XPCResponse.ok(status)))
    }

    func listPolicies(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(commands.listPolicies()))
    }

    func importPolicy(_ json: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        adminQueue.async {
            reply(XPCCodec.encode(self.commands.importPolicy(json: json, authorization: authorization, caller: self.caller)))
        }
    }

    func deletePolicy(_ id: String, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        adminQueue.async {
            reply(XPCCodec.encode(self.commands.deletePolicy(id: id, authorization: authorization, caller: self.caller)))
        }
    }

    func editPolicy(_ data: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        adminQueue.async {
            reply(XPCCodec.encode(self.commands.editPolicy(data, authorization: authorization, caller: self.caller)))
        }
    }

    func subscribeLive(allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        queue.async {
            switch self.access.viewer(allUsers: allUsers, authorization: authorization, commands: self.commands) {
            case .failure(let error):
                reply(XPCCodec.encode(XPCResponse<LiveUpdate>.failure(error)))
            case .success(let viewer):
                self.stopPush()
                let full = self.live.changes(since: 0, for: viewer)
                let fullFiles = self.files.changes(since: 0, for: viewer)
                self.viewer = viewer
                self.sequence = full.latest
                self.fileSequence = fullFiles.latest
                reply(XPCCodec.encode(XPCResponse.ok(
                    LiveUpdate(rows: full.rows, isFullSnapshot: true, files: fullFiles.rows))))
                self.startPush()
            }
        }
    }

    func unsubscribeLive() {
        queue.async { self.stopPush() }
    }

    /// The app drops pushes that arrive before this reply. Pushes are queued on `promptQueue` only once the relay
    /// knows the subscriber, so they run after this block has replied.
    func subscribePrompts(_ reply: @escaping @Sendable (Data) -> Void) {
        promptQueue.async {
            let open = self.prompts.subscribe(self, as: self.promptSubscriber, uid: self.callerUID)
            reply(XPCCodec.encode(XPCResponse.ok(open)))
        }
    }

    /// On `promptQueue`, apart from the admin dialogs on `adminQueue`.
    func answerAsk(_ data: Data, reply: @escaping @Sendable (Data) -> Void) {
        promptQueue.async {
            let answer: AskReply
            do throws(XPCError) {
                answer = try XPCCodec.decode(AskReply.self, from: data)
            } catch {
                reply(XPCCodec.encode(XPCResponse<Empty>.failure(error)))
                return
            }
            // `mayAnswer` first: a prompt closing between the two checks must read as closed, not as someone else's.
            guard self.prompts.relay.mayAnswer(answer.promptID, uid: self.callerUID) else {
                let error = self.prompts.relay.isOpen(answer.promptID)
                    ? XPCError(code: .notAuthorized, message: "Not authorized.")
                    : XPCError(code: .invalidInput, message: "The prompt has already closed.")
                reply(XPCCodec.encode(XPCResponse<Empty>.failure(error)))
                return
            }
            self.link.answer(answer) { response in reply(XPCCodec.encode(response)) }
        }
    }

    func history(_ range: String, allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        guard let range = HistoryRange(rawValue: range) else {
            reply(XPCCodec.encode(XPCResponse<[LiveRow]>.failure(
                XPCError(code: .invalidInput, message: "Unknown history range."))))
            return
        }
        queue.async {
            switch self.access.viewer(allUsers: allUsers, authorization: authorization, commands: self.commands) {
            case .failure(let error):
                reply(XPCCodec.encode(XPCResponse<[LiveRow]>.failure(error)))
            case .success(let viewer):
                reply(XPCCodec.encode(self.historyRows { try $0.rows(range, now: Date(), for: viewer) }))
            }
        }
    }

    func fileHistory(_ range: String, allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        guard let range = HistoryRange(rawValue: range) else {
            reply(XPCCodec.encode(XPCResponse<[FileRow]>.failure(
                XPCError(code: .invalidInput, message: "Unknown history range."))))
            return
        }
        queue.async {
            switch self.access.viewer(allUsers: allUsers, authorization: authorization, commands: self.commands) {
            case .failure(let error):
                reply(XPCCodec.encode(XPCResponse<[FileRow]>.failure(error)))
            case .success(let viewer):
                reply(XPCCodec.encode(self.historyRows { try $0.fileRows(range, now: Date(), for: viewer) }))
            }
        }
    }

    func ruleHits(_ reply: @escaping @Sendable (Data) -> Void) {
        guard let history else {
            reply(XPCCodec.encode(XPCResponse<[RuleHits]>.ok([])))
            return
        }
        do {
            reply(XPCCodec.encode(XPCResponse.ok(try history.ruleHits())))
        } catch {
            daemonLog.error("could not read rule hits")
            daemonLog.debug("rule hits read failure: \(String(describing: error), privacy: .private)")
            reply(XPCCodec.encode(XPCResponse<[RuleHits]>.failure(
                XPCError(code: .unavailable, message: "Rule hits are not available."))))
        }
    }

    /// On `adminQueue`: an all-users call waits on the admin dialog every time.
    func auditEntries(allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        adminQueue.async {
            reply(XPCCodec.encode(
                self.commands.auditEntries(caller: self.caller, allUsers: allUsers, authorization: authorization)))
        }
    }

    func setHistoryRetention(_ hours: Int, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        adminQueue.async {
            reply(XPCCodec.encode(
                self.commands.setHistoryRetention(hours, authorization: authorization, caller: self.caller)))
        }
    }

    /// The uninstall is armed for this connection, so its loss can disarm it.
    func uninstall(authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        adminQueue.async {
            reply(XPCCodec.encode(self.commands.uninstall(
                caller: self.caller, owner: self.promptSubscriber, authorization: authorization)))
        }
    }

    func cancelUninstall(_ reply: @escaping @Sendable (Data) -> Void) {
        adminQueue.async {
            self.commands.cancelUninstall(owner: self.promptSubscriber)
            reply(XPCCodec.encode(XPCResponse.ok(Empty())))
        }
    }

    /// The cancel goes on the serial `adminQueue`, after any uninstall still waiting on the admin dialog, so a dead
    /// connection never leaves one armed.
    func connectionInvalidated() {
        queue.async { self.stopPush() }
        promptQueue.async { self.prompts.unsubscribe(self.promptSubscriber) }
        adminQueue.async { self.commands.cancelUninstall(owner: self.promptSubscriber) }
    }

    func pushAskOpened(_ prompt: Data) {
        promptQueue.async { self.appProxy(operation: "ask prompt")?.askOpened(prompt) }
    }

    func pushAskClosed(_ id: UUID) {
        promptQueue.async { self.appProxy(operation: "ask close")?.askClosed(id.uuidString) }
    }

    func pushBlocked(_ blocks: Data) {
        promptQueue.async { self.appProxy(operation: "block notice")?.blocked(blocks) }
    }

    private func historyRows<Row: Codable & Sendable>(_ read: (HistoryStore) throws -> [Row]) -> XPCResponse<[Row]> {
        guard let history else {
            return .failure(XPCError(code: .unavailable, message: "History is not available."))
        }
        do {
            return .ok(try read(history))
        } catch {
            daemonLog.error("could not read history")
            daemonLog.debug("history read failure: \(String(describing: error), privacy: .private)")
            return .failure(XPCError(code: .unavailable, message: "History is not available."))
        }
    }

    private static func userName(_ uid: uid_t) -> String? {
        var entry = passwd()
        var result: UnsafeMutablePointer<passwd>?
        var buffer = [CChar](repeating: 0, count: max(sysconf(_SC_GETPW_R_SIZE_MAX), 1024))
        // `entry`'s strings point into `buffer`, so they are read while the buffer is pinned.
        return buffer.withUnsafeMutableBufferPointer { storage in
            guard getpwuid_r(uid, &entry, storage.baseAddress, storage.count, &result) == 0, result != nil,
                  let name = entry.pw_name
            else { return nil }
            return String(cString: name)
        }
    }

    private func appProxy(operation: String) -> HostAppCallbackProtocol? {
        guard let connection else { return nil }
        let proxy = connection.remoteObjectProxyWithErrorHandler { error in
            daemonLog.error("\(operation, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
        }
        guard let app = proxy as? HostAppCallbackProtocol else {
            daemonLog.error("host app proxy does not conform to HostAppCallbackProtocol")
            return nil
        }
        return app
    }

    // MARK: Queue-confined

    private func startPush() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1))
        timer.setEventHandler { [weak self] in self?.tick() }
        timer.activate()
        self.timer = timer
    }

    private func stopPush() {
        timer?.cancel()
        timer = nil
        viewer = nil
        ticks = 0
    }

    private func tick() {
        guard let viewer, connection != nil else { return }
        ticks += 1
        let isFull = ticks % Self.fullSnapshotEveryTicks == 0
        let update = live.changes(since: isFull ? 0 : sequence, for: viewer)
        let fileUpdate = files.changes(since: isFull ? 0 : fileSequence, for: viewer)
        sequence = update.latest
        fileSequence = fileUpdate.latest
        guard isFull || !update.rows.isEmpty || !fileUpdate.rows.isEmpty else { return }
        appProxy(operation: "live update")?.liveUpdate(XPCCodec.encode(
            LiveUpdate(rows: update.rows, isFullSnapshot: isFull, files: fileUpdate.rows)))
    }
}
