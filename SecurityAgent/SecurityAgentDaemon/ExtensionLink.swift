import AgentIPC
import DaemonCore
import FlowAggregation
import Foundation
import os
import Synchronization

/// The daemon's connection to the filter extension: pushes policy snapshots, receives filter reports and ask prompts,
/// forwards ask answers, and reconnects with backoff. All mutable state is confined to `queue`.
final class ExtensionLink: NSObject, FilterEventsProtocol, @unchecked Sendable {
    private let ids: AgentIdentifiers
    private let snapshots: SnapshotState
    private let live: LiveState
    private let history: HistoryStore?
    private let prompts: PromptHub
    private let events: ProtectionEvents
    private let queue: DispatchQueue
    private let historyQueue: DispatchQueue
    /// Reports waiting on `historyQueue`.
    private let queuedHistory = Mutex(0)

    private var connection: NSXPCConnection?
    private var generation: UInt64 = 0
    private var registered = false
    private var backoffSeconds = 1
    private var appliedRevision: UInt64?
    private var lastContact: Date?
    private var lastStopReason: String?
    private var loggedMachServiceFallback = false

    private static let maxBackoffSeconds = 30
    private static let historyQueueLimit = 1_000

    init(
        ids: AgentIdentifiers, snapshots: SnapshotState, live: LiveState, history: HistoryStore?, prompts: PromptHub,
        events: ProtectionEvents
    ) {
        self.ids = ids
        self.snapshots = snapshots
        self.live = live
        self.history = history
        self.prompts = prompts
        self.events = events
        queue = DispatchQueue(label: ids.prefix + ".extension-link")
        historyQueue = DispatchQueue(label: ids.prefix + ".history", qos: .utility)
    }

    func start() {
        queue.async { self.connect() }
    }

    /// Called under DaemonCommands' mutation lock, so it only schedules the send.
    func snapshotPublished() {
        queue.async { self.sendCurrentSnapshot() }
    }

    /// Forwards a host app's answer to the extension; its failure (such as a prompt that closed) is passed on unchanged.
    func answer(_ answer: AskReply, reply: @escaping @Sendable (XPCResponse<Empty>) -> Void) {
        let data = XPCCodec.encode(answer)
        queue.async {
            let unavailable = XPCError(code: .unavailable, message: "The network filter is not connected.")
            guard self.registered, let connection = self.connection else {
                reply(.failure(unavailable))
                return
            }
            // XPC calls either the reply block or this handler, so the host app always gets one answer.
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                daemonLog.error("extension answerAsk failed: \(error.localizedDescription, privacy: .public)")
                reply(.failure(unavailable))
            }
            guard let filter = proxy as? FilterServiceProtocol else {
                daemonLog.error("extension proxy does not conform to FilterServiceProtocol")
                reply(.failure(unavailable))
                return
            }
            filter.answerAsk(data) { data in
                do throws(XPCError) {
                    reply(try XPCCodec.decode(XPCResponse<Empty>.self, from: data))
                } catch {
                    daemonLog.error("extension sent a malformed answerAsk reply")
                    reply(.failure(XPCError(code: .internalError, message: "The network filter sent a malformed reply.")))
                }
            }
        }
    }

    func status(version: String) -> DaemonStatus {
        let revision = snapshots.current.revision
        return queue.sync {
            DaemonStatus(
                version: version, snapshotRevision: revision, extensionConnected: registered,
                extensionAppliedRevision: appliedRevision, lastExtensionContact: lastContact,
                lastFilterStopReason: lastStopReason)
        }
    }

    // MARK: FilterEventsProtocol

    func report(_ data: Data) {
        do throws(XPCError) {
            let report = try XPCCodec.decode(FilterReport.self, from: data)
            live.merge(report.deltas)
            prompts.blocked(report.decisions)
            let queued = history == nil ? nil : queuedHistory.withLock { count -> Int? in
                guard count < Self.historyQueueLimit else { return nil }
                count += 1
                return count
            }
            if let history, let queued {
                if queued == Self.historyQueueLimit {
                    daemonLog.error("history writes are behind; filter reports are not recorded until they catch up")
                }
                historyQueue.async {
                    defer { self.queuedHistory.withLock { $0 -= 1 } }
                    do {
                        try history.record(report, now: Date())
                    } catch {
                        daemonLog.error("could not record a filter report in history")
                        daemonLog.debug("history record failure: \(String(describing: error), privacy: .private)")
                    }
                }
            }
        } catch {
            daemonLog.error("extension sent a malformed filter report")
        }
        queue.async { self.lastContact = Date() }
    }

    func askOpened(_ data: Data) {
        do throws(XPCError) {
            prompts.opened(try XPCCodec.decode(AskPrompt.self, from: data))
        } catch {
            daemonLog.error("extension sent a malformed ask prompt")
        }
    }

    func askClosed(_ id: String) {
        guard let id = UUID(uuidString: id) else {
            daemonLog.error("extension sent a malformed ask prompt id")
            return
        }
        prompts.closed(id)
    }

    func filterStopping(_ reason: String) {
        daemonLog.info("filter stopping: \(reason, privacy: .private)")
        queue.async {
            self.lastStopReason = reason
            self.lastContact = Date()
            self.events.filterStopped(reason: reason)
        }
    }

    func filterStarting() {
        daemonLog.info("filter starting")
        queue.async { self.events.filterStarted() }
    }

    // MARK: Queue-confined

    private func connect() {
        generation &+= 1
        let current = generation
        let connection = NSXPCConnection(machServiceName: filterMachService(), options: [])
        connection.setCodeSigningRequirement(ids.requirement(forSigningID: ids.filter))
        connection.remoteObjectInterface = XPCInterfaces.filterService()
        connection.exportedInterface = XPCInterfaces.filterEvents()
        connection.exportedObject = self
        // Interruption means the extension exited; invalidating funnels it into the single reconnect path.
        connection.interruptionHandler = { [weak self] in
            guard let self else { return }
            queue.async { self.connectionIfCurrent(current)?.invalidate() }
        }
        connection.invalidationHandler = { [weak self] in
            guard let self else { return }
            queue.async { self.connectionLost(current) }
        }
        self.connection = connection
        connection.activate()

        guard let filter = proxy(connection, operation: "register") else {
            connection.invalidate()
            return
        }
        filter.register { [weak self] data in
            guard let self else { return }
            queue.async { self.registerReplied(data, generation: current) }
        }
    }

    private func registerReplied(_ data: Data, generation current: UInt64) {
        guard let connection = connectionIfCurrent(current) else { return }
        lastContact = Date()
        let hello: FilterHello
        do throws(XPCError) {
            switch try XPCCodec.decode(XPCResponse<FilterHello>.self, from: data) {
            case .ok(let value):
                hello = value
            case .failure(let error):
                throw error
            }
        } catch {
            daemonLog.error("extension register failed: \(error.code.rawValue, privacy: .public): \(error.message, privacy: .private)")
            connection.invalidate()
            return
        }
        registered = true
        backoffSeconds = 1
        appliedRevision = hello.appliedRevision
        if let reason = hello.lastStopReason { lastStopReason = reason }
        daemonLog.info("extension connected, applied revision \(hello.appliedRevision.map(String.init) ?? "none", privacy: .public)")
        events.filterConnected(running: hello.filterRunning)
        sendCurrentSnapshot()
    }

    private func sendCurrentSnapshot() {
        guard registered, let connection, let filter = proxy(connection, operation: "applySnapshot") else { return }
        let current = generation
        let snapshot = snapshots.current
        filter.applySnapshot(XPCCodec.encode(snapshot)) { [weak self] data in
            guard let self else { return }
            queue.async { self.applyReplied(data, revision: snapshot.revision, generation: current) }
        }
    }

    private func applyReplied(_ data: Data, revision: UInt64, generation current: UInt64) {
        guard connectionIfCurrent(current) != nil else { return }
        lastContact = Date()
        do throws(XPCError) {
            switch try XPCCodec.decode(XPCResponse<Empty>.self, from: data) {
            case .ok:
                appliedRevision = revision
                daemonLog.info("extension applied revision \(revision)")
            case .failure(let error):
                throw error
            }
        } catch {
            daemonLog.error("""
                extension did not apply revision \(revision): \
                \(error.code.rawValue, privacy: .public): \(error.message, privacy: .private)
                """)
        }
    }

    private func connectionLost(_ current: UInt64) {
        guard connectionIfCurrent(current) != nil else { return }
        connection = nil
        if registered {
            daemonLog.error("extension connection lost")
            events.filterStopped(reason: "connection lost")
        }
        registered = false
        // Here rather than on register: the extension resends its open prompts right after replying to register,
        // and those can arrive before the reply is handled on `queue`.
        prompts.closeAll()
        let delay = backoffSeconds
        backoffSeconds = min(backoffSeconds * 2, Self.maxBackoffSeconds)
        queue.asyncAfter(deadline: .now() + .seconds(delay)) { self.connect() }
    }

    /// Read on every connect: the app bundle, and with it the filter's versioned name, can be replaced while we run.
    private func filterMachService() -> String {
        if let executable = Bundle.main.executableURL,
           let info = NSDictionary(contentsOf: ids.filterInfoPlistURL(daemonExecutable: executable)) as? [String: Any],
           let name = AgentIdentifiers.filterMachService(inInfo: info) {
            return name
        }
        if !loggedMachServiceFallback {
            loggedMachServiceFallback = true
            daemonLog.error("could not read the filter's Mach service name from its Info.plist; using the base name")
        }
        return ids.filterMachService
    }

    private func connectionIfCurrent(_ current: UInt64) -> NSXPCConnection? {
        current == generation ? connection : nil
    }

    private func proxy(_ connection: NSXPCConnection, operation: String) -> FilterServiceProtocol? {
        let proxy = connection.remoteObjectProxyWithErrorHandler { error in
            daemonLog.error("extension \(operation, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
        }
        guard let filter = proxy as? FilterServiceProtocol else {
            daemonLog.error("extension proxy does not conform to FilterServiceProtocol")
            return nil
        }
        return filter
    }
}
