import AgentIPC
import DaemonCore
import FlowAggregation
import Foundation
import os

/// The daemon's connection to the filter extension: pushes policy snapshots, receives flow deltas, and reconnects
/// with backoff. All mutable state is confined to `queue`.
final class ExtensionLink: NSObject, FilterEventsProtocol, @unchecked Sendable {
    private let ids: AgentIdentifiers
    private let snapshots: SnapshotState
    private let live: LiveState
    private let log: Logger
    private let queue: DispatchQueue

    private var connection: NSXPCConnection?
    private var generation: UInt64 = 0
    private var registered = false
    private var backoffSeconds = 1
    private var appliedRevision: UInt64?
    private var lastContact: Date?
    private var lastStopReason: String?

    private static let maxBackoffSeconds = 30

    init(ids: AgentIdentifiers, snapshots: SnapshotState, live: LiveState) {
        self.ids = ids
        self.snapshots = snapshots
        self.live = live
        log = Logger(subsystem: ids.prefix, category: "daemon")
        queue = DispatchQueue(label: ids.prefix + ".extension-link")
    }

    func start() {
        queue.async { self.connect() }
    }

    /// Called under DaemonCommands' mutation lock, so it only schedules the send.
    func snapshotPublished() {
        queue.async { self.sendCurrentSnapshot() }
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

    func flowDeltas(_ data: Data) {
        do throws(XPCError) {
            live.merge(try XPCCodec.decode([FlowDelta].self, from: data))
        } catch {
            log.error("extension sent malformed flow deltas")
        }
        queue.async { self.lastContact = Date() }
    }

    func filterStopping(_ reason: String) {
        log.info("filter stopping: \(reason, privacy: .private)")
        queue.async {
            self.lastStopReason = reason
            self.lastContact = Date()
        }
    }

    // MARK: Queue-confined

    private func connect() {
        generation &+= 1
        let current = generation
        let connection = NSXPCConnection(machServiceName: ids.filterMachService, options: [])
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
            log.error("extension register failed: \(error.code.rawValue, privacy: .public): \(error.message, privacy: .private)")
            connection.invalidate()
            return
        }
        registered = true
        backoffSeconds = 1
        appliedRevision = hello.appliedRevision
        if let reason = hello.lastStopReason { lastStopReason = reason }
        log.info("extension connected, applied revision \(hello.appliedRevision.map(String.init) ?? "none", privacy: .public)")
        if hello.appliedRevision != snapshots.current.revision {
            sendCurrentSnapshot()
        }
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
                log.info("extension applied revision \(revision)")
            case .failure(let error):
                throw error
            }
        } catch {
            log.error("""
                extension did not apply revision \(revision): \
                \(error.code.rawValue, privacy: .public): \(error.message, privacy: .private)
                """)
        }
    }

    private func connectionLost(_ current: UInt64) {
        guard connectionIfCurrent(current) != nil else { return }
        connection = nil
        if registered { log.error("extension connection lost") }
        registered = false
        let delay = backoffSeconds
        backoffSeconds = min(backoffSeconds * 2, Self.maxBackoffSeconds)
        queue.asyncAfter(deadline: .now() + .seconds(delay)) { self.connect() }
    }

    private func connectionIfCurrent(_ current: UInt64) -> NSXPCConnection? {
        current == generation ? connection : nil
    }

    private func proxy(_ connection: NSXPCConnection, operation: String) -> FilterServiceProtocol? {
        let log = log
        let proxy = connection.remoteObjectProxyWithErrorHandler { error in
            log.error("extension \(operation, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
        }
        guard let filter = proxy as? FilterServiceProtocol else {
            log.error("extension proxy does not conform to FilterServiceProtocol")
            return nil
        }
        return filter
    }
}
