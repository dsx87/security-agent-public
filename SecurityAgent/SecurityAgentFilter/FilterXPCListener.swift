import AgentIPC
import FilterCore
import FlowAggregation
import Foundation
import os

/// Serves `FilterServiceProtocol` to the daemon. The listener's code-signing requirement rejects any other peer
/// before this delegate is asked.
final class FilterXPCListener: NSObject, NSXPCListenerDelegate, FilterServiceProtocol, Sendable {
    private let engine: FilterEngine
    private let link: DaemonLink
    private let snapshotURL: URL

    init(engine: FilterEngine, link: DaemonLink, snapshotURL: URL) {
        self.engine = engine
        self.link = link
        self.snapshotURL = snapshotURL
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        newConnection.exportedInterface = XPCInterfaces.filterService()
        newConnection.exportedObject = self
        newConnection.remoteObjectInterface = XPCInterfaces.filterEvents()
        let id = ObjectIdentifier(newConnection)
        newConnection.invalidationHandler = { [link] in link.disconnected(id) }
        newConnection.activate()
        link.connected(newConnection)
        filterLog.info("daemon connected")
        return true
    }

    func register(_ reply: @escaping @Sendable (Data) -> Void) {
        let revision = engine.appliedRevision
        link.withRunning { running in
            let hello = FilterHello(
                appliedRevision: revision, pid: getpid(), lastStopReason: nil, filterRunning: running)
            reply(XPCCodec.encode(XPCResponse.ok(hello)))
        }
        // A restarted daemon has lost the prompts that are still open here.
        link.resendPrompts { [engine] in engine.openPrompts() }
    }

    /// Enforces the snapshot even when it cannot be saved; a restart then falls back to the older file.
    func applySnapshot(_ data: Data, reply: @escaping @Sendable (Data) -> Void) {
        let snapshot: PolicySnapshot
        do throws(XPCError) {
            snapshot = try XPCCodec.decode(PolicySnapshot.self, from: data)
        } catch {
            filterLog.error("daemon sent a malformed policy snapshot")
            reply(XPCCodec.encode(XPCResponse<Empty>.failure(error)))
            return
        }
        do {
            try FileManager.default.createDirectory(
                at: snapshotURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try SnapshotFile.save(snapshot, to: snapshotURL)
        } catch {
            filterLog.error("could not save policy snapshot revision \(snapshot.revision)")
            filterLog.debug("snapshot save failure: \(String(describing: error), privacy: .private)")
        }
        engine.apply(snapshot)
        filterLog.info("applied policy snapshot revision \(snapshot.revision)")
        reply(XPCCodec.encode(XPCResponse.ok(Empty())))
    }

    func answerAsk(_ data: Data, reply: @escaping @Sendable (Data) -> Void) {
        let answer: AskReply
        do throws(XPCError) {
            answer = try XPCCodec.decode(AskReply.self, from: data)
        } catch {
            filterLog.error("daemon sent a malformed ask answer")
            reply(XPCCodec.encode(XPCResponse<Empty>.failure(error)))
            return
        }
        guard engine.answer(answer) else {
            reply(XPCCodec.encode(XPCResponse<Empty>.failure(
                XPCError(code: .invalidInput, message: "The prompt has already closed."))))
            return
        }
        reply(XPCCodec.encode(XPCResponse.ok(Empty())))
    }
}

/// The daemon's latest connection, used for flow events back to it. Reports wait in a capped buffer while no daemon
/// is connected and go out ahead of the next report once one is. All mutable state is confined to `queue`.
final class DaemonLink: @unchecked Sendable {
    private var buffer = ReportBuffer()
    private let queue = DispatchQueue(label: "DaemonLink")
    private var connection: NSXPCConnection?
    private var running = false

    func connected(_ new: NSXPCConnection) {
        // The old connection's invalidation handler runs later and finds it is no longer current.
        queue.sync {
            connection?.invalidate()
            connection = new
        }
    }

    func disconnected(_ id: ObjectIdentifier) {
        queue.async {
            if let connection = self.connection, ObjectIdentifier(connection) == id { self.connection = nil }
        }
    }

    func send(_ report: FilterReport) {
        queue.async { self.flush(report) }
    }

    /// Dropped while no daemon is connected; the prompt still times out to its default.
    func askOpened(_ prompt: AskPrompt) {
        queue.async { self.daemon()?.askOpened(XPCCodec.encode(prompt)) }
    }

    func askClosed(_ id: UUID) {
        queue.async { self.daemon()?.askClosed(id.uuidString) }
    }

    /// Reads the prompts on the queue, so one that closes meanwhile reaches the daemon as opened and then closed,
    /// never the other way round.
    func resendPrompts(_ prompts: @escaping @Sendable () -> [AskPrompt]) {
        queue.async {
            guard let daemon = self.daemon() else { return }
            for prompt in prompts() { daemon.askOpened(XPCCodec.encode(prompt)) }
        }
    }

    /// Runs `body` on the queue with whether the filter is between `startFilter` and `stopFilter`, so a reply sent
    /// there keeps its order with `filterStarting` and `filterStopping`.
    func withRunning(_ body: (Bool) -> Void) {
        queue.sync { body(running) }
    }

    /// Dropped while no daemon is connected; its `register` then reports the running state.
    func starting() {
        queue.async {
            self.running = true
            self.daemon()?.filterStarting()
        }
    }

    /// Returns once the messages are queued on the connection.
    func stopping(_ reason: String, report: FilterReport) {
        queue.sync {
            running = false
            daemon()?.filterStopping(reason)
            flush(report)
        }
    }

    // MARK: Queue-confined

    private func flush(_ report: FilterReport) {
        guard let daemon = daemon() else {
            buffer.append(report)
            return
        }
        for buffered in buffer.takeAll() { daemon.report(XPCCodec.encode(buffered)) }
        if !report.isEmpty { daemon.report(XPCCodec.encode(report)) }
    }

    private func daemon() -> FilterEventsProtocol? {
        guard let connection else { return nil }
        let proxy = connection.remoteObjectProxyWithErrorHandler { error in
            filterLog.error("daemon call failed: \(error.localizedDescription, privacy: .public)")
        }
        guard let daemon = proxy as? FilterEventsProtocol else {
            filterLog.error("daemon proxy does not conform to FilterEventsProtocol")
            return nil
        }
        return daemon
    }
}
