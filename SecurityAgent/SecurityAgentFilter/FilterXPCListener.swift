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
        let hello = FilterHello(appliedRevision: engine.appliedRevision, pid: getpid(), lastStopReason: nil)
        reply(XPCCodec.encode(XPCResponse.ok(hello)))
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
}

/// The daemon's latest connection, used for flow events back to it. Deltas wait in a capped buffer while no daemon
/// is connected and go out ahead of the next batch once one is. All mutable state is confined to `queue`.
final class DaemonLink: @unchecked Sendable {
    private var buffer = DeltaBuffer()
    private let queue = DispatchQueue(label: "DaemonLink")
    private var connection: NSXPCConnection?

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

    func send(_ batch: [FlowDelta]) {
        queue.async { self.flush(batch) }
    }

    /// Returns once the messages are queued on the connection.
    func stopping(_ reason: String, deltas: [FlowDelta]) {
        queue.sync {
            daemon()?.filterStopping(reason)
            flush(deltas)
        }
    }

    // MARK: Queue-confined

    private func flush(_ batch: [FlowDelta]) {
        guard let daemon = daemon() else {
            if !batch.isEmpty { buffer.append(batch) }
            return
        }
        for buffered in buffer.takeAll() { daemon.flowDeltas(XPCCodec.encode(buffered)) }
        if !batch.isEmpty { daemon.flowDeltas(XPCCodec.encode(batch)) }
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
