import AgentIPC
import DaemonCore
import Foundation
import os

/// Accepts host-app connections; the listener has already checked the peer's code-signing requirement.
final class DaemonListenerDelegate: NSObject, NSXPCListenerDelegate {
    private let commands: DaemonCommands
    private let live: LiveState
    private let link: ExtensionLink
    private let ids: AgentIdentifiers
    private let version: String

    init(commands: DaemonCommands, live: LiveState, link: ExtensionLink, ids: AgentIdentifiers, version: String) {
        self.commands = commands
        self.live = live
        self.link = link
        self.ids = ids
        self.version = version
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        let service = DaemonXPCService(
            connection: newConnection, commands: commands, live: live, link: link, ids: ids, version: version)
        newConnection.exportedInterface = XPCInterfaces.daemonService()
        newConnection.exportedObject = service
        newConnection.remoteObjectInterface = XPCInterfaces.hostAppCallback()
        newConnection.invalidationHandler = { [weak service] in service?.connectionInvalidated() }
        newConnection.activate()
        return true
    }
}

/// One per host-app connection. The live subscription is confined to `queue`.
final class DaemonXPCService: NSObject, DaemonServiceProtocol, @unchecked Sendable {
    private weak var connection: NSXPCConnection?
    private let callerUID: UInt32
    private let commands: DaemonCommands
    private let live: LiveState
    private let link: ExtensionLink
    private let version: String
    private let queue: DispatchQueue

    private var timer: DispatchSourceTimer?
    private var viewer: Viewer?
    private var sequence: UInt64 = 0
    private var ticks = 0

    /// `LiveState.changes` cannot report evicted rows; a periodic full snapshot lets the subscriber drop them.
    private static let fullSnapshotEveryTicks = 30

    init(
        connection: NSXPCConnection, commands: DaemonCommands, live: LiveState, link: ExtensionLink,
        ids: AgentIdentifiers, version: String
    ) {
        self.connection = connection
        callerUID = connection.effectiveUserIdentifier
        self.commands = commands
        self.live = live
        self.link = link
        self.version = version
        queue = DispatchQueue(label: ids.prefix + ".live-push")
    }

    func status(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse.ok(link.status(version: version))))
    }

    func listPolicies(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(commands.listPolicies()))
    }

    func importPolicy(_ json: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(commands.importPolicy(json: json, authorization: authorization)))
    }

    func deletePolicy(_ id: String, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(commands.deletePolicy(id: id, authorization: authorization)))
    }

    func subscribeLive(allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        switch commands.viewer(callerUID: callerUID, allUsers: allUsers, authorization: authorization) {
        case .failure(let error):
            reply(XPCCodec.encode(XPCResponse<LiveUpdate>.failure(error)))
        case .success(let viewer):
            queue.async {
                self.stopPush()
                let full = self.live.changes(since: 0, for: viewer)
                self.viewer = viewer
                self.sequence = full.latest
                reply(XPCCodec.encode(XPCResponse.ok(LiveUpdate(rows: full.rows, isFullSnapshot: true))))
                self.startPush()
            }
        }
    }

    func unsubscribeLive() {
        queue.async { self.stopPush() }
    }

    func subscribePrompts(_ reply: @escaping @Sendable (Data) -> Void) {
        daemonLog.info("subscribePrompts called, which is not supported yet")
        reply(XPCCodec.encode(XPCResponse<[AskPrompt]>.failure(Self.notSupported)))
    }

    func answerAsk(_ data: Data, reply: @escaping @Sendable (Data) -> Void) {
        daemonLog.info("answerAsk called, which is not supported yet")
        reply(XPCCodec.encode(XPCResponse<Empty>.failure(Self.notSupported)))
    }

    func history(_ range: String, allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        daemonLog.info("history called, which is not supported yet")
        reply(XPCCodec.encode(XPCResponse<[LiveRow]>.failure(Self.notSupported)))
    }

    private static let notSupported = XPCError(code: .unavailable, message: "This daemon does not support it yet.")

    func connectionInvalidated() {
        queue.async { self.stopPush() }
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
        guard let viewer, let connection else { return }
        ticks += 1
        let isFull = ticks % Self.fullSnapshotEveryTicks == 0
        let update = live.changes(since: isFull ? 0 : sequence, for: viewer)
        sequence = update.latest
        guard isFull || !update.rows.isEmpty else { return }
        let proxy = connection.remoteObjectProxyWithErrorHandler { error in
            daemonLog.error("live update failed: \(error.localizedDescription, privacy: .public)")
        }
        guard let app = proxy as? HostAppCallbackProtocol else {
            daemonLog.error("host app proxy does not conform to HostAppCallbackProtocol")
            return
        }
        app.liveUpdate(XPCCodec.encode(LiveUpdate(rows: update.rows, isFullSnapshot: isFull)))
    }
}
