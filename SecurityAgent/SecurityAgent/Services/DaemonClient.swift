import AgentIPC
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

    init(ids: AgentIdentifiers) {
        self.ids = ids
        log = Logger(subsystem: ids.prefix, category: "app")
    }

    func status() async throws(XPCError) -> DaemonStatus {
        try await call(DaemonStatus.self) { service, reply in service.status(reply) }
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

    /// Delivers the initial full snapshot and then every pushed update to `onUpdate`.
    func subscribeLive(allUsers: Bool, onUpdate: @escaping @MainActor (LiveUpdate) -> Void) async throws(XPCError) {
        let authorization = allUsers ? try await authorize(ids.readAllRight) : Data()
        let full = try await call(LiveUpdate.self) { service, reply in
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

    // MARK: Private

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
        connection.exportedObject = HostAppCallback(log: log) { [weak self] data in
            do throws(XPCError) {
                let update = try XPCCodec.decode(LiveUpdate.self, from: data)
                // A serial main-queue hop keeps pushed updates in order; separate Tasks would not.
                DispatchQueue.main.async {
                    MainActor.assumeIsolated { self?.liveHandler?(update) }
                }
            } catch {
                log.error("daemon sent a malformed live update")
            }
        }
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
    }
}

private final class HostAppCallback: NSObject, HostAppCallbackProtocol, Sendable {
    private let log: Logger
    private let deliver: @Sendable (Data) -> Void

    init(log: Logger, deliver: @escaping @Sendable (Data) -> Void) {
        self.log = log
        self.deliver = deliver
    }

    func liveUpdate(_ data: Data) {
        deliver(data)
    }

    func askOpened(_ data: Data) {
        log.info("daemon opened an ask prompt, which is not supported yet")
    }

    func askClosed(_ id: String) {
        log.info("daemon closed an ask prompt, which is not supported yet")
    }
}
