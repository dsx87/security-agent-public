import Foundation

/// Host app → daemon, exported by the daemon on its Mach service.
@objc public protocol DaemonServiceProtocol {
    /// Replies `XPCResponse<DaemonStatus>`.
    func status(_ reply: @escaping @Sendable (Data) -> Void)
    /// Replies `XPCResponse<[Policy]>`.
    func listPolicies(_ reply: @escaping @Sendable (Data) -> Void)
    /// Replies `XPCResponse<Policy>`.
    func importPolicy(_ json: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Replies `XPCResponse<Empty>`.
    func deletePolicy(_ id: String, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Replies `XPCResponse<LiveUpdate>`. `authorization` is empty unless `allUsers`.
    func subscribeLive(allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    func unsubscribeLive()
}

/// Daemon → host app, exported by the app on the same connection.
@objc public protocol HostAppCallbackProtocol {
    /// `data` is a `LiveUpdate`.
    func liveUpdate(_ data: Data)
}

/// Daemon → extension, exported by the extension on its Mach service.
@objc public protocol FilterServiceProtocol {
    /// Replies `XPCResponse<FilterHello>`.
    func register(_ reply: @escaping @Sendable (Data) -> Void)
    /// `data` is a `PolicySnapshot`; replies `XPCResponse<Empty>`.
    func applySnapshot(_ data: Data, reply: @escaping @Sendable (Data) -> Void)
}

/// Extension → daemon, exported by the daemon on the extension's connection.
@objc public protocol FilterEventsProtocol {
    /// `data` is a `[FlowDelta]`.
    func flowDeltas(_ data: Data)
    func filterStopping(_ reason: String)
}

public enum XPCInterfaces {
    public static func daemonService() -> NSXPCInterface { NSXPCInterface(with: DaemonServiceProtocol.self) }
    public static func hostAppCallback() -> NSXPCInterface { NSXPCInterface(with: HostAppCallbackProtocol.self) }
    public static func filterService() -> NSXPCInterface { NSXPCInterface(with: FilterServiceProtocol.self) }
    public static func filterEvents() -> NSXPCInterface { NSXPCInterface(with: FilterEventsProtocol.self) }
}
