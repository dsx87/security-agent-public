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
    /// `data` is a `PolicyEdit`; replies `XPCResponse<Policy>` with the stored policy.
    func editPolicy(_ data: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Replies `XPCResponse<LiveUpdate>`. `authorization` is empty unless `allUsers`.
    func subscribeLive(allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    func unsubscribeLive()
    /// Replies `XPCResponse<[AskPrompt]>`: the prompts open for the caller.
    func subscribePrompts(_ reply: @escaping @Sendable (Data) -> Void)
    /// `data` is an `AskReply`; replies `XPCResponse<Empty>`.
    func answerAsk(_ data: Data, reply: @escaping @Sendable (Data) -> Void)
    /// `range` is a `HistoryRange` raw value; replies `XPCResponse<[LiveRow]>`. `authorization` is empty unless
    /// `allUsers`.
    func history(_ range: String, allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    /// As `history`, for file activity; replies `XPCResponse<[FileRow]>`. Only a daemon whose `DaemonStatus.activity`
    /// is set exports it.
    func fileHistory(_ range: String, allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Replies `XPCResponse<[RuleHits]>`, empty when the daemon has no history.
    func ruleHits(_ reply: @escaping @Sendable (Data) -> Void)
    /// Replies `XPCResponse<[AuditEntry]>`, newest first. `authorization` is empty unless `allUsers`.
    func auditEntries(allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    /// `hours` is 1–72; replies `XPCResponse<Empty>`.
    func setHistoryRetention(_ hours: Int, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    /// `data` is a `MuteListEdit`; replies `XPCResponse<[MuteEntry]>` with the stored user entries. Only a daemon whose
    /// `DaemonStatus.muteList` is set exports it.
    func editMuteList(_ data: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Arms deletion of the daemon's data at its next stop, for this connection; replies `XPCResponse<Empty>`.
    func uninstall(authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Disarms this connection's uninstall, if any; replies `XPCResponse<Empty>`.
    func cancelUninstall(_ reply: @escaping @Sendable (Data) -> Void)
}

/// Daemon → host app, exported by the app on the same connection.
@objc public protocol HostAppCallbackProtocol {
    /// `data` is a `LiveUpdate`.
    func liveUpdate(_ data: Data)
    /// `data` is an `AskPrompt`.
    func askOpened(_ data: Data)
    /// `id` is the prompt's UUID string.
    func askClosed(_ id: String)
    /// `data` is a `[DecisionEvent]` of enforced blocks on the user's flows.
    func blocked(_ data: Data)
}

/// Daemon → extension, exported by the extension on its Mach service.
@objc public protocol FilterServiceProtocol {
    /// Replies `XPCResponse<FilterHello>`.
    func register(_ reply: @escaping @Sendable (Data) -> Void)
    /// `data` is a `PolicySnapshot`; replies `XPCResponse<Empty>`.
    func applySnapshot(_ data: Data, reply: @escaping @Sendable (Data) -> Void)
    /// `data` is an `AskReply`; replies `XPCResponse<Empty>`, or `.invalidInput` when the prompt is no longer open.
    func answerAsk(_ data: Data, reply: @escaping @Sendable (Data) -> Void)
}

/// Extension → daemon, exported by the daemon on the extension's connection.
@objc public protocol FilterEventsProtocol {
    /// `data` is a `FilterReport`.
    func report(_ data: Data)
    /// `data` is an `AskPrompt`.
    func askOpened(_ data: Data)
    /// `id` is the prompt's UUID string.
    func askClosed(_ id: String)
    func filterStopping(_ reason: String)
    /// Sent from `startFilter`: re-enabling the filter keeps the same process and connection, so no new `register`.
    func filterStarting()
}

public enum XPCInterfaces {
    public static func daemonService() -> NSXPCInterface { NSXPCInterface(with: DaemonServiceProtocol.self) }
    public static func hostAppCallback() -> NSXPCInterface { NSXPCInterface(with: HostAppCallbackProtocol.self) }
    public static func filterService() -> NSXPCInterface { NSXPCInterface(with: FilterServiceProtocol.self) }
    public static func filterEvents() -> NSXPCInterface { NSXPCInterface(with: FilterEventsProtocol.self) }
}
