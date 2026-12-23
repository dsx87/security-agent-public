import FlowAggregation
import Foundation
import PolicyEngine
import PolicyModel

public struct PolicySnapshot: Codable, Sendable, Equatable {
    public var revision: UInt64
    public var policies: [Policy]

    public init(revision: UInt64, policies: [Policy]) {
        self.revision = revision
        self.policies = policies
    }
}

public struct FilterHello: Codable, Sendable {
    public var appliedRevision: UInt64?
    public var pid: Int32
    public var lastStopReason: String?
    /// Whether the provider is between `startFilter` and `stopFilter`; the process outlives a disabled filter. Nil from
    /// an extension that predates the field.
    public var filterRunning: Bool?

    public init(appliedRevision: UInt64?, pid: Int32, lastStopReason: String?, filterRunning: Bool? = nil) {
        self.appliedRevision = appliedRevision
        self.pid = pid
        self.lastStopReason = lastStopReason
        self.filterRunning = filterRunning
    }
}

public struct DaemonStatus: Codable, Sendable {
    public var version: String
    public var snapshotRevision: UInt64
    public var extensionConnected: Bool
    public var extensionAppliedRevision: UInt64?
    public var lastExtensionContact: Date?
    public var lastFilterStopReason: String?
    /// Nil from a daemon that predates the setting.
    public var historyRetentionHours: Int?
    /// Nil from a daemon without the file activity source.
    public var activity: ActivityStatus?
    /// The user's mute entries, without the built-in list. Nil from a daemon without the setting.
    public var muteList: [MuteEntry]?

    public init(
        version: String, snapshotRevision: UInt64, extensionConnected: Bool, extensionAppliedRevision: UInt64?,
        lastExtensionContact: Date?, lastFilterStopReason: String?
    ) {
        self.version = version
        self.snapshotRevision = snapshotRevision
        self.extensionConnected = extensionConnected
        self.extensionAppliedRevision = extensionAppliedRevision
        self.lastExtensionContact = lastExtensionContact
        self.lastFilterStopReason = lastFilterStopReason
    }
}

/// The file activity source's health. The counters run since the daemon started.
public struct ActivityStatus: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable {
        case starting, running, degraded, noFullDiskAccess
    }

    public var state: State
    /// The last exit or launch failure.
    public var detail: String?
    public var restarts: UInt64
    public var decodeFailures: UInt64

    public init(state: State, detail: String?, restarts: UInt64, decodeFailures: UInt64) {
        self.state = state
        self.detail = detail
        self.restarts = restarts
        self.decodeFailures = decodeFailures
    }
}

public typealias LiveRow = FlowDelta

public struct LiveUpdate: Codable, Sendable {
    public var rows: [LiveRow]
    public var isFullSnapshot: Bool
    /// Nil from a daemon without the file activity source.
    public var files: [FileRow]?

    public init(rows: [LiveRow], isFullSnapshot: Bool, files: [FileRow]? = nil) {
        self.rows = rows
        self.isFullSnapshot = isFullSnapshot
        self.files = files
    }
}

public enum DecisionKind: String, Codable, Sendable {
    case blocked, askAllowed, askBlocked, askTimedOutAllowed, askTimedOutBlocked
}

public struct AuditCount: Codable, Sendable, Equatable {
    public var rule: RuleRef
    public var count: UInt64

    public init(rule: RuleRef, count: UInt64) {
        self.rule = rule
        self.count = count
    }
}

/// A rule's hit counters: `enforced` decisions and `audit` would-have matches.
public struct RuleHits: Codable, Sendable, Equatable {
    public var policyID: UUID
    public var ruleID: String
    public var enforced: UInt64
    public var audit: UInt64
    public var lastAt: Date

    public init(policyID: UUID, ruleID: String, enforced: UInt64, audit: UInt64, lastAt: Date) {
        self.policyID = policyID
        self.ruleID = ruleID
        self.enforced = enforced
        self.audit = audit
        self.lastAt = lastAt
    }
}

/// An enforced decision on one flow (a block or an ask outcome).
public struct DecisionEvent: Codable, Sendable, Equatable {
    public var at: Date
    public var key: FlowKey
    public var kind: DecisionKind
    public var rule: RuleRef

    public init(at: Date, key: FlowKey, kind: DecisionKind, rule: RuleRef) {
        self.at = at
        self.key = key
        self.kind = kind
        self.rule = rule
    }
}

public struct FilterReport: Codable, Sendable, Equatable {
    /// The engine's `now` when the report was built.
    public var at: Date
    public var deltas: [FlowDelta]
    public var decisions: [DecisionEvent]
    public var auditCounts: [AuditCount]

    public init(at: Date, deltas: [FlowDelta], decisions: [DecisionEvent], auditCounts: [AuditCount]) {
        self.at = at
        self.deltas = deltas
        self.decisions = decisions
        self.auditCounts = auditCounts
    }

    public var isEmpty: Bool { deltas.isEmpty && decisions.isEmpty && auditCounts.isEmpty }
}

public struct AskPrompt: Codable, Sendable, Equatable, Identifiable {
    public var id: UUID
    public var origin: FlowOrigin
    public var destination: String
    public var port: Int
    public var rule: RuleRef
    public var timeoutSeconds: Int
    public var defaultAnswer: AskAnswer
    public var openedAt: Date

    public init(
        id: UUID, origin: FlowOrigin, destination: String, port: Int, rule: RuleRef, timeoutSeconds: Int,
        defaultAnswer: AskAnswer, openedAt: Date
    ) {
        self.id = id
        self.origin = origin
        self.destination = destination
        self.port = port
        self.rule = rule
        self.timeoutSeconds = timeoutSeconds
        self.defaultAnswer = defaultAnswer
        self.openedAt = openedAt
    }
}

public struct AskReply: Codable, Sendable, Equatable {
    public var promptID: UUID
    public var answer: AskAnswer

    public init(promptID: UUID, answer: AskAnswer) {
        self.promptID = promptID
        self.answer = answer
    }
}

/// One change to a stored policy, sent to `editPolicy`.
public enum PolicyEdit: Codable, Sendable, Equatable {
    case setEnabled(policy: UUID, enabled: Bool)
    /// Network rules only; file rules must stay audit.
    case setRuleAudit(policy: UUID, rule: String, audit: Bool)
    /// From either rule list.
    case deleteRule(policy: UUID, rule: String)
    case addNetworkRule(policy: UUID, rule: NetworkRule)
    case addFileRule(policy: UUID, rule: FileRule)
    /// Rejected when a policy with this id exists.
    case createPolicy(Policy)

    public var policyID: UUID {
        switch self {
        case .setEnabled(let id, _), .setRuleAudit(let id, _, _), .deleteRule(let id, _), .addNetworkRule(let id, _),
             .addFileRule(let id, _): id
        case .createPolicy(let policy): policy.id
        }
    }
}

/// A user entry in the file activity mute list. `name` is for display only: two app entries are equal when their
/// targets are.
public enum MuteEntry: Codable, Sendable, Equatable {
    case path(String)
    case app(TargetMatch, name: String)

    private static let maxBytes = 1_024
    private static let maxNameBytes = 256

    public var isValid: Bool {
        switch self {
        case .path(let pattern):
            return pattern.utf8.count <= Self.maxBytes && PathGlob(pattern) != nil
        case .app(let target, let name):
            guard name.utf8.count <= Self.maxNameBytes else { return false }
            switch target {
            case .signed(let signingID, let teamID):
                return Self.isValidField(signingID) && Self.isValidField(teamID)
            case .platform(let signingID):
                return Self.isValidField(signingID)
            case .path(let path, let cdhash):
                return Self.isValidField(path) && path.hasPrefix("/") && cdhash == nil
            }
        }
    }

    private enum CodingKeys: String, CodingKey {
        case path, app, name
    }

    /// Stored as `{"path":"…"}` or `{"app":{…target…},"name":"…"}`; the shape is fixed so saved settings outlive
    /// case renames.
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if let pattern = try c.decodeIfPresent(String.self, forKey: .path) {
            self = .path(pattern)
        } else {
            self = try .app(c.decode(TargetMatch.self, forKey: .app), name: c.decode(String.self, forKey: .name))
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .path(let pattern):
            try c.encode(pattern, forKey: .path)
        case .app(let target, let name):
            try c.encode(target, forKey: .app)
            try c.encode(name, forKey: .name)
        }
    }

    public static func == (lhs: MuteEntry, rhs: MuteEntry) -> Bool {
        switch (lhs, rhs) {
        case (.path(let a), .path(let b)): a == b
        case (.app(let a, _), .app(let b, _)): a == b
        default: false
        }
    }

    private static func isValidField(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= maxBytes
    }
}

/// One change to the mute list, sent to `editMuteList`: entries to remove, then entries to add.
public struct MuteListEdit: Codable, Sendable {
    public var add: [MuteEntry]
    public var remove: [MuteEntry]

    public init(add: [MuteEntry] = [], remove: [MuteEntry] = []) {
        self.add = add
        self.remove = remove
    }
}

public enum HistoryRange: String, Codable, Sendable, CaseIterable {
    case fiveMinutes = "5m", oneHour = "1h", day = "24h"

    public var seconds: TimeInterval {
        switch self {
        case .fiveMinutes: 300
        case .oneHour: 3_600
        case .day: 86_400
        }
    }
}

public enum AuditResult: String, Codable, Sendable, CaseIterable {
    case ok, denied, failed
}

/// One audit-log entry as stored. A nil `actorUID` is the daemon itself.
public struct AuditEntry: Codable, Sendable, Equatable {
    public var seq: Int64
    public var at: Date
    public var actorUID: UInt32?
    public var actorName: String?
    public var authenticatedAs: String?
    public var action: String
    public var target: String?
    public var revBefore: Int?
    public var revAfter: Int?
    public var result: AuditResult
    /// The stored JSON text.
    public var detail: String

    public init(
        seq: Int64, at: Date, actorUID: UInt32?, actorName: String?, authenticatedAs: String?, action: String,
        target: String?, revBefore: Int?, revAfter: Int?, result: AuditResult, detail: String
    ) {
        self.seq = seq
        self.at = at
        self.actorUID = actorUID
        self.actorName = actorName
        self.authenticatedAs = authenticatedAs
        self.action = action
        self.target = target
        self.revBefore = revBefore
        self.revAfter = revAfter
        self.result = result
        self.detail = detail
    }

    public static func exportJSON(_ entries: [AuditEntry]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(entries)
    }
}

public enum AuditKind: String, Codable, Sendable, CaseIterable {
    case policy, settings, protection, other

    public static func of(action: String) -> AuditKind {
        switch action {
        case "import", "create", "edit", "delete", "enable", "disable", "enforce", "audit", "importPolicy",
             "deletePolicy", "editPolicy":
            .policy
        case "setHistoryRetention", "editMuteList":
            .settings
        case "daemonStart", "daemonStop", "daemonUncleanStop", "filterStopped", "filterStarted", "auditLogReset",
             "uninstall", "uninstallCancelled", "fullDiskAccessLost", "fullDiskAccessRestored":
            .protection
        default:
            .other
        }
    }
}

public struct Empty: Codable, Sendable {
    public init() {}

    // Synthesized decoding would accept any JSON value; only an object is a valid `Empty`.
    public init(from decoder: any Decoder) throws {
        _ = try decoder.container(keyedBy: AnyKey.self)
    }

    private struct AnyKey: CodingKey {
        var stringValue: String
        var intValue: Int? { nil }
        init(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { nil }
    }
}

public enum XPCResponse<T: Codable & Sendable>: Codable, Sendable {
    case ok(T)
    case failure(XPCError)
}

public struct XPCError: Codable, Sendable, Error, Equatable {
    public enum Code: String, Codable, Sendable {
        case notAuthorized, invalidInput, storageFailed, unavailable, internalError
    }

    public var code: Code
    public var message: String

    public init(code: Code, message: String) {
        self.code = code
        self.message = message
    }
}
