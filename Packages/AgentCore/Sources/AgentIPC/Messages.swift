import FlowAggregation
import Foundation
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

    public init(appliedRevision: UInt64?, pid: Int32, lastStopReason: String?) {
        self.appliedRevision = appliedRevision
        self.pid = pid
        self.lastStopReason = lastStopReason
    }
}

public struct DaemonStatus: Codable, Sendable {
    public var version: String
    public var snapshotRevision: UInt64
    public var extensionConnected: Bool
    public var extensionAppliedRevision: UInt64?
    public var lastExtensionContact: Date?
    public var lastFilterStopReason: String?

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

public struct LiveRow: Codable, Sendable, Equatable {
    public var key: FlowKey
    public var stats: FlowStats

    public init(key: FlowKey, stats: FlowStats) {
        self.key = key
        self.stats = stats
    }
}

public struct LiveUpdate: Codable, Sendable {
    public var rows: [LiveRow]
    public var isFullSnapshot: Bool

    public init(rows: [LiveRow], isFullSnapshot: Bool) {
        self.rows = rows
        self.isFullSnapshot = isFullSnapshot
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
