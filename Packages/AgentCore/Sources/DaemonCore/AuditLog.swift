import Foundation
import Synchronization

/// Who made a change. `uid == nil` is the daemon itself.
public struct AuditActor: Codable, Sendable, Equatable {
    public var uid: UInt32?
    public var name: String?
    /// The administrator who authenticated the authorization, when it names one.
    public var authenticatedAs: String?

    public init(uid: UInt32?, name: String?, authenticatedAs: String?) {
        self.uid = uid
        self.name = name
        self.authenticatedAs = authenticatedAs
    }
}

public enum AuditResult: String, Sendable {
    case ok, denied, failed
}

public struct AuditDraft: Sendable {
    public var actor: AuditActor
    public var action: String
    public var target: String?
    public var revBefore: Int?
    public var revAfter: Int?
    public var result: AuditResult
    /// Stored verbatim as the entry's `detail` text.
    public var detail: Data

    public init(
        actor: AuditActor, action: String, target: String?, revBefore: Int?, revAfter: Int?, result: AuditResult,
        detail: Data
    ) {
        self.actor = actor
        self.action = action
        self.target = target
        self.revBefore = revBefore
        self.revAfter = revAfter
        self.result = result
        self.detail = detail
    }
}

public protocol AuditRecording: Sendable {
    func append(_ draft: AuditDraft, at: Date) throws
}

public enum AuditLogError: Error {
    case unavailable
}

/// The daemon's append-only audit log (`user_version` 1, WAL, `synchronous = FULL`). Entries are only appended, and
/// removed by `prune` once older than 90 days. A file that SQLite cannot read, has another schema version or fails
/// `quick_check` is renamed to `<name>.<UTC timestamp>` (never deleted) and a new log starts with an `auditLogReset`
/// entry from the system.
public final class AuditLog: AuditRecording {
    static let retention: TimeInterval = 90 * 86_400
    private static let schema = """
        CREATE TABLE entries(
            seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, actor_uid INTEGER, actor_name TEXT,
            authenticated_as TEXT, action TEXT NOT NULL, target TEXT, rev_before INTEGER, rev_after INTEGER,
            result TEXT NOT NULL, detail TEXT NOT NULL);
        """

    private let connection: Mutex<SQLiteConnection>

    /// Creates the parent directory with mode 0700 if needed and restricts it to 0700.
    public init(url: URL) throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        do {
            connection = Mutex(try Self.open(url))
        } catch SQLiteError.unusable {
            let now = Date()
            try Self.moveAside(url, now: now)
            daemonLog.error("audit log was unreadable or had an unknown schema version; moved it aside")
            connection = Mutex(try Self.open(url))
            try append(
                AuditDraft(
                    actor: AuditActor(uid: nil, name: nil, authenticatedAs: nil), action: "auditLogReset", target: nil, revBefore: nil,
                    revAfter: nil, result: .ok, detail: Data("{}".utf8)),
                at: now)
        }
    }

    public func append(_ draft: AuditDraft, at: Date) throws {
        let at = try unixSeconds(at)
        let actor = draft.actor
        let values: [SQLValue] = [
            .real(at), actor.uid.map { .int(Int64($0)) } ?? .null, actor.name.map(SQLValue.text) ?? .null,
            actor.authenticatedAs.map(SQLValue.text) ?? .null, .text(draft.action), draft.target.map(SQLValue.text) ?? .null,
            draft.revBefore.map { .int(Int64($0)) } ?? .null, draft.revAfter.map { .int(Int64($0)) } ?? .null,
            .text(draft.result.rawValue), .textBytes(draft.detail),
        ]
        try connection.withLock { db in
            try db.run(
                """
                INSERT INTO entries(at, actor_uid, actor_name, authenticated_as, action, target, rev_before, rev_after,
                                    result, detail)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                """,
                values)
        }
    }

    /// Deletes entries older than 90 days before `now`; an entry exactly 90 days old stays.
    public func prune(now: Date) throws {
        let cutoff = try unixSeconds(now) - Self.retention
        try connection.withLock { db in
            try db.run("DELETE FROM entries WHERE at < ?1", [.real(cutoff)])
        }
    }

    private static func open(_ url: URL) throws -> SQLiteConnection {
        try SQLiteConnection.open(url, schema: schema, version: 1, synchronous: .full)
    }

    /// Renames the file and any `-wal`/`-shm` beside it to an unused `<name>.<timestamp>[.<n>]`, keeping them paired.
    private static func moveAside(_ url: URL, now: Date) throws {
        let files = FileManager.default
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withYear, .withMonth, .withDay, .withTime, .withTimeZone]
        let stamp = url.path + "." + formatter.string(from: now)
        var aside = stamp
        var n = 1
        while ["", "-wal", "-shm"].contains(where: { files.fileExists(atPath: aside + $0) }) {
            n += 1
            aside = stamp + ".\(n)"
        }
        try files.moveItem(atPath: url.path, toPath: aside)
        for suffix in ["-wal", "-shm"] where files.fileExists(atPath: url.path + suffix) {
            try files.moveItem(atPath: url.path + suffix, toPath: aside + suffix)
        }
    }
}

/// Used when the audit log cannot be opened, so every change fails rather than going unrecorded.
public struct UnavailableAuditLog: AuditRecording {
    public init() {}

    public func append(_ draft: AuditDraft, at: Date) throws {
        throw AuditLogError.unavailable
    }
}
