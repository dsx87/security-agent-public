import AgentIPC
import FlowAggregation
import Foundation
import PolicyEngine
import SQLite3
import Synchronization

/// The daemon's SQLite history (`user_version` 1, WAL): one-minute flow buckets, enforced decision records and per-rule
/// hit counters. Every `record` is one transaction. A file SQLite cannot read, or one with another schema version, is
/// moved aside to `<name>.old` and recreated.
public final class HistoryStore: Sendable {
    private let connection: Mutex<Connection>
    private let retention: TimeInterval
    private let decisionLimit: Int64
    private let keysPerOriginMinute: Int64
    private let rowLimit: Int64
    private let bucketRowLimit: Int64

    public init(
        url: URL, retention: TimeInterval = 86_400, decisionLimit: Int = 100_000, keysPerOriginMinute: Int = 200,
        rowLimit: Int = 20_000, bucketRowLimit: Int = 500_000
    ) throws {
        self.retention = retention
        self.decisionLimit = Int64(decisionLimit)
        self.keysPerOriginMinute = Int64(keysPerOriginMinute)
        self.rowLimit = Int64(rowLimit)
        self.bucketRowLimit = Int64(bucketRowLimit)
        let opened: Connection
        do {
            opened = try Connection.open(url)
        } catch HistoryStoreError.unusable {
            try Self.moveAside(url)
            daemonLog.error("history database was unreadable or had an unknown schema version; moved it aside")
            opened = try Connection.open(url)
        }
        connection = Mutex(opened)
    }

    public func record(_ report: FilterReport, now: Date) throws {
        try connection.withLock { db in
            try db.transaction {
                let encoder = JSONEncoder()
                encoder.outputFormatting = .sortedKeys
                var origins: [FlowOrigin: Int64] = [:]
                let at = try unixSeconds(report.at)
                for delta in report.deltas {
                    let originID = try db.originID(delta.key.origin, encoder: encoder, cache: &origins)
                    try db.addBucket(delta, originID: originID, keyLimit: keysPerOriginMinute)
                }
                for decision in report.decisions {
                    let originID = try db.originID(decision.key.origin, encoder: encoder, cache: &origins)
                    try db.addDecision(decision, originID: originID)
                    try db.addRuleHits(decision.rule, enforced: 1, audit: 0, at: at)
                }
                for count in report.auditCounts {
                    try db.addRuleHits(count.rule, enforced: 0, audit: Int64(clamping: count.count), at: at)
                }
                try db.capDecisions(decisionLimit)
                if try db.capBuckets(bucketRowLimit, windowStart: now.timeIntervalSince1970 - retention) {
                    daemonLog.info("history reached its bucket row limit and dropped minutes inside the retention window")
                }
            }
        }
    }

    /// Rows merged per key over the range, most recent `last_seen` first, at most `rowLimit`.
    public func rows(_ range: HistoryRange, now: Date, for viewer: Viewer) throws -> [LiveRow] {
        let cutoff = try unixSeconds(now) - range.seconds
        let cutoffMinute = try unixMinute(cutoff)
        let uid: SQLValue = switch viewer {
        case .admin: .null
        case .user(let uid): .int(Int64(uid))
        }
        return try connection.withLock { db in
            var origins: [Int64: FlowOrigin?] = [:]
            return try db.query(
                """
                SELECT b.origin_id, o.origin, b.endpoint, b.port, b.transport, b.direction,
                       CAST(total(b.bytes_out) AS INTEGER), CAST(total(b.bytes_in) AS INTEGER),
                       CAST(total(b.allowed) AS INTEGER), CAST(total(b.blocked) AS INTEGER),
                       CAST(total(b.would_block) AS INTEGER), min(b.first_seen), max(b.last_seen)
                FROM flow_buckets b JOIN origins o ON o.id = b.origin_id
                WHERE b.minute >= ?1 AND b.last_seen >= ?2 AND (?3 IS NULL OR o.uid = ?3)
                GROUP BY b.origin_id, b.endpoint, b.port, b.transport, b.direction
                ORDER BY max(b.last_seen) DESC
                LIMIT ?4
                """,
                [.int(cutoffMinute), .real(cutoff), uid, .int(rowLimit)]
            ) { row -> LiveRow? in
                guard let originID = row.int(0) else { return nil }
                if origins[originID] == nil {
                    origins[originID] = row.text(1).flatMap { try? JSONDecoder().decode(FlowOrigin.self, from: Data($0.utf8)) }
                }
                guard let origin = origins[originID] ?? nil, let endpoint = row.text(2), let port = row.int(3),
                      let transport = row.text(4).flatMap(FlowTransport.init(rawValue:)),
                      let direction = row.text(5).flatMap(FlowDirection.init(rawValue:)),
                      let first = row.real(11), let last = row.real(12)
                else { return nil }
                func counter(_ column: Int32) -> UInt64 { UInt64(clamping: row.int(column) ?? 0) }
                return LiveRow(
                    key: FlowKey(origin: origin, endpoint: endpoint, port: Int(port), transport: transport, direction: direction),
                    stats: FlowStats(
                        bytesOut: counter(6), bytesIn: counter(7), allowedFlows: counter(8), blockedFlows: counter(9),
                        wouldBlockFlows: counter(10), firstSeen: Date(timeIntervalSince1970: first),
                        lastSeen: Date(timeIntervalSince1970: last)))
            }
        }
    }

    /// Deletes buckets and decisions older than `now - retention`, then origins nothing refers to. `rule_hits` stay.
    public func prune(now: Date) throws {
        let cutoff = try unixSeconds(now) - retention
        let cutoffMinute = try unixMinute(cutoff)
        try connection.withLock { db in
            try db.transaction {
                try db.run("DELETE FROM flow_buckets WHERE minute <= ?1 AND last_seen < ?2", [.int(cutoffMinute), .real(cutoff)])
                db.bucketRows -= db.changes
                try db.run("DELETE FROM decisions WHERE at < ?1", [.real(cutoff)])
                db.decisionRows -= db.changes
                try db.run(
                    """
                    DELETE FROM origins
                    WHERE id NOT IN (SELECT origin_id FROM flow_buckets) AND id NOT IN (SELECT origin_id FROM decisions)
                    """)
            }
        }
    }

    private static func moveAside(_ url: URL) throws {
        let files = FileManager.default
        let old = url.path + ".old"
        for suffix in ["", "-wal", "-shm"] { try? files.removeItem(atPath: old + suffix) }
        try files.moveItem(atPath: url.path, toPath: old)
        for suffix in ["-wal", "-shm"] { try? files.removeItem(atPath: url.path + suffix) }
    }
}

private enum HistoryStoreError: Error {
    case sqlite(code: Int32, message: String)
    case unusable
    case invalidTime

    var isCorruption: Bool {
        if case .sqlite(let code, _) = self { code == SQLITE_CORRUPT || code == SQLITE_NOTADB } else { false }
    }
}

private func unixSeconds(_ date: Date) throws -> Double {
    let value = date.timeIntervalSince1970
    guard value.isFinite else { throw HistoryStoreError.invalidTime }
    return value
}

private func unixMinute(_ seconds: Double) throws -> Int64 {
    guard let minute = Int64(exactly: (seconds / 60).rounded(.down)) else { throw HistoryStoreError.invalidTime }
    return minute
}

private enum SQLValue {
    case int(Int64), real(Double), text(String), null
}

private struct Row {
    let statement: OpaquePointer

    func int(_ column: Int32) -> Int64? {
        isNull(column) ? nil : sqlite3_column_int64(statement, column)
    }

    func real(_ column: Int32) -> Double? {
        isNull(column) ? nil : sqlite3_column_double(statement, column)
    }

    func text(_ column: Int32) -> String? {
        guard let bytes = sqlite3_column_text(statement, column) else { return nil }
        let count = Int(sqlite3_column_bytes(statement, column))
        return String(decoding: UnsafeRawBufferPointer(start: bytes, count: count), as: UTF8.self)
    }

    private func isNull(_ column: Int32) -> Bool { sqlite3_column_type(statement, column) == SQLITE_NULL }
}

/// One SQLite handle. Not thread-safe; `HistoryStore` only touches it under its mutex.
private final class Connection {
    private static let schemaVersion: Int64 = 1
    private static let schema = """
        CREATE TABLE origins(id INTEGER PRIMARY KEY, origin TEXT UNIQUE NOT NULL, uid INTEGER NOT NULL);
        CREATE TABLE flow_buckets(
            minute INTEGER NOT NULL, origin_id INTEGER NOT NULL, endpoint TEXT NOT NULL, port INTEGER NOT NULL,
            transport TEXT NOT NULL, direction TEXT NOT NULL,
            bytes_out INTEGER NOT NULL, bytes_in INTEGER NOT NULL, allowed INTEGER NOT NULL, blocked INTEGER NOT NULL,
            would_block INTEGER NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
            PRIMARY KEY(minute, origin_id, endpoint, port, transport, direction));
        CREATE TABLE decisions(
            id INTEGER PRIMARY KEY, at REAL NOT NULL, origin_id INTEGER NOT NULL, endpoint TEXT NOT NULL,
            port INTEGER NOT NULL, transport TEXT NOT NULL, direction TEXT NOT NULL, kind TEXT NOT NULL,
            policy_id TEXT NOT NULL, policy_name TEXT NOT NULL, rule_id TEXT NOT NULL);
        CREATE INDEX decisions_at ON decisions(at);
        CREATE TABLE rule_hits(
            policy_id TEXT NOT NULL, rule_id TEXT NOT NULL, enforced INTEGER NOT NULL, audit INTEGER NOT NULL,
            last_at REAL NOT NULL, PRIMARY KEY(policy_id, rule_id));
        PRAGMA user_version = 1;
        """

    private let db: OpaquePointer
    private var statements: [String: OpaquePointer] = [:]
    // Kept in memory so the caps need no count(*) scan per record; restored when a transaction rolls back.
    var bucketRows: Int64 = 0
    var decisionRows: Int64 = 0

    private init(_ db: OpaquePointer) { self.db = db }

    deinit {
        for statement in statements.values { sqlite3_finalize(statement) }
        sqlite3_close_v2(db)
    }

    var changes: Int64 { sqlite3_changes64(db) }

    static func open(_ url: URL) throws -> Connection {
        try restrictMode(url)
        var handle: OpaquePointer?
        let code = sqlite3_open_v2(url.path, &handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, nil)
        guard let handle else { throw HistoryStoreError.sqlite(code: code, message: "no handle") }
        let connection = Connection(handle)
        guard code == SQLITE_OK else { throw connection.error(code) }
        do {
            try connection.prepare()
        } catch let error as HistoryStoreError where error.isCorruption {
            throw HistoryStoreError.unusable
        }
        return connection
    }

    /// SQLite gives `-wal` and `-shm` the main file's mode, so the main file must be 0600 before SQLite opens it.
    private static func restrictMode(_ url: URL) throws {
        let files = FileManager.default
        if !files.fileExists(atPath: url.path),
           !files.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600]) {
            throw CocoaError(.fileWriteUnknown)
        }
        for suffix in ["", "-wal", "-shm"] where files.fileExists(atPath: url.path + suffix) {
            try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path + suffix)
        }
    }

    // Reads the version before switching to WAL, so a file that gets moved aside is left as it was.
    private func prepare() throws {
        let version = try scalar("PRAGMA user_version")
        let objects = try scalar("SELECT count(*) FROM sqlite_master")
        guard version == Self.schemaVersion || (version == 0 && objects == 0) else { throw HistoryStoreError.unusable }
        // Catches damage past the header that a failed record or prune reported; about 0.15 s on a full 500 000-row file.
        if version == Self.schemaVersion, try query("PRAGMA quick_check(1)", [], { $0.text(0) }).first != "ok" {
            throw HistoryStoreError.unusable
        }
        try run("PRAGMA journal_mode = WAL")
        try run("PRAGMA synchronous = NORMAL")
        if version == 0 {
            try transaction {
                guard sqlite3_exec(db, Self.schema, nil, nil, nil) == SQLITE_OK else { throw error(sqlite3_errcode(db)) }
            }
        }
        bucketRows = try scalar("SELECT count(*) FROM flow_buckets")
        decisionRows = try scalar("SELECT count(*) FROM decisions")
    }

    func transaction(_ body: () throws -> Void) throws {
        let counts = (bucketRows, decisionRows)
        try run("BEGIN IMMEDIATE")
        do {
            try body()
            try run("COMMIT")
        } catch {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            (bucketRows, decisionRows) = counts
            if let failure = error as? HistoryStoreError, failure.isCorruption {
                daemonLog.error("history database is corrupt; it will be moved aside on the next start")
            }
            throw error
        }
    }

    func originID(_ origin: FlowOrigin, encoder: JSONEncoder, cache: inout [FlowOrigin: Int64]) throws -> Int64 {
        if let id = cache[origin] { return id }
        let json = try encoder.encode(origin)
        guard let id = try query(
            """
            INSERT INTO origins(origin, uid) VALUES (?1, ?2)
            ON CONFLICT(origin) DO UPDATE SET uid = excluded.uid RETURNING id
            """,
            [.text(String(decoding: json, as: UTF8.self)), .int(Int64(origin.process.uid))], { $0.int(0) }
        ).first else { throw HistoryStoreError.sqlite(code: SQLITE_INTERNAL, message: "origin upsert returned no id") }
        cache[origin] = id
        return id
    }

    /// Adds `delta` to the bucket of its `lastSeen` minute. A key beyond `keyLimit` named keys of its origin and
    /// minute, or one already folded, goes to the origin's `(other)` key, which uses no quota.
    func addBucket(_ delta: FlowDelta, originID: Int64, keyLimit: Int64) throws {
        let first = try unixSeconds(delta.stats.firstSeen)
        let last = try unixSeconds(delta.stats.lastSeen)
        let minute = try unixMinute(last)
        let other = delta.key.folded.endpoint
        var key = delta.key.endpoint == other ? delta.key.folded : delta.key
        var exists = try bucketExists(minute, originID, key)
        if !exists, key.endpoint != other,
           try scalar(
               "SELECT count(*) FROM flow_buckets WHERE minute = ?1 AND origin_id = ?2 AND endpoint <> ?3",
               [.int(minute), .int(originID), .text(other)]) >= keyLimit {
            key = key.folded
            exists = try bucketExists(minute, originID, key)
        }
        let stats = delta.stats
        try run(
            """
            INSERT INTO flow_buckets(minute, origin_id, endpoint, port, transport, direction,
                                     bytes_out, bytes_in, allowed, blocked, would_block, first_seen, last_seen)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ON CONFLICT(minute, origin_id, endpoint, port, transport, direction) DO UPDATE SET
                bytes_out = CASE WHEN bytes_out > 9223372036854775807 - excluded.bytes_out
                            THEN 9223372036854775807 ELSE bytes_out + excluded.bytes_out END,
                bytes_in = CASE WHEN bytes_in > 9223372036854775807 - excluded.bytes_in
                           THEN 9223372036854775807 ELSE bytes_in + excluded.bytes_in END,
                allowed = CASE WHEN allowed > 9223372036854775807 - excluded.allowed
                          THEN 9223372036854775807 ELSE allowed + excluded.allowed END,
                blocked = CASE WHEN blocked > 9223372036854775807 - excluded.blocked
                          THEN 9223372036854775807 ELSE blocked + excluded.blocked END,
                would_block = CASE WHEN would_block > 9223372036854775807 - excluded.would_block
                              THEN 9223372036854775807 ELSE would_block + excluded.would_block END,
                first_seen = min(first_seen, excluded.first_seen),
                last_seen = max(last_seen, excluded.last_seen)
            """,
            [
                .int(minute), .int(originID), .text(key.endpoint), .int(Int64(key.port)), .text(key.transport.rawValue),
                .text(key.direction.rawValue), .int(Int64(clamping: stats.bytesOut)), .int(Int64(clamping: stats.bytesIn)),
                .int(Int64(clamping: stats.allowedFlows)), .int(Int64(clamping: stats.blockedFlows)),
                .int(Int64(clamping: stats.wouldBlockFlows)), .real(first), .real(last),
            ])
        if !exists { bucketRows += 1 }
    }

    private func bucketExists(_ minute: Int64, _ originID: Int64, _ key: FlowKey) throws -> Bool {
        try !query(
            """
            SELECT 1 FROM flow_buckets
            WHERE minute = ?1 AND origin_id = ?2 AND endpoint = ?3 AND port = ?4 AND transport = ?5 AND direction = ?6
            """,
            [
                .int(minute), .int(originID), .text(key.endpoint), .int(Int64(key.port)), .text(key.transport.rawValue),
                .text(key.direction.rawValue),
            ], { $0.int(0) }
        ).isEmpty
    }

    func addDecision(_ decision: DecisionEvent, originID: Int64) throws {
        let key = decision.key
        try run(
            """
            INSERT INTO decisions(at, origin_id, endpoint, port, transport, direction, kind, policy_id, policy_name, rule_id)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            """,
            [
                .real(try unixSeconds(decision.at)), .int(originID), .text(key.endpoint), .int(Int64(key.port)),
                .text(key.transport.rawValue), .text(key.direction.rawValue), .text(decision.kind.rawValue),
                .text(decision.rule.policyID.uuidString), .text(decision.rule.policyName), .text(decision.rule.ruleID),
            ])
        decisionRows += 1
    }

    func addRuleHits(_ rule: RuleRef, enforced: Int64, audit: Int64, at: Double) throws {
        try run(
            """
            INSERT INTO rule_hits(policy_id, rule_id, enforced, audit, last_at) VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(policy_id, rule_id) DO UPDATE SET
                enforced = CASE WHEN enforced > 9223372036854775807 - excluded.enforced
                           THEN 9223372036854775807 ELSE enforced + excluded.enforced END,
                audit = CASE WHEN audit > 9223372036854775807 - excluded.audit
                        THEN 9223372036854775807 ELSE audit + excluded.audit END,
                last_at = excluded.last_at
            """,
            [.text(rule.policyID.uuidString), .text(rule.ruleID), .int(enforced), .int(audit), .real(at)])
    }

    func capDecisions(_ limit: Int64) throws {
        guard decisionRows > limit else { return }
        try run(
            "DELETE FROM decisions WHERE id IN (SELECT id FROM decisions ORDER BY at, id LIMIT ?1)",
            [.int(decisionRows - limit)])
        decisionRows -= changes
    }

    /// Deletes whole minutes, oldest first, until at most `limit` buckets remain. Returns whether a deleted minute
    /// reached past `windowStart`.
    func capBuckets(_ limit: Int64, windowStart: Double) throws -> Bool {
        var cutIntoWindow = false
        while bucketRows > limit, let minute = try query("SELECT min(minute) FROM flow_buckets", [], { $0.int(0) }).first {
            try run("DELETE FROM flow_buckets WHERE minute = ?1", [.int(minute)])
            bucketRows -= changes
            if Double(minute) * 60 + 60 > windowStart { cutIntoWindow = true }
        }
        return cutIntoWindow
    }

    func run(_ sql: String, _ values: [SQLValue] = []) throws {
        _ = try query(sql, values) { _ -> Void? in nil }
    }

    private func scalar(_ sql: String, _ values: [SQLValue] = []) throws -> Int64 {
        try query(sql, values) { $0.int(0) }.first ?? 0
    }

    /// Runs `sql` to completion with `values` bound to `?1`, `?2`, …, keeping the non-nil results of `row`. Each
    /// distinct `sql` is prepared once and kept until the connection closes.
    func query<T>(_ sql: String, _ values: [SQLValue], _ row: (Row) -> T?) throws -> [T] {
        let statement = try statement(sql)
        defer {
            sqlite3_reset(statement)
            sqlite3_clear_bindings(statement)
        }
        // SQLITE_TRANSIENT: SQLite copies the bytes before the call returns.
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        for (index, value) in values.enumerated() {
            let position = Int32(index + 1)
            let bound = switch value {
            case .int(let number): sqlite3_bind_int64(statement, position, number)
            case .real(let number): sqlite3_bind_double(statement, position, number)
            case .text(let text):
                sqlite3_bind_text64(statement, position, text, sqlite3_uint64(text.utf8.count), transient, UInt8(SQLITE_UTF8))
            case .null: sqlite3_bind_null(statement, position)
            }
            guard bound == SQLITE_OK else { throw error(bound) }
        }
        var result: [T] = []
        while true {
            let step = sqlite3_step(statement)
            if step == SQLITE_DONE { return result }
            guard step == SQLITE_ROW else { throw error(step) }
            if let value = row(Row(statement: statement)) { result.append(value) }
        }
    }

    private func statement(_ sql: String) throws -> OpaquePointer {
        if let cached = statements[sql] { return cached }
        var statement: OpaquePointer?
        let prepared = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard prepared == SQLITE_OK, let statement else {
            let failure = error(prepared)
            sqlite3_finalize(statement)
            throw failure
        }
        statements[sql] = statement
        return statement
    }

    private func error(_ code: Int32) -> HistoryStoreError {
        .sqlite(code: code & 0xFF, message: String(cString: sqlite3_errmsg(db)))
    }
}
