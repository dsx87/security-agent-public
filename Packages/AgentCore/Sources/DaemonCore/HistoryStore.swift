import AgentIPC
import FlowAggregation
import Foundation
import PolicyEngine
import PolicyModel
import SQLite3
import Synchronization

/// The daemon's SQLite history (`user_version` 3, WAL): one-minute flow and file buckets, enforced decision records and
/// per-rule hit counters. Every `record` and `recordFiles` is one transaction. A file SQLite cannot read, or one with another schema version, is
/// moved aside to `<name>.old` and recreated.
public final class HistoryStore: Sendable {
    private let connection: Mutex<Connection>
    private let decisionLimit: Int64
    private let keysPerOriginMinute: Int64
    private let rowLimit: Int64
    private let bucketRowLimit: Int64
    private let fileBucketRowLimit: Int64

    /// `keysPerOriginMinute` and `rowLimit` apply to flow and file buckets alike; `fileBucketRowLimit` is separate, so
    /// file volume never evicts flow history.
    public init(
        url: URL, retention: TimeInterval = 86_400, decisionLimit: Int = 100_000, keysPerOriginMinute: Int = 200,
        rowLimit: Int = 20_000, bucketRowLimit: Int = 500_000, fileBucketRowLimit: Int = 500_000
    ) throws {
        self.decisionLimit = Int64(decisionLimit)
        self.keysPerOriginMinute = Int64(keysPerOriginMinute)
        self.rowLimit = Int64(rowLimit)
        self.bucketRowLimit = Int64(bucketRowLimit)
        self.fileBucketRowLimit = Int64(fileBucketRowLimit)
        let opened: Connection
        do {
            opened = try Connection.open(url)
        } catch SQLiteError.unusable {
            try Self.moveAside(url)
            daemonLog.error("history database was unreadable or had an unknown schema version; moved it aside")
            opened = try Connection.open(url)
        }
        opened.retention = retention
        connection = Mutex(opened)
    }

    /// `retention` in seconds; the next `record` and `prune` use it.
    public func setRetention(_ retention: TimeInterval) {
        connection.withLock { $0.retention = retention }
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
                if try db.capBuckets(bucketRowLimit, windowStart: now.timeIntervalSince1970 - db.retention) {
                    daemonLog.info("history reached its bucket row limit and dropped minutes inside the retention window")
                }
            }
        }
    }

    /// File buckets and the audit counts of file rules, in one transaction.
    public func recordFiles(_ rows: [FileRow], auditCounts: [AuditCount], now: Date) throws {
        try connection.withLock { db in
            try db.transaction {
                let encoder = JSONEncoder()
                encoder.outputFormatting = .sortedKeys
                var origins: [FlowOrigin: Int64] = [:]
                let at = try unixSeconds(now)
                for row in rows {
                    let originID = try db.originID(row.key.origin, encoder: encoder, cache: &origins)
                    try db.addFileBucket(row, originID: originID, keyLimit: keysPerOriginMinute)
                }
                for count in auditCounts {
                    try db.addRuleHits(count.rule, enforced: 0, audit: Int64(clamping: count.count), at: at)
                }
                if try db.capFileBuckets(fileBucketRowLimit, windowStart: at - db.retention) {
                    daemonLog.info(
                        "history reached its file bucket row limit and dropped minutes inside the retention window")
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

    /// File rows merged per key over the range, most recent `last_seen` first, at most `rowLimit`.
    public func fileRows(_ range: HistoryRange, now: Date, for viewer: Viewer) throws -> [FileRow] {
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
                SELECT b.origin_id, o.origin, b.path, b.op, CAST(total(b.count) AS INTEGER),
                       CAST(total(b.would_block) AS INTEGER), min(b.first_seen), max(b.last_seen),
                       CAST(total(b.sensitive) AS INTEGER)
                FROM file_buckets b JOIN origins o ON o.id = b.origin_id
                WHERE b.minute >= ?1 AND b.last_seen >= ?2 AND (?3 IS NULL OR o.uid = ?3)
                GROUP BY b.origin_id, b.path, b.op
                ORDER BY max(b.last_seen) DESC
                LIMIT ?4
                """,
                [.int(cutoffMinute), .real(cutoff), uid, .int(rowLimit)]
            ) { row -> FileRow? in
                guard let originID = row.int(0) else { return nil }
                if origins[originID] == nil {
                    origins[originID] = row.text(1).flatMap { try? JSONDecoder().decode(FlowOrigin.self, from: Data($0.utf8)) }
                }
                guard let origin = origins[originID] ?? nil, let path = row.text(2),
                      let op = row.text(3).flatMap(FileOp.init(rawValue:)), let first = row.real(6), let last = row.real(7)
                else { return nil }
                return FileRow(
                    key: FileKey(origin: origin, path: path, op: op),
                    stats: FileStats(
                        count: UInt64(clamping: row.int(4) ?? 0), wouldBlock: UInt64(clamping: row.int(5) ?? 0),
                        sensitive: UInt64(clamping: row.int(8) ?? 0),
                        firstSeen: Date(timeIntervalSince1970: first), lastSeen: Date(timeIntervalSince1970: last)))
            }
        }
    }

    public func ruleHits() throws -> [RuleHits] {
        try connection.withLock { db in
            try db.query(
                "SELECT policy_id, rule_id, enforced, audit, last_at FROM rule_hits ORDER BY policy_id, rule_id", []
            ) { row -> RuleHits? in
                guard let policyID = row.text(0).flatMap(UUID.init(uuidString:)), let ruleID = row.text(1),
                      let enforced = row.int(2), let audit = row.int(3), let lastAt = row.real(4)
                else { return nil }
                return RuleHits(
                    policyID: policyID, ruleID: ruleID, enforced: UInt64(clamping: enforced),
                    audit: UInt64(clamping: audit), lastAt: Date(timeIntervalSince1970: lastAt))
            }
        }
    }

    public func forgetRuleHits(policyID: UUID, ruleIDs: [String]) throws {
        try connection.withLock { db in
            try db.transaction {
                for ruleID in ruleIDs {
                    try db.run(
                        "DELETE FROM rule_hits WHERE policy_id = ?1 AND rule_id = ?2",
                        [.text(policyID.uuidString), .text(ruleID)])
                }
            }
        }
    }

    /// Deletes flow and file buckets and decisions older than `now - retention`, then origins nothing refers to. `rule_hits` stay.
    public func prune(now: Date) throws {
        try connection.withLock { db in
            let cutoff = try unixSeconds(now) - db.retention
            let cutoffMinute = try unixMinute(cutoff)
            try db.transaction {
                try db.run("DELETE FROM flow_buckets WHERE minute <= ?1 AND last_seen < ?2", [.int(cutoffMinute), .real(cutoff)])
                db.bucketRows -= db.changes
                try db.run("DELETE FROM file_buckets WHERE minute <= ?1 AND last_seen < ?2", [.int(cutoffMinute), .real(cutoff)])
                db.fileBucketRows -= db.changes
                try db.run("DELETE FROM decisions WHERE at < ?1", [.real(cutoff)])
                db.decisionRows -= db.changes
                try db.run(
                    """
                    DELETE FROM origins
                    WHERE id NOT IN (SELECT origin_id FROM flow_buckets) AND id NOT IN (SELECT origin_id FROM decisions)
                        AND id NOT IN (SELECT origin_id FROM file_buckets)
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

private func unixMinute(_ seconds: Double) throws -> Int64 {
    guard let minute = Int64(exactly: (seconds / 60).rounded(.down)) else { throw SQLiteError.invalidTime }
    return minute
}

/// The history's SQLite handle with its in-memory row counters. Not thread-safe; `HistoryStore` only touches it under
/// its mutex.
private final class Connection {
    private static let schema = """
        CREATE TABLE origins(id INTEGER PRIMARY KEY, origin TEXT UNIQUE NOT NULL, uid INTEGER NOT NULL);
        CREATE TABLE flow_buckets(
            minute INTEGER NOT NULL, origin_id INTEGER NOT NULL, endpoint TEXT NOT NULL, port INTEGER NOT NULL,
            transport TEXT NOT NULL, direction TEXT NOT NULL,
            bytes_out INTEGER NOT NULL, bytes_in INTEGER NOT NULL, allowed INTEGER NOT NULL, blocked INTEGER NOT NULL,
            would_block INTEGER NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
            PRIMARY KEY(minute, origin_id, endpoint, port, transport, direction));
        CREATE TABLE file_buckets(
            minute INTEGER NOT NULL, origin_id INTEGER NOT NULL, path TEXT NOT NULL, op TEXT NOT NULL,
            count INTEGER NOT NULL, would_block INTEGER NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
            sensitive INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(minute, origin_id, path, op));
        CREATE TABLE decisions(
            id INTEGER PRIMARY KEY, at REAL NOT NULL, origin_id INTEGER NOT NULL, endpoint TEXT NOT NULL,
            port INTEGER NOT NULL, transport TEXT NOT NULL, direction TEXT NOT NULL, kind TEXT NOT NULL,
            policy_id TEXT NOT NULL, policy_name TEXT NOT NULL, rule_id TEXT NOT NULL);
        CREATE INDEX decisions_at ON decisions(at);
        CREATE TABLE rule_hits(
            policy_id TEXT NOT NULL, rule_id TEXT NOT NULL, enforced INTEGER NOT NULL, audit INTEGER NOT NULL,
            last_at REAL NOT NULL, PRIMARY KEY(policy_id, rule_id));
        """

    private let sql: SQLiteConnection
    var retention: TimeInterval = 0
    // Kept in memory so the caps need no count(*) scan per record; restored when a transaction rolls back.
    var bucketRows: Int64 = 0
    var fileBucketRows: Int64 = 0
    var decisionRows: Int64 = 0

    private init(_ sql: SQLiteConnection) { self.sql = sql }

    var changes: Int64 { sql.changes }

    static func open(_ url: URL) throws -> Connection {
        let connection = Connection(try SQLiteConnection.open(url, schema: schema, version: 3, synchronous: .normal))
        do {
            connection.bucketRows = try connection.scalar("SELECT count(*) FROM flow_buckets")
            connection.fileBucketRows = try connection.scalar("SELECT count(*) FROM file_buckets")
            connection.decisionRows = try connection.scalar("SELECT count(*) FROM decisions")
        } catch let error as SQLiteError where error.isCorruption {
            throw SQLiteError.unusable
        }
        return connection
    }

    func transaction(_ body: () throws -> Void) throws {
        let counts = (bucketRows, fileBucketRows, decisionRows)
        try sql.transaction(onRollback: { error in
            (bucketRows, fileBucketRows, decisionRows) = counts
            if let failure = error as? SQLiteError, failure.isCorruption {
                daemonLog.error("history database is corrupt; it will be moved aside on the next start")
            }
        }, body)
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
        ).first else { throw SQLiteError.sqlite(code: SQLITE_INTERNAL, message: "origin upsert returned no id") }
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

    /// Adds `row` to the bucket of its `lastSeen` minute. A path beyond `keyLimit` named paths of its origin and
    /// minute, or one already folded, goes to the origin's `(other)` path with the same op, which uses no quota.
    func addFileBucket(_ row: FileRow, originID: Int64, keyLimit: Int64) throws {
        let first = try unixSeconds(row.stats.firstSeen)
        let last = try unixSeconds(row.stats.lastSeen)
        let minute = try unixMinute(last)
        let other = row.key.folded.path
        var key = row.key.isFolded ? row.key.folded : row.key
        var exists = try fileBucketExists(minute, originID, key)
        if !exists, !key.isFolded,
           try scalar(
               "SELECT count(*) FROM file_buckets WHERE minute = ?1 AND origin_id = ?2 AND path <> ?3",
               [.int(minute), .int(originID), .text(other)]) >= keyLimit {
            key = key.folded
            exists = try fileBucketExists(minute, originID, key)
        }
        try run(
            """
            INSERT INTO file_buckets(minute, origin_id, path, op, count, would_block, first_seen, last_seen, sensitive)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT(minute, origin_id, path, op) DO UPDATE SET
                count = CASE WHEN count > 9223372036854775807 - excluded.count
                        THEN 9223372036854775807 ELSE count + excluded.count END,
                would_block = CASE WHEN would_block > 9223372036854775807 - excluded.would_block
                              THEN 9223372036854775807 ELSE would_block + excluded.would_block END,
                sensitive = CASE WHEN sensitive > 9223372036854775807 - excluded.sensitive
                            THEN 9223372036854775807 ELSE sensitive + excluded.sensitive END,
                first_seen = min(first_seen, excluded.first_seen),
                last_seen = max(last_seen, excluded.last_seen)
            """,
            [
                .int(minute), .int(originID), .text(key.path), .text(key.op.rawValue),
                .int(Int64(clamping: row.stats.count)), .int(Int64(clamping: row.stats.wouldBlock)), .real(first),
                .real(last), .int(Int64(clamping: row.stats.sensitive)),
            ])
        if !exists { fileBucketRows += 1 }
    }

    private func fileBucketExists(_ minute: Int64, _ originID: Int64, _ key: FileKey) throws -> Bool {
        try !query(
            "SELECT 1 FROM file_buckets WHERE minute = ?1 AND origin_id = ?2 AND path = ?3 AND op = ?4",
            [.int(minute), .int(originID), .text(key.path), .text(key.op.rawValue)], { $0.int(0) }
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

    /// `capBuckets` for file buckets, with its own limit and counter; flow buckets are never touched.
    func capFileBuckets(_ limit: Int64, windowStart: Double) throws -> Bool {
        var cutIntoWindow = false
        while fileBucketRows > limit,
              let minute = try query("SELECT min(minute) FROM file_buckets", [], { $0.int(0) }).first {
            try run("DELETE FROM file_buckets WHERE minute = ?1", [.int(minute)])
            fileBucketRows -= changes
            if Double(minute) * 60 + 60 > windowStart { cutIntoWindow = true }
        }
        return cutIntoWindow
    }

    func run(_ statement: String, _ values: [SQLValue] = []) throws {
        try sql.run(statement, values)
    }

    private func scalar(_ statement: String, _ values: [SQLValue] = []) throws -> Int64 {
        try sql.scalar(statement, values)
    }

    func query<T>(_ statement: String, _ values: [SQLValue], _ row: (Row) -> T?) throws -> [T] {
        try sql.query(statement, values, row)
    }
}
