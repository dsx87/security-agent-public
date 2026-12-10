import Foundation
import SQLite3

enum SQLiteError: Error {
    case sqlite(code: Int32, message: String)
    /// Unreadable, damaged, or another schema version; the owning store decides how to move it aside.
    case unusable
    case invalidTime

    var isCorruption: Bool {
        if case .sqlite(let code, _) = self { code == SQLITE_CORRUPT || code == SQLITE_NOTADB } else { false }
    }
}

func unixSeconds(_ date: Date) throws -> Double {
    let value = date.timeIntervalSince1970
    guard value.isFinite else { throw SQLiteError.invalidTime }
    return value
}

enum SQLValue {
    case int(Int64), real(Double), text(String), null
    /// Bytes bound as TEXT without UTF-8 validation, so they read back exactly as given.
    case textBytes(Data)
}

struct Row {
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

/// One SQLite handle in WAL mode. Not thread-safe; owners only touch it under a mutex.
final class SQLiteConnection {
    enum Synchronous: String {
        case normal = "NORMAL", full = "FULL"
    }

    private let db: OpaquePointer
    private var statements: [String: OpaquePointer] = [:]

    private init(_ db: OpaquePointer) { self.db = db }

    deinit {
        for statement in statements.values { sqlite3_finalize(statement) }
        sqlite3_close_v2(db)
    }

    var changes: Int64 { sqlite3_changes64(db) }

    /// Opens or creates `url` (mode 0600). An empty file gets `schema` and `version`. Throws `SQLiteError.unusable`
    /// for a file SQLite reports as damaged, one with another version, or one failing `quick_check`.
    static func open(_ url: URL, schema: String, version: Int64, synchronous: Synchronous) throws -> SQLiteConnection {
        try restrictMode(url)
        var handle: OpaquePointer?
        let code = sqlite3_open_v2(url.path, &handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, nil)
        guard let handle else { throw SQLiteError.sqlite(code: code, message: "no handle") }
        let connection = SQLiteConnection(handle)
        guard code == SQLITE_OK else { throw connection.error(code) }
        do {
            try connection.prepare(schema: schema, version: version, synchronous: synchronous)
        } catch let error as SQLiteError where error.isCorruption {
            throw SQLiteError.unusable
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
    private func prepare(schema: String, version expected: Int64, synchronous: Synchronous) throws {
        let version = try scalar("PRAGMA user_version")
        let objects = try scalar("SELECT count(*) FROM sqlite_master")
        guard version == expected || (version == 0 && objects == 0) else { throw SQLiteError.unusable }
        // Catches damage past the header that a failed write reported; about 0.15 s on a 500 000-row history file.
        if version == expected, try query("PRAGMA quick_check(1)", [], { $0.text(0) }).first != "ok" {
            throw SQLiteError.unusable
        }
        try run("PRAGMA journal_mode = WAL")
        try run("PRAGMA synchronous = \(synchronous.rawValue)")
        if version == 0 {
            try transaction {
                let sql = schema + "\nPRAGMA user_version = \(expected);"
                guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw error(sqlite3_errcode(db)) }
            }
        }
    }

    /// Runs `body` in one immediate transaction. On any error it rolls back, calls `onRollback` so the caller can
    /// restore state it changed inside `body`, and rethrows.
    func transaction(onRollback: (Error) -> Void = { _ in }, _ body: () throws -> Void) throws {
        try run("BEGIN IMMEDIATE")
        do {
            try body()
            try run("COMMIT")
        } catch {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            onRollback(error)
            throw error
        }
    }

    func run(_ sql: String, _ values: [SQLValue] = []) throws {
        _ = try query(sql, values) { _ -> Void? in nil }
    }

    func scalar(_ sql: String, _ values: [SQLValue] = []) throws -> Int64 {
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
            case .textBytes(let data):
                data.withUnsafeBytes { bytes in
                    // Empty data has no base address; a null pointer would bind NULL instead of ''.
                    guard let base = bytes.baseAddress else {
                        return sqlite3_bind_text64(statement, position, "", 0, transient, UInt8(SQLITE_UTF8))
                    }
                    return sqlite3_bind_text64(
                        statement, position, base.assumingMemoryBound(to: CChar.self), sqlite3_uint64(bytes.count),
                        transient, UInt8(SQLITE_UTF8))
                }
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

    private func error(_ code: Int32) -> SQLiteError {
        .sqlite(code: code & 0xFF, message: String(cString: sqlite3_errmsg(db)))
    }
}
