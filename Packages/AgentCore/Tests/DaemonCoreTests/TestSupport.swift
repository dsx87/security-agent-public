import Foundation
import AgentIPC
import FlowAggregation
import PolicyEngine
import PolicyModel
import SQLite3
import Testing

// Nothing in this file refers to a DaemonCore symbol, so a compile error here is a test bug.

let authForm = Data((0..<32).map { UInt8($0) })

/// Skip note for tests that rely on file modes; root ignores them.
let notRootReason: Comment = "File modes do not stop root, so this test would pass vacuously when run as root."

struct TempDir {
    let url: URL

    init() throws {
        url = FileManager.default.temporaryDirectory
            .appendingPathComponent("DaemonCoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o755])
    }

    func sub(_ path: String) -> URL { url.appendingPathComponent(path) }

    func remove() {
        Self.restore(url)
        try? FileManager.default.removeItem(at: url)
    }

    private static func restore(_ url: URL) {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { return }
        try? fm.setAttributes([.posixPermissions: isDir.boolValue ? 0o700 : 0o600], ofItemAtPath: url.path)
        guard isDir.boolValue, let names = try? fm.contentsOfDirectory(atPath: url.path) else { return }
        for name in names { restore(url.appendingPathComponent(name)) }
    }
}

func mode(_ url: URL) -> Int? {
    guard let attributes = try? FileManager.default.attributesOfItem(atPath: url.path),
          let number = attributes[.posixPermissions] as? NSNumber
    else { return nil }
    return number.intValue & 0o777
}

func setMode(_ mode: Int, _ url: URL) throws {
    try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
}

/// Every file and directory under `url`, relative path to contents (nil for a directory).
func tree(_ url: URL) -> [String: Data?] {
    let fm = FileManager.default
    var result: [String: Data?] = [:]
    func walk(_ current: URL, _ prefix: String) {
        guard let names = try? fm.contentsOfDirectory(atPath: current.path) else { return }
        for name in names {
            let child = current.appendingPathComponent(name)
            var isDir: ObjCBool = false
            fm.fileExists(atPath: child.path, isDirectory: &isDir)
            if isDir.boolValue {
                result[prefix + name] = .some(nil)
                walk(child, prefix + name + "/")
            } else {
                result[prefix + name] = .some(fm.contents(atPath: child.path))
            }
        }
    }
    walk(url, "")
    return result
}

func entryNames(_ url: URL) -> [String] {
    ((try? FileManager.default.contentsOfDirectory(atPath: url.path)) ?? []).sorted()
}

/// The `.json` files directly inside `<base>/policies`. File names are never built by hand because the UUID case is not specified.
func policyFiles(in base: URL) -> [URL] {
    let dir = base.appendingPathComponent("policies", isDirectory: true)
    return entryNames(dir).filter { $0.hasSuffix(".json") }.map { dir.appendingPathComponent($0) }
}

func policyFileIDs(in base: URL) -> [UUID?] {
    policyFiles(in: base).map { UUID(uuidString: $0.deletingPathExtension().lastPathComponent) }
}

func okValue<T>(_ response: XPCResponse<T>) -> T? {
    if case .ok(let value) = response { value } else { nil }
}

func failureValue<T>(_ response: XPCResponse<T>) -> XPCError? {
    if case .failure(let error) = response { error } else { nil }
}

func json(_ text: String) -> Data { Data(text.utf8) }

/// Ids that differ in the first byte, so any plausible ordering of them agrees.
func testID(_ n: Int) -> String { String(format: "%02x000000-0000-4000-8000-000000000000", n) }

/// Valid under the M1 rules (network `block`, file rules `audit: true`).
func policyJSON(
    id: String = testID(1), name: String = "Alpha", revision: Int = 1, enabled: Bool = true,
    ports: String = "[443]", networkAction: String = "block", secondRuleID: String = "r2"
) -> Data {
    let encodedName = String(decoding: (try? JSONEncoder().encode(name)) ?? Data(), as: UTF8.self)
    return json(
        """
        {
          "schema_version": 1,
          "id": "\(id)",
          "name": \(encodedName),
          "revision": \(revision),
          "enabled": \(enabled),
          "target": { "match": [ { "signing_id": "com.example.app", "team_id": "ABCDE12345" } ] },
          "file_rules": [ { "id": "r1", "paths": ["/tmp/x"], "ops": ["read"], "action": "block", "audit": true } ],
          "network_rules": [
            { "id": "\(secondRuleID)", "dest": { "hosts": ["example.com"], "ports": \(ports), "protocol": "tcp" }, "action": "\(networkAction)" }
          ]
        }
        """)
}

func makePolicy(
    id: String = testID(1), name: String = "Alpha", revision: Int = 1, enabled: Bool = true
) throws -> Policy {
    try PolicyCodec.decode(policyJSON(id: id, name: name, revision: revision, enabled: enabled))
}

func padded(_ data: Data, to count: Int) -> Data {
    data + Data(repeating: 0x20, count: max(0, count - data.count))
}

// MARK: - Flows

func processIdentity(_ name: String, uid: UInt32 = 501) -> ProcessIdentity {
    var p = ProcessIdentity.unknown(uid: uid)
    p.signingID = "com.test.\(name)"
    p.teamID = "ABCDE12345"
    p.path = "/usr/bin/\(name)"
    return p
}

func ts(_ seconds: Double) -> Date { Date(timeIntervalSince1970: seconds) }

func flowKey(
    _ endpoint: String = "example.com", port: Int = 443, uid: UInt32 = 501, name: String = "curl", appUID: UInt32? = nil
) -> FlowKey {
    FlowKey(
        origin: FlowOrigin(
            process: processIdentity(name, uid: uid), app: appUID.map { processIdentity("app", uid: $0) }),
        endpoint: endpoint, port: port, transport: .tcp, direction: .outbound)
}

func flowStats(
    out: UInt64 = 0, in bytesIn: UInt64 = 0, allowed: UInt64 = 0, blocked: UInt64 = 0, wouldBlock: UInt64 = 0,
    first: Double = 0, last: Double = 0
) -> FlowStats {
    FlowStats(
        bytesOut: out, bytesIn: bytesIn, allowedFlows: allowed, blockedFlows: blocked, wouldBlockFlows: wouldBlock,
        firstSeen: ts(first), lastSeen: ts(last))
}

func delta(_ key: FlowKey, _ stats: FlowStats) -> FlowDelta { FlowDelta(key: key, stats: stats) }

func byKey(_ rows: [LiveRow]) -> [FlowKey: FlowStats] {
    Dictionary(rows.map { ($0.key, $0.stats) }, uniquingKeysWith: { first, _ in first })
}

struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

extension SeededGenerator {
    mutating func int(_ range: Range<Int>) -> Int { Int.random(in: range, using: &self) }
    mutating func pick<T>(_ items: [T]) -> T { items[int(0..<items.count)] }
}

// MARK: - Ask prompts

func promptID(_ n: Int) -> UUID {
    UUID(uuidString: String(format: "%08x-0000-4000-8000-000000000000", n)) ?? UUID()
}

/// The prompt's flow belongs to `uid` (the process); `appUID` sets a different responsible-app identity.
func askPrompt(_ n: Int, uid: UInt32 = 501, appUID: UInt32? = nil) -> AskPrompt {
    AskPrompt(
        id: promptID(n),
        origin: FlowOrigin(process: processIdentity("curl", uid: uid), app: appUID.map { processIdentity("app", uid: $0) }),
        destination: "example.com", port: 443,
        rule: RuleRef(policyID: UUID(uuidString: testID(1)) ?? UUID(), policyName: "Alpha", ruleID: "r2"),
        timeoutSeconds: 30, defaultAnswer: .block, openedAt: ts(1_000))
}

// MARK: - Raw SQLite access (reads and seeds the history database without HistoryStore)

enum Cell: Hashable {
    case int(Int64)
    case real(Double)
    case text(String)
    case null
}

struct SQLiteTestError: Error, CustomStringConvertible {
    let description: String
}

private func sqliteMessage(_ db: OpaquePointer?) -> String {
    db.flatMap { sqlite3_errmsg($0) }.map { String(cString: $0) } ?? "no handle"
}

/// Opens `url` read-only, runs the literal `query` (no bound parameters) and returns every row.
func sqlRows(_ url: URL, _ query: String) throws -> [[Cell]] {
    var db: OpaquePointer?
    guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK else {
        let message = sqliteMessage(db)
        sqlite3_close(db)
        throw SQLiteTestError(description: "open \(url.lastPathComponent): \(message)")
    }
    defer { sqlite3_close(db) }
    var statement: OpaquePointer?
    guard sqlite3_prepare_v2(db, query, -1, &statement, nil) == SQLITE_OK else {
        let message = sqliteMessage(db)
        sqlite3_finalize(statement)
        throw SQLiteTestError(description: "prepare \(query): \(message)")
    }
    defer { sqlite3_finalize(statement) }
    var result: [[Cell]] = []
    while true {
        let step = sqlite3_step(statement)
        if step == SQLITE_DONE { break }
        guard step == SQLITE_ROW else { throw SQLiteTestError(description: "step \(query): \(sqliteMessage(db))") }
        result.append((0..<sqlite3_column_count(statement)).map { column in
            switch sqlite3_column_type(statement, column) {
            case SQLITE_INTEGER: .int(sqlite3_column_int64(statement, column))
            case SQLITE_FLOAT: .real(sqlite3_column_double(statement, column))
            case SQLITE_TEXT: .text(sqlite3_column_text(statement, column).map { String(cString: $0) } ?? "")
            default: .null
            }
        })
    }
    return result
}

/// First column of the only row.
func sqlInt(_ url: URL, _ query: String) throws -> Int64 {
    let rows = try sqlRows(url, query)
    guard rows.count == 1, case .int(let value)? = rows[0].first else {
        throw SQLiteTestError(description: "expected one integer from \(query), got \(rows)")
    }
    return value
}

/// Creates the database if needed and runs a literal script, closing the connection before returning.
func sqlExec(_ url: URL, _ script: String) throws {
    var db: OpaquePointer?
    guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK else {
        let message = sqliteMessage(db)
        sqlite3_close(db)
        throw SQLiteTestError(description: "open \(url.lastPathComponent): \(message)")
    }
    defer { sqlite3_close(db) }
    guard sqlite3_exec(db, script, nil, nil, nil) == SQLITE_OK else {
        throw SQLiteTestError(description: "exec \(script): \(sqliteMessage(db))")
    }
}

/// Holds an exclusive lock on `url` from a second connection until `release()` (or deinit): exclusive locking mode,
/// then one write, which makes the connection keep the lock after the write commits.
final class SQLiteLock {
    private var db: OpaquePointer?

    init(url: URL, write: String) throws {
        guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK else {
            let message = sqliteMessage(db)
            sqlite3_close(db)
            db = nil
            throw SQLiteTestError(description: "open \(url.lastPathComponent): \(message)")
        }
        guard sqlite3_exec(db, "PRAGMA locking_mode = EXCLUSIVE;", nil, nil, nil) == SQLITE_OK,
              sqlite3_exec(db, write, nil, nil, nil) == SQLITE_OK
        else {
            let message = sqliteMessage(db)
            release()
            throw SQLiteTestError(description: "lock \(write): \(message)")
        }
    }

    func release() {
        sqlite3_close(db)
        db = nil
    }

    deinit { sqlite3_close(db) }
}

extension SeededGenerator {
    mutating func chance(_ percent: Int) -> Bool { int(0..<100) < percent }
}

// MARK: - eslogger fixtures (`Fixtures/eslogger/<macOS major>/*.json`, one raw `eslogger` line each)

private func eslogFixtureRoot() throws -> URL {
    guard let root = Bundle.module.resourceURL?.appendingPathComponent("Fixtures/eslogger", isDirectory: true) else {
        throw SQLiteTestError(description: "the test bundle has no Fixtures/eslogger resource folder")
    }
    return root
}

/// The macOS versions that have a fixture folder, sorted. Files such as `.DS_Store` are skipped.
func eslogFixtureVersions() throws -> [String] {
    let root = try eslogFixtureRoot()
    return try FileManager.default.contentsOfDirectory(atPath: root.path).sorted().filter { name in
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: root.appendingPathComponent(name).path, isDirectory: &isDir)
            && isDir.boolValue
    }
}

func eslogFixtureNames(version: String = "15") throws -> [String] {
    let dir = try eslogFixtureRoot().appendingPathComponent(version, isDirectory: true)
    return try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasSuffix(".json") }.sorted()
}

func eslogFixture(_ name: String, version: String = "15") throws -> Data {
    let url = try eslogFixtureRoot().appendingPathComponent(version, isDirectory: true).appendingPathComponent(name)
    return try Data(contentsOf: url)
}

// MARK: - JSON editing (builds variants of a fixture line)

func jsonObject(_ data: Data) throws -> [String: Any] {
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw SQLiteTestError(description: "not a JSON object")
    }
    return object
}

func jsonBytes(_ object: Any, pretty: Bool = false) throws -> Data {
    try JSONSerialization.data(
        withJSONObject: object, options: pretty ? [.sortedKeys, .prettyPrinted] : [.sortedKeys])
}

func jsonValue(_ root: [String: Any], _ path: [String]) -> Any? {
    var current: Any? = root
    for key in path {
        guard let dict = current as? [String: Any] else { return nil }
        current = dict[key]
    }
    return current
}

/// Sets the value at `path` (every parent must exist); a nil `value` removes the key, `NSNull()` sets JSON null.
func setJSON(_ root: inout [String: Any], _ path: [String], to value: Any?) {
    guard let head = path.first else { return }
    if path.count == 1 {
        root[head] = value
        return
    }
    guard var child = root[head] as? [String: Any] else { return }
    setJSON(&child, Array(path.dropFirst()), to: value)
    root[head] = child
}

func editedJSON(_ data: Data, _ edit: (inout [String: Any]) -> Void) throws -> Data {
    var root = try jsonObject(data)
    edit(&root)
    return try jsonBytes(root)
}

// MARK: - Files

func fileKey(
    _ path: String = "/Users/alice/file", op: FileOp = .read, uid: UInt32 = 501, name: String = "cat",
    appUID: UInt32? = nil, launcherUID: UInt32? = nil
) -> FileKey {
    FileKey(
        origin: FlowOrigin(
            process: processIdentity(name, uid: uid), app: appUID.map { processIdentity("app", uid: $0) },
            launchedBy: launcherUID.map { processIdentity("launcher", uid: $0) }),
        path: path, op: op)
}

func fileStats(count: UInt64 = 1, wouldBlock: UInt64 = 0, first: Double = 0, last: Double = 0) -> FileStats {
    FileStats(count: count, wouldBlock: wouldBlock, firstSeen: ts(first), lastSeen: ts(last))
}

func fileRow(_ key: FileKey, _ stats: FileStats) -> FileRow { FileRow(key: key, stats: stats) }

func fileByKey(_ rows: [FileRow]) -> [FileKey: FileStats] {
    Dictionary(rows.map { ($0.key, $0.stats) }, uniquingKeysWith: { first, _ in first })
}

/// One file rule: `["~/secret/**"]` style globs, ops as raw strings (`"read"`).
struct FileRuleSpec {
    var id = "r1"
    var paths: [String]
    var except: [String] = []
    var ops: [String] = ["read"]
}

/// A valid policy (through `PolicyCodec.decode`) whose target is one executable path and whose file rules are audit-only.
func filePolicy(
    n: Int = 1, name: String = "Files", target: String = "/opt/claude/claude", rules: [FileRuleSpec]
) throws -> Policy {
    func quoted(_ text: String) -> String {
        String(decoding: (try? JSONEncoder().encode(text)) ?? Data(), as: UTF8.self)
    }
    func list(_ items: [String]) -> String { "[" + items.map(quoted).joined(separator: ",") + "]" }
    let fileRules = rules.map { rule in
        #"{"id":\#(quoted(rule.id)),"paths":\#(list(rule.paths)),"except":\#(list(rule.except)),"#
            + #""ops":\#(list(rule.ops)),"action":"block","audit":true}"#
    }
    let json = #"""
    {"schema_version":1,"id":"\#(testID(n))","name":\#(quoted(name)),"revision":1,"enabled":true,
     "target":{"match":[{"path":\#(quoted(target))}]},
     "file_rules":[\#(fileRules.joined(separator: ","))],"network_rules":[]}
    """#
    return try PolicyCodec.decode(Data(json.utf8))
}
