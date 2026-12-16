import Foundation
import Testing

// Source scans for the global constraints that touch DaemonCore: shared state uses Synchronization.Mutex,
// no unchecked Sendable, no force-try, SQLite only through the system module in the SQLite storage files, no third-party
// SQLite library.

private func daemonCoreSources() throws -> [(name: String, text: String)] {
    // …/Packages/AgentCore/Tests/DaemonCoreTests/ConstraintTests.swift
    let package = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent()
    let dir = package.appendingPathComponent("Sources/DaemonCore")
    let names = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasSuffix(".swift") }
    return try names.sorted().map { ($0, try String(contentsOf: dir.appendingPathComponent($0), encoding: .utf8)) }
}

private func code(_ text: String) -> String {
    text.split(separator: "\n", omittingEmptySubsequences: false)
        .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
        .joined(separator: "\n")
}

@Test(arguments: [
    "@unchecked Sendable", "try!", "as!", "NSLock", "NSRecursiveLock", "os_unfair_lock", "OSAllocatedUnfairLock",
    "DispatchSemaphore", "nonisolated(unsafe)", "import GRDB",
])
func daemonCoreSourcesAvoidForbiddenPatterns(pattern: String) throws {
    let sources = try daemonCoreSources()
    #expect(!sources.isEmpty)
    for (name, text) in sources {
        #expect(!code(text).contains(pattern), "\(name) contains \(pattern)")
    }
}

@Test func daemonCoreDoesNotDependOnUIOrNetworkExtensionFrameworks() throws {
    for (name, text) in try daemonCoreSources() {
        for framework in ["AppKit", "SwiftUI", "NetworkExtension", "SystemExtensions", "XCTest"] {
            #expect(!code(text).contains("import \(framework)"), "\(name) imports \(framework)")
        }
    }
}

// MARK: - SQLite storage

@Test func onlySQLiteStorageFilesImportSQLite() throws {
    let sources = try daemonCoreSources()
    let importing = sources.filter { code($0.text).contains("import SQLite3") }.map(\.name)
    #expect(
        importing == ["HistoryStore.swift", "SQLiteConnection.swift"],
        "SQLite must stay behind HistoryStore and SQLiteConnection; found \(importing)")
}

// MARK: - History store

@Test func historyStoreBuildsNoSQLStatementByInterpolation() throws {
    let sources = try daemonCoreSources()
    let store = try #require(sources.first { $0.name == "HistoryStore.swift" }, "HistoryStore.swift is missing")
    let verbs = ["SELECT ", "INSERT ", "UPDATE ", "DELETE ", "REPLACE ", "WHERE "]
    for (number, line) in code(store.text).split(separator: "\n", omittingEmptySubsequences: false).enumerated()
    where line.contains("\\(") && verbs.contains(where: { line.contains($0) }) {
        Issue.record("HistoryStore.swift line \(number + 1) interpolates into SQL; use bound parameters: \(line)")
    }
}

@Test func historyStoreLogsNoHostsOrPathsAboveDebug() throws {
    let sources = try daemonCoreSources()
    let store = try #require(sources.first { $0.name == "HistoryStore.swift" }, "HistoryStore.swift is missing")
    let levels = [".info(", ".notice(", ".warning(", ".error(", ".fault(", ".critical("]
    let sensitive = ["endpoint", ".path", "host", "origin", "signingID", "policyName"]
    for (number, line) in code(store.text).split(separator: "\n", omittingEmptySubsequences: false).enumerated()
    where levels.contains(where: { line.contains($0) }) && line.contains("\\(") {
        for token in sensitive where line.contains(token) {
            Issue.record("HistoryStore.swift line \(number + 1) logs \(token) above .debug: \(line)")
        }
    }
}

// MARK: - Audit log

private func auditLogSource() throws -> String {
    let sources = try daemonCoreSources()
    return code(try #require(sources.first { $0.name == "AuditLog.swift" }, "AuditLog.swift is missing").text)
}

@Test func auditLogOnlyAppendsAndPrunes() throws {
    let text = try auditLogSource()
    for verb in ["UPDATE ", "DROP ", "REPLACE ", "ALTER ", "VACUUM", "INSERT OR "] {
        #expect(!text.contains(verb), "AuditLog.swift contains \(verb)")
    }
    #expect(text.components(separatedBy: "DELETE FROM").count - 1 == 1, "only prune may delete entries")
    #expect(text.components(separatedBy: "INSERT INTO entries").count - 1 == 1, "only append may insert entries")
    let publicFunctions = text.split(separator: "\n").filter { $0.contains("public func ") }
        .map { $0.trimmingCharacters(in: .whitespaces).split(separator: "(").first.map(String.init) ?? "" }
    #expect(Set(publicFunctions) == ["public func append", "public func prune", "public func entries", "public func last"], "found \(publicFunctions)")
}

@Test func auditLogSyncsEveryCommitToDisk() throws {
    let text = try auditLogSource()
    #expect(text.contains("synchronous: .full"), "the audit log must open with synchronous = FULL")
    #expect(!text.contains("synchronous: .normal"))
}

@Test func auditLogBuildsNoSQLStatementByInterpolation() throws {
    let verbs = ["SELECT ", "INSERT ", "UPDATE ", "DELETE ", "REPLACE ", "WHERE "]
    for (number, line) in try auditLogSource().split(separator: "\n", omittingEmptySubsequences: false).enumerated()
    where line.contains("\\(") && verbs.contains(where: { line.contains($0) }) {
        Issue.record("AuditLog.swift line \(number + 1) interpolates into SQL; use bound parameters: \(line)")
    }
}

@Test func auditLogLogsNoNamesPathsOrDetailsAboveDebug() throws {
    let levels = [".info(", ".notice(", ".warning(", ".error(", ".fault(", ".critical("]
    for (number, line) in try auditLogSource().split(separator: "\n", omittingEmptySubsequences: false).enumerated()
    where levels.contains(where: { line.contains($0) }) && line.contains("\\(") {
        Issue.record("AuditLog.swift line \(number + 1) interpolates into a log message above .debug: \(line)")
    }
}
