import Foundation
import Testing

// Source scans for the global constraints that touch DaemonCore: shared state uses Synchronization.Mutex,
// no unchecked Sendable, no force-try, SQLite only through the system module in HistoryStore, no third-party SQLite library.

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

// MARK: - History store

@Test func onlyHistoryStoreImportsSQLite() throws {
    let sources = try daemonCoreSources()
    let importing = sources.filter { code($0.text).contains("import SQLite3") }.map(\.name)
    #expect(importing == ["HistoryStore.swift"], "SQLite must stay behind HistoryStore; found \(importing)")
}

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
