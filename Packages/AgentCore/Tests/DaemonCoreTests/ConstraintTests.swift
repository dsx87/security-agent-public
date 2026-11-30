import Foundation
import Testing

// Source scans for the global constraints that touch DaemonCore: shared state uses Synchronization.Mutex,
// no unchecked Sendable, no force-try, no SQLite before M2.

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
    "DispatchSemaphore", "nonisolated(unsafe)", "sqlite", "SQLite", "import GRDB",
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
