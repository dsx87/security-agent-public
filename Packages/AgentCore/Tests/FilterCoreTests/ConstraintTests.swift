import Foundation
import Testing

// Source scans for the global constraints that touch FilterCore: shared state uses Synchronization.Mutex, no unchecked
// Sendable, no force-try, no non-saturating `&+`, and no dependency on the daemon, UI or system-extension frameworks.

private var packageRoot: URL {
    // …/Packages/AgentCore/Tests/FilterCoreTests/ConstraintTests.swift
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent()
}

private func filterCoreSources() throws -> [(name: String, text: String)] {
    let dir = packageRoot.appendingPathComponent("Sources/FilterCore")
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
    "DispatchSemaphore", "nonisolated(unsafe)", "&+", "sqlite", "SQLite", "import GRDB",
])
func filterCoreSourcesAvoidForbiddenPatterns(pattern: String) throws {
    let sources = try filterCoreSources()
    #expect(!sources.isEmpty)
    for (name, text) in sources {
        #expect(!code(text).contains(pattern), "\(name) contains \(pattern)")
    }
}

@Test func filterCoreSharesMutableStateThroughMutex() throws {
    let all = try filterCoreSources().map { code($0.text) }.joined(separator: "\n")
    #expect(all.contains("import Synchronization"))
    #expect(all.contains("Mutex<"))
}

@Test func filterCoreDoesNotDependOnUIDaemonOrSystemFrameworks() throws {
    for (name, text) in try filterCoreSources() {
        for module in ["AppKit", "SwiftUI", "NetworkExtension", "SystemExtensions", "XCTest", "DaemonCore"] {
            #expect(!code(text).contains("import \(module)"), "\(name) imports \(module)")
        }
    }
}

@Test func filterCoreTargetDoesNotDependOnDaemonCore() throws {
    let manifest = try String(contentsOf: packageRoot.appendingPathComponent("Package.swift"), encoding: .utf8)
    let line = try #require(manifest.split(separator: "\n").first { $0.contains(#".target(name: "FilterCore""#) })
    #expect(!line.contains("DaemonCore"))
}
