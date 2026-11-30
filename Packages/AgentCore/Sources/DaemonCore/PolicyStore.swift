import AgentIPC
import Foundation
import os
import PolicyModel

/// PolicyStore and SnapshotState take no identifiers, so they read the prefix the daemon's Info.plist carries.
let daemonLog = Logger(subsystem: AgentIdentifiers.fromMainBundle()?.prefix ?? "SecurityAgentDaemon", category: "daemon")

/// One JSON file per policy at `<directory>/policies/<UUID>.json`, mode 0600, directories 0700.
public final class PolicyStore: Sendable {
    private let policies: URL

    public init(directory: URL) throws {
        policies = directory.appendingPathComponent("policies", isDirectory: true)
        try OwnerOnly.directory(directory)
        try OwnerOnly.directory(policies)
    }

    /// Sorted by name, then id. Files that fail to read, decode or validate, or whose name is not their policy id, are skipped.
    public func all() throws -> [Policy] {
        var result: [Policy] = []
        for name in try FileManager.default.contentsOfDirectory(atPath: policies.path) where name.hasSuffix(".json") {
            guard let id = UUID(uuidString: String(name.dropLast(".json".count))) else { continue }
            let url = policies.appendingPathComponent(name)
            do {
                let policy = try PolicyCodec.decode(Self.read(url))
                guard policy.id == id else {
                    daemonLog.error("skipped a policy file whose name does not match its id")
                    daemonLog.debug("mismatched policy file: \(url.path, privacy: .private)")
                    continue
                }
                result.append(policy)
            } catch {
                daemonLog.error("skipped an unreadable policy file")
                daemonLog.debug("unreadable policy file \(url.path, privacy: .private): \(String(describing: error), privacy: .private)")
            }
        }
        return result.sorted { ($0.name, $0.id.uuidString) < ($1.name, $1.id.uuidString) }
    }

    public func put(_ policy: Policy) throws {
        try OwnerOnly.write(PolicyCodec.encode(policy), to: file(for: policy.id))
    }

    public func delete(id: UUID) throws {
        try FileManager.default.removeItem(at: file(for: id))
    }

    private func file(for id: UUID) -> URL {
        policies.appendingPathComponent(id.uuidString + ".json")
    }

    /// Reads at most one byte past the codec limit, so an oversized file is rejected without loading it whole.
    private static func read(_ url: URL) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        return try handle.read(upToCount: PolicyCodec.maxBytes + 1) ?? Data()
    }
}

enum OwnerOnly {
    static func directory(_ url: URL) throws {
        try FileManager.default.createDirectory(
            at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
    }

    /// Writes a temporary file beside `url`, makes it 0600, then renames it over `url`.
    static func write(_ data: Data, to url: URL) throws {
        let temp = url.deletingLastPathComponent().appendingPathComponent(".\(UUID().uuidString).tmp")
        do {
            try data.write(to: temp, options: .withoutOverwriting)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: temp.path)
            guard rename(temp.path, url.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        } catch {
            unlink(temp.path)
            throw error
        }
    }
}
