import AgentIPC
import Foundation
import os

let filterLog = Logger(subsystem: AgentIdentifiers.fromMainBundle()?.prefix ?? "SecurityAgentFilter", category: "ne")

public enum SnapshotFileError: Error, Equatable {
    /// The encoded snapshot exceeds the size `load` accepts.
    case tooLarge
}

/// The last applied policy snapshot as JSON, mode 0600, so the filter can enforce it before the daemon answers.
public enum SnapshotFile {
    static let maxBytes = 16 * 1024 * 1024

    /// Nil when the file is missing, unreadable, larger than 16 MiB or not a valid snapshot.
    public static func load(from url: URL) -> PolicySnapshot? {
        guard FileManager.default.fileExists(atPath: url.path) else {
            filterLog.info("no saved policy snapshot")
            return nil
        }
        do {
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let data = try handle.read(upToCount: maxBytes + 1) ?? Data()
            guard data.count <= maxBytes else {
                filterLog.error("ignored a saved policy snapshot larger than 16 MiB")
                filterLog.debug("oversized snapshot: \(url.path, privacy: .private)")
                return nil
            }
            return try JSONDecoder().decode(PolicySnapshot.self, from: data)
        } catch {
            filterLog.error("ignored an unreadable saved policy snapshot")
            filterLog.debug(
                "unreadable snapshot \(url.path, privacy: .private): \(String(describing: error), privacy: .private)")
            return nil
        }
    }

    /// Writes a temporary file beside `url`, makes it 0600, then renames it over `url`. Throws
    /// `SnapshotFileError.tooLarge`, leaving `url` untouched, when `load` could not read the result back.
    public static func save(_ s: PolicySnapshot, to url: URL) throws {
        let data = try JSONEncoder().encode(s)
        guard data.count <= maxBytes else { throw SnapshotFileError.tooLarge }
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
