import AgentIPC
import Foundation
import Synchronization

/// The daemon's settings at `<directory>/settings.json`, mode 0600. A missing file is the defaults; an unreadable or
/// invalid one is the defaults plus a fault log. The value is read once at init and kept in memory.
public final class SettingsStore: Sendable {
    public static let defaultHistoryRetentionHours = 24
    public static let historyRetentionHoursRange = 1...72
    public static let maxMuteEntries = 100

    private struct File: Codable {
        var historyRetentionHours: Int
        /// Absent from a file written before the setting.
        var muteEntries: [MuteEntry]?
    }

    private let url: URL
    private let current: Mutex<File>

    public init(directory: URL) {
        url = directory.appendingPathComponent("settings.json")
        current = Mutex(Self.load(url))
    }

    public var historyRetentionHours: Int {
        current.withLock { $0.historyRetentionHours }
    }

    /// The user's entries, without the built-in list.
    public var muteEntries: [MuteEntry] {
        current.withLock { $0.muteEntries ?? [] }
    }

    public func setHistoryRetentionHours(_ hours: Int) throws {
        try update { $0.historyRetentionHours = hours }
    }

    public func setMuteEntries(_ entries: [MuteEntry]) throws {
        try update { $0.muteEntries = entries }
    }

    private func update(_ change: (inout File) -> Void) throws {
        try current.withLock { file in
            var updated = file
            change(&updated)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            try encoder.encode(updated).write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            file = updated
        }
    }

    private static func load(_ url: URL) -> File {
        let defaults = File(historyRetentionHours: defaultHistoryRetentionHours)
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch CocoaError.fileReadNoSuchFile {
            return defaults
        } catch {
            daemonLog.fault("settings file is unreadable; using the defaults")
            daemonLog.debug("settings read failure: \(String(describing: error), privacy: .private)")
            return defaults
        }
        guard let file = try? JSONDecoder().decode(File.self, from: data),
              historyRetentionHoursRange.contains(file.historyRetentionHours),
              (file.muteEntries ?? []).count <= maxMuteEntries, (file.muteEntries ?? []).allSatisfy(\.isValid)
        else {
            daemonLog.fault("settings file is invalid; using the defaults")
            return defaults
        }
        return file
    }
}
