import Foundation
import Synchronization

/// The daemon's settings at `<directory>/settings.json`, mode 0600. A missing file is the defaults; an unreadable or
/// invalid one is the defaults plus a fault log. The value is read once at init and kept in memory.
public final class SettingsStore: Sendable {
    public static let defaultHistoryRetentionHours = 24
    public static let historyRetentionHoursRange = 1...72

    private struct File: Codable {
        var historyRetentionHours: Int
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

    public func setHistoryRetentionHours(_ hours: Int) throws {
        try current.withLock { file in
            var updated = file
            updated.historyRetentionHours = hours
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
              historyRetentionHoursRange.contains(file.historyRetentionHours)
        else {
            daemonLog.fault("settings file is invalid; using the defaults")
            return defaults
        }
        return file
    }
}
