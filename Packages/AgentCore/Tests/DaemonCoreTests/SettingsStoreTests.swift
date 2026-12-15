import Foundation
import DaemonCore
import Testing

private func settingsURL(_ dir: TempDir) -> URL { dir.sub("settings.json") }

private func plant(_ text: String, in dir: TempDir) throws {
    try Data(text.utf8).write(to: settingsURL(dir))
}

@Test func missingFileIsDefaults() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    #expect(SettingsStore(directory: dir.url).historyRetentionHours == 24)
    #expect(SettingsStore.defaultHistoryRetentionHours == 24)
    #expect(SettingsStore.historyRetentionHoursRange == 1...72)
}

@Test func loadingDoesNotCreateTheFile() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    _ = SettingsStore(directory: dir.url)
    #expect(!FileManager.default.fileExists(atPath: settingsURL(dir).path))
}

@Test(arguments: [
    "not json", "", "{", "{}", "[]", "null", #"{"historyRetentionHours":0}"#, #"{"historyRetentionHours":73}"#,
    #"{"historyRetentionHours":-1}"#, #"{"historyRetentionHours":"6"}"#, #"{"historyRetentionHours":null}"#,
    #"{"historyRetentionHours":6.5}"#, #"{"historyRetentionHours":99999999999999999999}"#,
])
func invalidFileIsDefaults(content: String) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try plant(content, in: dir)
    #expect(SettingsStore(directory: dir.url).historyRetentionHours == 24, "\(content)")
}

@Test func unreadableFileIsDefaults() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try FileManager.default.createDirectory(at: settingsURL(dir), withIntermediateDirectories: false)
    #expect(SettingsStore(directory: dir.url).historyRetentionHours == 24)
}

@Test(arguments: [1, 6, 24, 48, 72])
func validFileIsRead(hours: Int) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try plant(#"{"historyRetentionHours":\#(hours)}"#, in: dir)
    #expect(SettingsStore(directory: dir.url).historyRetentionHours == hours)
}

@Test func fileMode0600() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = SettingsStore(directory: dir.url)
    try store.setHistoryRetentionHours(6)
    #expect(mode(settingsURL(dir)) == 0o600)
}

@Test func replacingAWorldReadableFileLeavesMode0600() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try plant(#"{"historyRetentionHours":12}"#, in: dir)
    try setMode(0o644, settingsURL(dir))
    let store = SettingsStore(directory: dir.url)
    try store.setHistoryRetentionHours(6)
    #expect(mode(settingsURL(dir)) == 0o600)
}

@Test func aSetValueReadsBackInTheSameStoreAndInANewOne() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = SettingsStore(directory: dir.url)
    try store.setHistoryRetentionHours(6)
    #expect(store.historyRetentionHours == 6)
    #expect(SettingsStore(directory: dir.url).historyRetentionHours == 6)
}

@Test func theLastSetValueWins() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = SettingsStore(directory: dir.url)
    try store.setHistoryRetentionHours(6)
    try store.setHistoryRetentionHours(72)
    try store.setHistoryRetentionHours(1)
    #expect(SettingsStore(directory: dir.url).historyRetentionHours == 1)
}

@Test func aSetValueReplacesAnInvalidFile() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try plant("garbage", in: dir)
    let store = SettingsStore(directory: dir.url)
    #expect(store.historyRetentionHours == 24)
    try store.setHistoryRetentionHours(8)
    #expect(SettingsStore(directory: dir.url).historyRetentionHours == 8)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func aFailedWriteThrowsAndKeepsTheOldValueInMemoryAndOnDisk() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = SettingsStore(directory: dir.url)
    try store.setHistoryRetentionHours(12)
    try setMode(0o500, dir.url)
    #expect(throws: (any Error).self) { try store.setHistoryRetentionHours(6) }
    #expect(store.historyRetentionHours == 12)
    #expect(SettingsStore(directory: dir.url).historyRetentionHours == 12)
}
