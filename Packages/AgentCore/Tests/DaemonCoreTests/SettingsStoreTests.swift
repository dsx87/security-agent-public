import Foundation
import AgentIPC
import DaemonCore
import PolicyModel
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

// MARK: - Mute entries

private let pathEntry = MuteEntry.path("~/Documents/**")
private let signedEntry = MuteEntry.app(.signed(signingID: "com.example.foo", teamID: "ABCDE12345"), name: "Foo Ünï 日本")
private let platformEntry = MuteEntry.app(.platform(signingID: "com.apple.Safari"), name: "Safari")
private let appPathEntry = MuteEntry.app(.path("/Applications/Foo.app", cdhash: nil), name: "")

/// Encoded by the test, so the wire shape of an entry is whatever `MuteEntry` writes, not a guess.
private struct PlantedFile: Encodable {
    var historyRetentionHours: Int
    var muteEntries: [MuteEntry]
}

private func plant(hours: Int, entries: [MuteEntry], in dir: TempDir) throws {
    try JSONEncoder().encode(PlantedFile(historyRetentionHours: hours, muteEntries: entries)).write(to: settingsURL(dir))
}

@Test func oldSettingsFileKeepsRetention() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try plant(#"{"historyRetentionHours":6}"#, in: dir)
    let store = SettingsStore(directory: dir.url)
    #expect(store.historyRetentionHours == 6)
    #expect(store.muteEntries.isEmpty)

    try store.setMuteEntries([pathEntry])
    let reloaded = SettingsStore(directory: dir.url)
    #expect(reloaded.historyRetentionHours == 6, "the first mute write keeps the old file's retention")
    #expect(described(reloaded.muteEntries) == described([pathEntry]))
}

@Test func missingFileHasNoMuteEntries() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    #expect(SettingsStore(directory: dir.url).muteEntries.isEmpty)
    #expect(SettingsStore.maxMuteEntries == 100)
}

@Test func muteEntriesPersist() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = SettingsStore(directory: dir.url)
    let entries = [signedEntry, pathEntry, platformEntry, appPathEntry]
    try store.setMuteEntries(entries)
    #expect(described(store.muteEntries) == described(entries), "in the same store, with names and order")
    #expect(described(SettingsStore(directory: dir.url).muteEntries) == described(entries), "in a new store")
    #expect(mode(settingsURL(dir)) == 0o600)

    try store.setMuteEntries([platformEntry])
    #expect(described(SettingsStore(directory: dir.url).muteEntries) == described([platformEntry]), "a set replaces the list")
    try store.setMuteEntries([])
    #expect(SettingsStore(directory: dir.url).muteEntries.isEmpty)
}

@Test func retentionAndMuteEntriesDoNotOverwriteEachOther() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = SettingsStore(directory: dir.url)
    try store.setHistoryRetentionHours(6)
    try store.setMuteEntries([signedEntry])
    try store.setHistoryRetentionHours(48)
    let reloaded = SettingsStore(directory: dir.url)
    #expect(reloaded.historyRetentionHours == 48)
    #expect(described(reloaded.muteEntries) == described([signedEntry]))
    try store.setMuteEntries([pathEntry])
    #expect(SettingsStore(directory: dir.url).historyRetentionHours == 48)
}

private func longPath(_ bytes: Int) -> String { "/" + String(repeating: "a", count: bytes - 1) }

@Test func invalidEntryFileIsDefaults() throws {
    let invalid: [(String, MuteEntry)] = [
        ("relative path", .path("relative/path")),
        ("empty path", .path("")),
        ("misplaced **", .path("/a/b**")),
        ("path over 1 024 bytes", .path(longPath(1_025))),
        ("cdhash on a path target", .app(.path("/Applications/Foo.app", cdhash: "abcdef"), name: "Foo")),
        ("relative app path", .app(.path("Foo.app", cdhash: nil), name: "Foo")),
        ("empty signing id", .app(.signed(signingID: "", teamID: "ABCDE12345"), name: "Foo")),
        ("empty team id", .app(.signed(signingID: "x", teamID: ""), name: "Foo")),
        ("empty platform id", .app(.platform(signingID: ""), name: "Foo")),
        ("name over 256 bytes", .app(.platform(signingID: "x"), name: String(repeating: "n", count: 257))),
    ]
    for (label, entry) in invalid {
        let dir = try TempDir()
        defer { dir.remove() }
        try plant(hours: 6, entries: [pathEntry, entry], in: dir)
        let store = SettingsStore(directory: dir.url)
        #expect(store.historyRetentionHours == 24, "\(label): the whole file is rejected")
        #expect(store.muteEntries.isEmpty, "\(label)")
    }

    let dir = try TempDir()
    defer { dir.remove() }
    try plant(hours: 6, entries: [pathEntry, signedEntry], in: dir)
    let control = SettingsStore(directory: dir.url)
    #expect(control.historyRetentionHours == 6, "the same file with valid entries loads")
    #expect(described(control.muteEntries) == described([pathEntry, signedEntry]))
}

@Test func muteEntryCountIsCappedAt100() throws {
    func entries(_ count: Int) -> [MuteEntry] { (0..<count).map { .path("/muted/\($0)/**") } }
    let atCap = try TempDir()
    defer { atCap.remove() }
    try plant(hours: 6, entries: entries(100), in: atCap)
    let accepted = SettingsStore(directory: atCap.url)
    #expect(accepted.historyRetentionHours == 6 && accepted.muteEntries.count == 100)

    let over = try TempDir()
    defer { over.remove() }
    try plant(hours: 6, entries: entries(101), in: over)
    let rejected = SettingsStore(directory: over.url)
    #expect(rejected.historyRetentionHours == 24 && rejected.muteEntries.isEmpty, "101 entries is an invalid file")
}

@Test(arguments: [
    #"{"historyRetentionHours":6,"muteEntries":"x"}"#, #"{"historyRetentionHours":6,"muteEntries":[1]}"#,
    #"{"historyRetentionHours":6,"muteEntries":[{}]}"#, #"{"historyRetentionHours":6,"muteEntries":{}}"#,
    #"{"muteEntries":[]}"#,
])
func undecodableMuteFieldIsDefaults(content: String) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try plant(content, in: dir)
    let store = SettingsStore(directory: dir.url)
    #expect(store.historyRetentionHours == 24, "\(content)")
    #expect(store.muteEntries.isEmpty, "\(content)")
}

@Test func aMuteWriteReplacesAnInvalidFile() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try plant(hours: 6, entries: [.path("relative")], in: dir)
    let store = SettingsStore(directory: dir.url)
    try store.setMuteEntries([pathEntry])
    let reloaded = SettingsStore(directory: dir.url)
    #expect(reloaded.historyRetentionHours == 24)
    #expect(described(reloaded.muteEntries) == described([pathEntry]))
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func aFailedMuteWriteThrowsAndKeepsTheOldEntriesInMemoryAndOnDisk() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = SettingsStore(directory: dir.url)
    try store.setMuteEntries([pathEntry])
    try setMode(0o500, dir.url)
    #expect(throws: (any Error).self) { try store.setMuteEntries([signedEntry]) }
    #expect(described(store.muteEntries) == described([pathEntry]))
    #expect(described(SettingsStore(directory: dir.url).muteEntries) == described([pathEntry]))
}
