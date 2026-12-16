import Foundation
import AgentIPC
import DaemonCore
import Testing

private func plant(_ name: String, in directory: URL, _ text: String = "x") throws {
    let url = directory.appendingPathComponent(name)
    try FileManager.default.createDirectory(
        at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try Data(text.utf8).write(to: url)
}

private func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }

@Test func sweepDeletesEverythingAndTheDirectory() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let junk = Data("not a database".utf8)
    try junk.write(to: dir.sub("audit.sqlite"))
    // An unreadable audit file is moved aside when the log opens, which leaves a moved-aside name next to the new log.
    let log = try AuditLog(url: dir.sub("audit.sqlite"))
    try log.append(
        AuditDraft(
            actor: AuditActor(uid: 501, name: "user501", authenticatedAs: nil), action: "uninstall", target: nil,
            revBefore: nil, revAfter: nil, result: .ok, detail: Data("{}".utf8)),
        at: TestClock.start)
    let asides = entryNames(dir.url).filter { $0.hasPrefix("audit.sqlite.") }
    #expect(asides.count == 1, "expected the moved-aside audit file, found \(entryNames(dir.url))")
    for name in ["audit.sqlite-wal", "audit.sqlite-shm", "history.sqlite", "history.sqlite-wal", "history.sqlite-shm"] {
        try plant(name, in: dir.url)
    }
    if let aside = asides.first {
        try plant(aside + "-wal", in: dir.url)
        try plant(aside + "-shm", in: dir.url)
    }
    try plant("policies/\(testID(1)).json", in: dir.url)
    try plant("policies/\(testID(2)).json", in: dir.url)
    try plant("settings.json", in: dir.url)
    #expect(exists(dir.sub("audit.sqlite")))

    try StateDirectory.sweep(dir.url)

    #expect(!exists(dir.url), "left: \(entryNames(dir.url))")
}

@Test func sweepOfMissingDirectorySucceeds() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let missing = dir.sub("never-created")
    try StateDirectory.sweep(missing)
    #expect(!exists(missing))
    #expect(exists(dir.url))
}

@Test func sweepTwiceSucceeds() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try plant("settings.json", in: dir.url)
    try StateDirectory.sweep(dir.url)
    try StateDirectory.sweep(dir.url)
    #expect(!exists(dir.url))
}

@Test func sweepOfAnEmptyDirectoryRemovesIt() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    try StateDirectory.sweep(dir.url)
    #expect(!exists(dir.url))
}

@Test func sweepRemovesOnlyTheGivenDirectory() throws {
    let parent = try TempDir()
    defer { parent.remove() }
    let state = parent.sub("state")
    let sibling = parent.sub("state-sibling")
    try plant("settings.json", in: state)
    try plant("keep.json", in: sibling)
    try StateDirectory.sweep(state)
    #expect(!exists(state))
    #expect(exists(sibling.appendingPathComponent("keep.json")))
}

@Test func sweepRemovesASymlinkWithoutFollowingIt() throws {
    let parent = try TempDir()
    defer { parent.remove() }
    let state = parent.sub("state")
    let outside = parent.sub("outside")
    try plant("precious.txt", in: outside)
    try plant("settings.json", in: state)
    try FileManager.default.createSymbolicLink(at: state.appendingPathComponent("link"), withDestinationURL: outside)
    try StateDirectory.sweep(state)
    #expect(!exists(state))
    #expect(exists(outside.appendingPathComponent("precious.txt")), "the link target must survive")
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func sweepThatCannotDeleteThrowsAndLeavesTheDirectory() throws {
    let parent = try TempDir()
    defer { parent.remove() }
    let state = parent.sub("state")
    try plant("settings.json", in: state)
    try setMode(0o500, parent.url)
    defer { try? setMode(0o700, parent.url) }
    #expect(throws: (any Error).self) { try StateDirectory.sweep(state) }
    #expect(exists(state), "the directory entry itself could not be removed")
}
