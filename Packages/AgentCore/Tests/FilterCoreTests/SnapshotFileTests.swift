import AgentIPC
import Foundation
import PolicyModel
import Testing
import FilterCore

// Assumes the file is JSON (the size tests pad it with trailing whitespace, which JSON allows).

private let sixteenMiB = 16 * 1024 * 1024

private func sampleSnapshot(revision: UInt64 = 3) throws -> PolicySnapshot {
    PolicySnapshot(revision: revision, policies: [
        try Fixtures.policy(n: 1, name: "Alpha", rules: [Fixtures.rule(id: "r1", hosts: ["example.com"], ports: [443])]),
        try Fixtures.policy(
            n: 2, name: "Bravo", rules: [Fixtures.rule(id: "r2", cidrs: ["10.0.0.0/8"], action: "ask", askDefault: "allow")]),
    ])
}

@Test func saveThenLoadRoundTrips() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    let snapshot = try sampleSnapshot()
    try SnapshotFile.save(snapshot, to: url)
    #expect(SnapshotFile.load(from: url) == snapshot)
}

@Test func roundTripKeepsAnEmptySnapshotAndTheLargestRevision() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    let snapshot = PolicySnapshot(revision: .max, policies: [])
    try SnapshotFile.save(snapshot, to: url)
    #expect(SnapshotFile.load(from: url) == snapshot)
}

@Test func loadReadsAFileWrittenByHand() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    let policyData = Fixtures.policyData(n: 1, name: "Alpha", rules: [Fixtures.rule(id: "r1", hosts: ["example.com"])])
    let document = Data(#"{"revision":3,"policies":["#.utf8) + policyData + Data("]}".utf8)
    try document.write(to: url)
    let expected = PolicySnapshot(revision: 3, policies: [try PolicyCodec.decode(policyData)])
    #expect(SnapshotFile.load(from: url) == expected)
}

@Test func saveReplacesAnExistingSnapshot() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try SnapshotFile.save(try sampleSnapshot(revision: 1), to: url)
    let second = PolicySnapshot(revision: 2, policies: [])
    try SnapshotFile.save(second, to: url)
    #expect(SnapshotFile.load(from: url) == second)
}

@Test func savedFileHasMode0600() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try SnapshotFile.save(try sampleSnapshot(), to: url)
    #expect(fileMode(url) == 0o600)
}

@Test func savingOverAWiderFileEndsWithMode0600() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try Data("old".utf8).write(to: url)
    try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: url.path)
    try SnapshotFile.save(try sampleSnapshot(), to: url)
    #expect(fileMode(url) == 0o600)
}

@Test func saveLeavesNoTemporaryFileBehind() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try SnapshotFile.save(try sampleSnapshot(revision: 1), to: url)
    try SnapshotFile.save(try sampleSnapshot(revision: 2), to: url)
    #expect(entryNames(tmp.url) == ["snapshot.json"])
}

@Test(.disabled(if: getuid() == 0, "File modes do not stop root, so this test would pass vacuously when run as root."))
func failedSaveThrowsKeepsTheOldSnapshotAndLeavesNoTemporaryFile() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    let first = try sampleSnapshot(revision: 1)
    try SnapshotFile.save(first, to: url)
    try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: tmp.url.path)
    #expect(throws: (any Error).self) { try SnapshotFile.save(PolicySnapshot(revision: 2, policies: []), to: url) }
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: tmp.url.path)
    #expect(SnapshotFile.load(from: url) == first)
    #expect(entryNames(tmp.url) == ["snapshot.json"])
}

// MARK: - Load rejects bad input (Review Focus 2)

@Test func loadOfAMissingFileReturnsNil() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    #expect(SnapshotFile.load(from: tmp.sub("absent.json")) == nil)
}

@Test func loadOfADirectoryReturnsNil() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    #expect(SnapshotFile.load(from: tmp.url) == nil)
}

@Test(arguments: [
    "", "garbage", "{", "null", "[]", "{}", #"{"revision":1}"#, #"{"policies":[]}"#, #"{"revision":-1,"policies":[]}"#,
    #"{"revision":"1","policies":[]}"#, #"{"revision":1,"policies":[{"id":"nope"}]}"#, #"{"revision":1,"policies":[]"#,
])
func loadOfCorruptContentReturnsNil(content: String) throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try Data(content.utf8).write(to: url)
    #expect(SnapshotFile.load(from: url) == nil)
}

@Test func loadOfInvalidUTF8ReturnsNil() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try Data([0xFF, 0xFE, 0x00, 0xC3, 0x28]).write(to: url)
    #expect(SnapshotFile.load(from: url) == nil)
}

@Test func loadOfATruncatedSavedFileReturnsNil() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try SnapshotFile.save(try sampleSnapshot(), to: url)
    let bytes = try Data(contentsOf: url)
    try bytes.prefix(bytes.count / 2).write(to: url)
    #expect(SnapshotFile.load(from: url) == nil)
}

@Test func loadAcceptsAValidFileOfExactly16MiB() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    let snapshot = try sampleSnapshot()
    try SnapshotFile.save(snapshot, to: url)
    let bytes = try Data(contentsOf: url)
    try (bytes + Data(repeating: 0x20, count: sixteenMiB - bytes.count)).write(to: url)
    #expect(try Data(contentsOf: url).count == sixteenMiB)
    #expect(SnapshotFile.load(from: url) == snapshot)
}

@Test func loadRejectsAValidFileOneByteOver16MiB() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try SnapshotFile.save(try sampleSnapshot(), to: url)
    let bytes = try Data(contentsOf: url)
    try (bytes + Data(repeating: 0x20, count: sixteenMiB + 1 - bytes.count)).write(to: url)
    #expect(try Data(contentsOf: url).count == sixteenMiB + 1)
    #expect(SnapshotFile.load(from: url) == nil)
}

@Test func engineKeepsAllowingWhenTheSavedSnapshotIsCorrupt() async throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try Data("garbage".utf8).write(to: url)
    let rig = EngineRig()
    if let snapshot = SnapshotFile.load(from: url) { rig.engine.apply(snapshot) }
    #expect(rig.engine.appliedRevision == nil)
    #expect(try await rig.settle() == .allow)
}

@Test func engineEnforcesASnapshotLoadedFromDisk() async throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try SnapshotFile.save(PolicySnapshot(revision: 4, policies: [try Fixtures.blockAll()]), to: url)
    let rig = EngineRig()
    rig.engine.apply(try #require(SnapshotFile.load(from: url)))
    #expect(rig.engine.appliedRevision == 4)
    #expect(try await rig.settle() == .drop)
}

// MARK: - Oversized saves

/// A snapshot whose JSON grows one byte per character of the policy name.
private func snapshot(nameLength: Int) throws -> PolicySnapshot {
    var policy = try Fixtures.policy(rules: [Fixtures.rule(id: "r1", hosts: ["example.com"])])
    policy.name = String(repeating: "x", count: nameLength)
    return PolicySnapshot(revision: 9, policies: [policy])
}

@Test func saveOfASnapshotOver16MiBThrowsAndKeepsTheOldFileAndLeavesNoTemporaryFile() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    let first = try sampleSnapshot(revision: 1)
    try SnapshotFile.save(first, to: url)
    let before = try Data(contentsOf: url)
    #expect(throws: (any Error).self) { try SnapshotFile.save(try snapshot(nameLength: sixteenMiB), to: url) }
    #expect(SnapshotFile.load(from: url) == first)
    #expect(try Data(contentsOf: url) == before)
    #expect(fileMode(url) == 0o600)
    #expect(entryNames(tmp.url) == ["snapshot.json"])
}

@Test func saveOfAnOversizedSnapshotWithoutAnExistingFileCreatesNothing() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    #expect(throws: (any Error).self) { try SnapshotFile.save(try snapshot(nameLength: sixteenMiB), to: url) }
    #expect(entryNames(tmp.url).isEmpty)
    #expect(SnapshotFile.load(from: url) == nil)
}

@Test func saveAcceptsASnapshotOfExactly16MiBAndRejectsOneByteMore() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let url = tmp.sub("snapshot.json")
    try SnapshotFile.save(try snapshot(nameLength: 0), to: url)
    let baseSize = try Data(contentsOf: url).count
    let fitting = try snapshot(nameLength: sixteenMiB - baseSize)
    try SnapshotFile.save(fitting, to: url)
    #expect(try Data(contentsOf: url).count == sixteenMiB, "the encoding no longer grows one byte per name character")
    #expect(SnapshotFile.load(from: url) == fitting)

    #expect(throws: (any Error).self) {
        try SnapshotFile.save(try snapshot(nameLength: sixteenMiB - baseSize + 1), to: url)
    }
    #expect(SnapshotFile.load(from: url) == fitting)
    #expect(entryNames(tmp.url) == ["snapshot.json"])
}
