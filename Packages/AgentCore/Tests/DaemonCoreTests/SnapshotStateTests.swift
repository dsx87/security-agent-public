import Foundation
import AgentIPC
import DaemonCore
import PolicyModel
import Testing

@Test func snapshotStartsAtRevisionZeroWithNoPolicies() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    #expect(try SnapshotState(directory: tmp.url).current == PolicySnapshot(revision: 0, policies: []))
}

@Test func snapshotRevisionsIncreaseByOneAndCurrentFollows() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let state = try SnapshotState(directory: tmp.url)
    let policy = try makePolicy()
    for expected: UInt64 in 1...3 {
        let snapshot = try state.next(policies: [policy])
        #expect(snapshot == PolicySnapshot(revision: expected, policies: [policy]))
        #expect(state.current == snapshot)
    }
}

@Test func disabledPoliciesLeftOutOfSnapshot() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let state = try SnapshotState(directory: tmp.url)
    let on1 = try makePolicy(id: testID(1), name: "Alpha", enabled: true)
    let off = try makePolicy(id: testID(2), name: "Bravo", enabled: false)
    let on2 = try makePolicy(id: testID(3), name: "Charlie", enabled: true)
    let snapshot = try state.next(policies: [on1, off, on2])
    #expect(snapshot.policies == [on1, on2])
    #expect(state.current.policies == [on1, on2])
}

@Test func snapshotKeepsTheOrderOfThePoliciesItIsGiven() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let state = try SnapshotState(directory: tmp.url)
    let a = try makePolicy(id: testID(1), name: "Alpha")
    let b = try makePolicy(id: testID(2), name: "Bravo")
    let c = try makePolicy(id: testID(3), name: "Charlie")
    #expect(try state.next(policies: [c, a, b]).policies == [c, a, b])
}

@Test func snapshotOfOnlyDisabledPoliciesIsEmptyButStillGetsANewRevision() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let state = try SnapshotState(directory: tmp.url)
    let off = try makePolicy(enabled: false)
    #expect(try state.next(policies: [off]) == PolicySnapshot(revision: 1, policies: []))
    #expect(try state.next(policies: []) == PolicySnapshot(revision: 2, policies: []))
}

@Test func snapshotRevisionSurvivesRestart() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let first = try SnapshotState(directory: tmp.url)
    _ = try first.next(policies: [])
    _ = try first.next(policies: [try makePolicy()])
    let second = try SnapshotState(directory: tmp.url)
    #expect(second.current.revision == 2)
    #expect(second.current.policies.isEmpty)
    #expect(try second.next(policies: []).revision == 3)
}

@Test func snapshotStateFileIsOwnerOnly() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let state = try SnapshotState(directory: tmp.url)
    _ = try state.next(policies: [])
    #expect(mode(tmp.sub("state.json")) == 0o600)
}

@Test(arguments: [
    ("garbage text", Data("not json at all".utf8)),
    ("empty file", Data()),
    ("invalid UTF-8", Data([0xFF, 0xFE, 0xC0, 0x80])),
    ("truncated", Data(#"{"revisi"#.utf8)),
])
func corruptStateFileFailsInit(label: String, content: Data) throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    try content.write(to: tmp.sub("state.json"))
    #expect(throws: (any Error).self, "\(label)") { try SnapshotState(directory: tmp.url) }
    #expect(try Data(contentsOf: tmp.sub("state.json")) == content, "a corrupt state file is left for inspection")
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func failedNextDoesNotAdvanceTheRevision() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let state = try SnapshotState(directory: tmp.url)
    try setMode(0o500, tmp.url)
    #expect(throws: (any Error).self) { try state.next(policies: []) }
    #expect(state.current.revision == 0)
    try setMode(0o700, tmp.url)
    #expect(try state.next(policies: []).revision == 1)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func failedNextAfterAnEarlierSuccessKeepsThePersistedRevision() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let state = try SnapshotState(directory: tmp.url)
    _ = try state.next(policies: [])
    try setMode(0o400, tmp.sub("state.json"))
    try setMode(0o500, tmp.url)
    #expect(throws: (any Error).self) { try state.next(policies: []) }
    #expect(state.current.revision == 1)
    try setMode(0o700, tmp.url)
    try setMode(0o600, tmp.sub("state.json"))
    #expect(try state.next(policies: []).revision == 2)
    #expect(try SnapshotState(directory: tmp.url).current.revision == 2)
}
