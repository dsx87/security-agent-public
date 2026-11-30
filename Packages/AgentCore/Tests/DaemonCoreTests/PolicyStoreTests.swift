import Foundation
import DaemonCore
import PolicyModel
import Testing

// MARK: - Directories and file modes

@Test func storeCreatesMissingDirectoriesOwnerOnly() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let base = tmp.sub("state/agent")
    try FileManager.default.createDirectory(at: base.deletingLastPathComponent(), withIntermediateDirectories: true)
    _ = try PolicyStore(directory: base)
    #expect(mode(base) == 0o700, "assumed: the directory passed to init is the daemon's base directory")
    #expect(mode(base.appendingPathComponent("policies")) == 0o700)
}

@Test func storeTightensExistingDirectories() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let policies = tmp.sub("policies")
    try FileManager.default.createDirectory(at: policies, withIntermediateDirectories: false)
    try setMode(0o755, policies)
    try setMode(0o755, tmp.url)
    _ = try PolicyStore(directory: tmp.url)
    #expect(mode(tmp.url) == 0o700)
    #expect(mode(policies) == 0o700)
}

@Test func storeFilesAreOwnerOnly() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    let policy = try makePolicy()
    try store.put(policy)
    let files = policyFiles(in: tmp.url)
    #expect(files.count == 1)
    #expect(files.compactMap(mode) == [0o600])
    #expect(policyFileIDs(in: tmp.url) == [policy.id])
    #expect(mode(tmp.url) == 0o700)
    #expect(mode(tmp.sub("policies")) == 0o700)
}

@Test func overwritingAPolicyKeepsTheFileOwnerOnly() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    try store.put(makePolicy(revision: 1))
    for file in policyFiles(in: tmp.url) { try setMode(0o644, file) }
    try store.put(makePolicy(revision: 2))
    #expect(policyFiles(in: tmp.url).compactMap(mode) == [0o600])
    #expect(try store.all().map(\.revision) == [2])
}

@Test func putLeavesNoTemporaryFilesBehind() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    for revision in 1...3 { try store.put(makePolicy(revision: revision)) }
    try store.put(makePolicy(id: testID(2), name: "Bravo"))
    #expect(entryNames(tmp.sub("policies")).count == 2)
    #expect(entryNames(tmp.sub("policies")).allSatisfy { $0.hasSuffix(".json") })
}

// MARK: - Reading

@Test func allOnAnEmptyStoreIsEmpty() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    #expect(try PolicyStore(directory: tmp.url).all().isEmpty)
}

@Test func putThenAllRoundTripsTheFullPolicy() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    let policy = try PolicyCodec.decode(policyJSON(name: "Политика 日本語 😀 \"quoted\"", revision: 9, enabled: false))
    try store.put(policy)
    #expect(try store.all() == [policy])
}

@Test func putOfAnExistingIDReplacesItWithoutASecondFile() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    try store.put(makePolicy(name: "Alpha", revision: 1))
    try store.put(makePolicy(name: "Renamed", revision: 5))
    let all = try store.all()
    #expect(all.map(\.name) == ["Renamed"])
    #expect(all.map(\.revision) == [5])
    #expect(policyFiles(in: tmp.url).count == 1)
}

@Test func putKeepsAMaximumRevision() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    try store.put(makePolicy(revision: Int.max))
    #expect(try store.all().map(\.revision) == [Int.max])
}

@Test func allSortsPoliciesByName() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    try store.put(makePolicy(id: testID(1), name: "Charlie"))
    try store.put(makePolicy(id: testID(2), name: "Alpha"))
    try store.put(makePolicy(id: testID(3), name: "Bravo"))
    #expect(try store.all().map(\.name) == ["Alpha", "Bravo", "Charlie"])
}

@Test func allBreaksNameTiesByID() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    try store.put(makePolicy(id: testID(0x30), name: "Same"))
    try store.put(makePolicy(id: testID(0x10), name: "Same"))
    try store.put(makePolicy(id: testID(0x20), name: "Same"))
    #expect(try store.all().map { $0.id.uuidString.lowercased() } == [testID(0x10), testID(0x20), testID(0x30)])
}

@Test func storeSurvivesARestart() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let policy = try makePolicy()
    try PolicyStore(directory: tmp.url).put(policy)
    #expect(try PolicyStore(directory: tmp.url).all() == [policy])
}

// MARK: - Corrupt and foreign files

@Test func storeSkipsCorruptFile() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    let valid = try makePolicy()
    try store.put(valid)
    try Data("this is not json".utf8).write(to: tmp.sub("policies/\(UUID().uuidString).json"))
    #expect(try store.all() == [valid])
}

@Test func storeSkipsUnreadablePolicyFiles() throws {
    var invalidUTF8 = Data(#"{"schema_version":1,"id":"\#(testID(9))","name":""#.utf8)
    invalidUTF8.append(contentsOf: [0xFF, 0xFE, 0xC0, 0x80, 0xED, 0xA0, 0x80])
    invalidUTF8.append(Data(#"","target":{"match":[{"signing_id":"a.b","team_id":"ABCDE12345"}]}}"#.utf8))
    let nameForInvalid = testID(9)
    let cases: [(label: String, name: String, content: Data)] = [
        ("empty file", "\(UUID().uuidString).json", Data()),
        ("array instead of object", "\(UUID().uuidString).json", Data("[]".utf8)),
        ("invalid UTF-8", "\(nameForInvalid).json", invalidUTF8),
        ("larger than the codec limit", "\(testID(8)).json", padded(policyJSON(id: testID(8)), to: 2 * 1024 * 1024)),
        // Review Focus 4: stored files go through the same validation as imports.
        ("bad port", "\(testID(7)).json", policyJSON(id: testID(7), ports: "[70000]")),
        ("unknown action", "\(testID(6)).json", policyJSON(id: testID(6), networkAction: "allow")),
        ("duplicate rule id", "\(testID(5)).json", policyJSON(id: testID(5), secondRuleID: "r1")),
    ]
    for testCase in cases {
        let tmp = try TempDir()
        defer { tmp.remove() }
        let store = try PolicyStore(directory: tmp.url)
        let valid = try makePolicy()
        try store.put(valid)
        try testCase.content.write(to: tmp.sub("policies/\(testCase.name)"))
        #expect(try store.all() == [valid], "\(testCase.label)")
    }
}

@Test func allSkipsAFileWhoseNameDoesNotMatchItsPolicyID() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    let policy = try makePolicy()
    try store.put(policy)
    let original = try #require(policyFiles(in: tmp.url).first)
    try FileManager.default.copyItem(at: original, to: tmp.sub("policies/\(testID(0x77)).json"))
    #expect(try store.all() == [policy])
}

@Test func allIgnoresFilesThatAreNotJSONPolicies() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    let policy = try makePolicy()
    try store.put(policy)
    let other = try makePolicy(id: testID(2), name: "Bravo")
    try PolicyCodec.encode(other).write(to: tmp.sub("policies/\(other.id.uuidString).json.bak"))
    try PolicyCodec.encode(other).write(to: tmp.sub("policies/\(other.id.uuidString).txt"))
    try Data().write(to: tmp.sub("policies/.DS_Store"))
    try FileManager.default.createDirectory(at: tmp.sub("policies/nested"), withIntermediateDirectories: false)
    #expect(try store.all() == [policy])
}

// MARK: - Delete

@Test func deleteRemovesThePolicyAndItsFile() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    let policy = try makePolicy()
    try store.put(policy)
    try store.delete(id: policy.id)
    #expect(try store.all().isEmpty)
    #expect(policyFiles(in: tmp.url).isEmpty)
}

@Test func deleteLeavesOtherPoliciesAlone() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    let a = try makePolicy(id: testID(1), name: "Alpha")
    let b = try makePolicy(id: testID(2), name: "Bravo")
    try store.put(a)
    try store.put(b)
    try store.delete(id: a.id)
    #expect(try store.all() == [b])
}

// MARK: - Failures

@Test(.enabled(if: getuid() != 0, notRootReason))
func putThrowsWhenThePoliciesDirectoryIsNotWritable() throws {
    let tmp = try TempDir()
    defer { tmp.remove() }
    let store = try PolicyStore(directory: tmp.url)
    let existing = try makePolicy()
    try store.put(existing)
    try setMode(0o500, tmp.sub("policies"))
    #expect(throws: (any Error).self) { try store.put(makePolicy(id: testID(2), name: "Bravo")) }
    try setMode(0o700, tmp.sub("policies"))
    #expect(try store.all() == [existing])
}
