import Foundation
import AgentIPC
import DaemonCore
import PolicyModel
import Testing

private let ids = Harness.ids

/// Everything a failed command must leave alone.
private struct Observed: Equatable {
    var files: [String: Data?]
    var current: PolicySnapshot
    var publishedCount: Int
}

private func observe(_ h: Harness) -> Observed {
    Observed(files: tree(h.dir.url), current: h.snapshots.current, publishedCount: h.published.all.count)
}

// MARK: - Authorization

@Test func importRequiresModifyRight() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    let before = observe(h)
    let response = h.importPolicy(policyJSON())
    #expect(failureValue(response)?.code == .notAuthorized)
    #expect(try h.store.all().isEmpty)
    #expect(observe(h) == before)
}

@Test func importChecksTheModifyRightWithTheCallersAuthorizationForm() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON())
    #expect(h.auth.calls == [FakeAuthorization.Call(externalForm: authForm, right: ids.modifyRight)])
}

@Test func importWithOnlyTheReadAllRightIsNotAuthorized() throws {
    let h = try Harness(modify: false, readAll: true)
    defer { h.dir.remove() }
    #expect(failureValue(h.importPolicy(policyJSON()))?.code == .notAuthorized)
    #expect(h.published.all.isEmpty)
}

@Test func unauthorizedImportOfGarbageIsNotAuthorizedRatherThanInvalidInput() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    #expect(failureValue(h.importPolicy(json("not json")))?.code == .notAuthorized)
    #expect(failureValue(h.importPolicy(Data()))?.code == .notAuthorized)
}

@Test func unauthorizedDeleteOfAMalformedIDIsNotAuthorizedRatherThanInvalidInput() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    #expect(failureValue(h.deletePolicy("not-a-uuid"))?.code == .notAuthorized)
    #expect(h.auth.rightsAsked == [ids.modifyRight])
}

@Test func deleteRequiresModifyRightAndRemovesNothingWithout() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.importPolicy(policyJSON())) != nil)
    h.auth.setGranted([ids.readAllRight])
    let before = observe(h)
    #expect(failureValue(h.deletePolicy(testID(1)))?.code == .notAuthorized)
    #expect(observe(h) == before)
    #expect(try h.store.all().count == 1)
}

@Test func deleteChecksTheModifyRightWithTheCallersAuthorizationForm() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON())
    h.auth.clearCalls()
    _ = h.deletePolicy(testID(1))
    #expect(h.auth.calls == [FakeAuthorization.Call(externalForm: authForm, right: ids.modifyRight)])
}

@Test func listPoliciesNeedsNoAuthorization() throws {
    let h = try Harness(modify: false, readAll: false)
    defer { h.dir.remove() }
    try h.store.put(makePolicy())
    #expect(okValue(h.commands.listPolicies())?.count == 1)
    #expect(h.auth.calls.isEmpty)
}

// MARK: - Import

@Test func importStoresAndPublishesSnapshot() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let expected = try makePolicy(revision: 7)
    let response = h.importPolicy(policyJSON(revision: 7))
    #expect(okValue(response) == expected)
    #expect(try h.store.all() == [expected])
    #expect(h.published.all == [PolicySnapshot(revision: 1, policies: [expected])])
    #expect(h.snapshots.current == PolicySnapshot(revision: 1, policies: [expected]))
}

@Test func importedPolicyFileAndStateFileAreOwnerOnly() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON())
    #expect(policyFiles(in: h.dir.url).compactMap(mode) == [0o600])
    #expect(mode(h.dir.sub("state.json")) == 0o600)
    #expect(mode(h.dir.url) == 0o700)
    #expect(mode(h.dir.sub("policies")) == 0o700)
}

@Test func reimportSameIDBumpsRevision() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.importPolicy(policyJSON(revision: 3)))?.revision == 3)
    #expect(okValue(h.importPolicy(policyJSON(revision: 99)))?.revision == 4)
    #expect(try h.store.all().map(\.revision) == [4])
    #expect(h.published.all.map(\.revision) == [1, 2])
    #expect(h.published.all.last?.policies.map(\.revision) == [4])
}

@Test func reimportIgnoresALowerFileRevision() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(revision: 10))
    #expect(okValue(h.importPolicy(policyJSON(revision: 1)))?.revision == 11)
}

@Test func reimportReplacesTheStoredContent() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(name: "Alpha"))
    let response = h.importPolicy(policyJSON(name: "Renamed", enabled: false))
    #expect(okValue(response)?.name == "Renamed")
    let stored = try h.store.all()
    #expect(stored.map(\.name) == ["Renamed"])
    #expect(stored.map(\.enabled) == [false])
    #expect(policyFiles(in: h.dir.url).count == 1)
}

@Test(arguments: [0, -1, Int.min])
func newPolicyWithANonPositiveRevisionIsStoredAtRevisionOne(revision: Int) throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.importPolicy(policyJSON(revision: revision)))?.revision == 1)
    #expect(try h.store.all().map(\.revision) == [1])
}

@Test func reimportAtMaximumRevisionStaysAtMaximumInsteadOfTrapping() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.importPolicy(policyJSON(revision: Int.max)))?.revision == Int.max)
    #expect(okValue(h.importPolicy(policyJSON(revision: 1)))?.revision == Int.max)
    #expect(try h.store.all().map(\.revision) == [Int.max])
    #expect(h.published.all.map(\.revision) == [1, 2])
}

@Test func reimportOfAPolicyWithTheSameIDAfterDeleteIsNewAgain() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(revision: 5))
    _ = h.importPolicy(policyJSON(revision: 5))
    _ = h.deletePolicy(testID(1))
    #expect(okValue(h.importPolicy(policyJSON(revision: 2)))?.revision == 2)
}

@Test func importAcceptsAFileOfExactlyTheSizeLimit() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let data = padded(policyJSON(), to: PolicyCodec.maxBytes)
    #expect(data.count == 1_048_576)
    #expect(okValue(h.importPolicy(data)) != nil)
}

// MARK: - Failed imports leave no trace (Review Focus 4)

private func hostileImports(id: String) -> [(label: String, data: Data)] {
    var invalidUTF8 = Data(#"{"schema_version":1,"id":"\#(id)","name":""#.utf8)
    invalidUTF8.append(contentsOf: [0xFF, 0xFE, 0xC0, 0x80, 0xED, 0xA0, 0x80])
    invalidUTF8.append(Data(#"","target":{"match":[{"signing_id":"a.b","team_id":"ABCDE12345"}]}}"#.utf8))
    return [
        ("not JSON", json("this is not json")),
        ("empty data", Data()),
        ("JSON array", json("[]")),
        ("2 MiB of whitespace", Data(repeating: 0x20, count: 2 * 1024 * 1024)),
        ("valid policy one byte over the limit", padded(policyJSON(id: id), to: PolicyCodec.maxBytes + 1)),
        ("invalid UTF-8", invalidUTF8),
        ("duplicate rule id", policyJSON(id: id, secondRuleID: "r1")),
        ("port out of range", policyJSON(id: id, ports: "[70000]")),
        ("port zero", policyJSON(id: id, ports: "[0]")),
        ("unknown action", policyJSON(id: id, networkAction: "allow")),
        ("alert action", policyJSON(id: id, networkAction: "alert")),
        ("empty name", policyJSON(id: id, name: "")),
    ]
}

@Test func failedImportLeavesStoreUnchanged() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let before = observe(h)
    for (label, data) in hostileImports(id: testID(1)) {
        let error = failureValue(h.importPolicy(data))
        #expect(error?.code == .invalidInput, "\(label)")
        #expect(error?.message.isEmpty == false, "\(label): a readable message")
        #expect(observe(h) == before, "\(label)")
    }
    #expect(try h.store.all().isEmpty)
}

@Test func failedReimportLeavesTheExistingPolicyUnchanged() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let existing = try #require(okValue(h.importPolicy(policyJSON(revision: 3))))
    let before = observe(h)
    for (label, data) in hostileImports(id: testID(1)) {
        #expect(failureValue(h.importPolicy(data))?.code == .invalidInput, "\(label)")
        #expect(observe(h) == before, "\(label)")
    }
    #expect(try h.store.all() == [existing])
    #expect(h.published.all.count == 1)
}

// MARK: - Delete

@Test func deleteRemovesThePolicyAndPublishesASnapshotWithoutIt() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let keep = try #require(okValue(h.importPolicy(policyJSON(id: testID(1), name: "Alpha"))))
    _ = h.importPolicy(policyJSON(id: testID(2), name: "Bravo"))
    #expect(okValue(h.deletePolicy(testID(2))) != nil)
    #expect(try h.store.all() == [keep])
    #expect(h.published.all.count == 3)
    #expect(h.published.all.last == PolicySnapshot(revision: 3, policies: [keep]))
    #expect(policyFiles(in: h.dir.url).count == 1)
}

@Test func deleteAcceptsALowercaseUUID() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let id = "ABCDEF01-0000-4000-8000-000000000000"
    _ = h.importPolicy(policyJSON(id: id))
    #expect(okValue(h.deletePolicy(id.lowercased())) != nil)
    #expect(try h.store.all().isEmpty)
}

@Test(arguments: ["", "not-a-uuid", "../state", "../../etc/passwd", "6f1c2e0a-5b3d-4e7a-9c11-2a8b7d4f0e3", " ", "{}"])
func deleteOfAMalformedIDIsInvalidInputAndChangesNothing(id: String) throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON())
    let before = observe(h)
    #expect(failureValue(h.deletePolicy(id))?.code == .invalidInput, "\(id)")
    #expect(observe(h) == before)
}

@Test func deleteOfAnUnknownIDIsInvalidInputAndPublishesNothing() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(id: testID(1)))
    let before = observe(h)
    #expect(failureValue(h.deletePolicy(testID(2)))?.code == .invalidInput)
    #expect(observe(h) == before)
}

@Test func deletingTheSamePolicyTwiceFailsTheSecondTime() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON())
    #expect(okValue(h.deletePolicy(testID(1))) != nil)
    let before = observe(h)
    #expect(failureValue(h.deletePolicy(testID(1)))?.code == .invalidInput)
    #expect(observe(h) == before)
}

// MARK: - List

@Test func listPoliciesReturnsEveryStoredPolicySortedByName() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(id: testID(1), name: "Charlie"))
    _ = h.importPolicy(policyJSON(id: testID(2), name: "Alpha", enabled: false))
    _ = h.importPolicy(policyJSON(id: testID(3), name: "Bravo"))
    #expect(okValue(h.commands.listPolicies())?.map(\.name) == ["Alpha", "Bravo", "Charlie"])
}

@Test func listPoliciesOfAnEmptyStoreIsEmpty() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.commands.listPolicies())?.isEmpty == true)
}

// MARK: - Snapshots and publishing

@Test func importOfADisabledPolicyPublishesASnapshotWithoutIt() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let on = try #require(okValue(h.importPolicy(policyJSON(id: testID(1), name: "Alpha"))))
    _ = h.importPolicy(policyJSON(id: testID(2), name: "Bravo", enabled: false))
    #expect(h.published.all.map(\.revision) == [1, 2])
    #expect(h.published.all.last?.policies == [on])
    #expect(try h.store.all().count == 2)
}

@Test func disablingAPolicyByReimportRemovesItFromTheNextSnapshot() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(enabled: true))
    #expect(h.published.all.last?.policies.count == 1)
    _ = h.importPolicy(policyJSON(enabled: false))
    #expect(h.published.all.last?.policies.isEmpty == true)
    #expect(h.published.all.last?.revision == 2)
}

@Test func snapshotPoliciesFollowStoreOrderEvenWhenImportOrderDiffers() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(id: testID(3), name: "Charlie"))
    _ = h.importPolicy(policyJSON(id: testID(1), name: "Alpha"))
    _ = h.importPolicy(policyJSON(id: testID(2), name: "Bravo"))
    #expect(h.published.all.last?.policies.map(\.name) == ["Alpha", "Bravo", "Charlie"])
}

@Test func eachSuccessfulMutationPublishesExactlyOnceWithThePersistedRevision() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(id: testID(1), name: "Alpha"))
    #expect(h.published.all.count == 1)
    _ = h.importPolicy(policyJSON(id: testID(2), name: "Bravo"))
    #expect(h.published.all.count == 2)
    _ = h.deletePolicy(testID(1))
    #expect(h.published.all.count == 3)
    #expect(h.published.all.map(\.revision) == [1, 2, 3])
    #expect(try SnapshotState(directory: h.dir.url).current.revision == 3)
    #expect(h.published.all.last == PolicySnapshot(revision: 3, policies: try h.store.all()))
}

@Test func restartedDaemonContinuesSnapshotNumbering() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON())
    let snapshots = try SnapshotState(directory: h.dir.url)
    let store = try PolicyStore(directory: h.dir.url)
    let published = PublishedSnapshots()
    let commands = DaemonCommands(
        store: store, snapshots: snapshots, live: LiveState(), auth: h.auth, ids: ids, publish: published.publish)
    _ = commands.importPolicy(json: policyJSON(id: testID(2), name: "Bravo"), authorization: authForm)
    #expect(published.all.map(\.revision) == [2])
    #expect(published.all.first?.policies.count == 2)
}

// MARK: - Viewer

@Test func viewerWithoutAllUsersIsTheCallerAndDoesNotConsultAuthorization() throws {
    let h = try Harness(modify: false, readAll: false)
    defer { h.dir.remove() }
    #expect(try h.commands.viewer(callerUID: 501, allUsers: false, authorization: authForm).get() == .user(501))
    #expect(h.auth.calls.isEmpty)
}

@Test func viewerForRootWithoutAllUsersIsStillAUserViewer() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(try h.commands.viewer(callerUID: 0, allUsers: false, authorization: authForm).get() == .user(0))
    #expect(h.auth.calls.isEmpty)
}

@Test func allUsersNeedsReadAllRight() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    let result = h.commands.viewer(callerUID: 501, allUsers: true, authorization: authForm)
    #expect(throws: XPCError.self) { try result.get() }
    if case .failure(let error) = result { #expect(error.code == .notAuthorized) } else { Issue.record("expected failure") }
}

@Test func allUsersWithOnlyTheModifyRightIsNotAuthorized() throws {
    let h = try Harness(modify: true, readAll: false)
    defer { h.dir.remove() }
    if case .failure(let error) = h.commands.viewer(callerUID: 0, allUsers: true, authorization: authForm) {
        #expect(error.code == .notAuthorized)
    } else {
        Issue.record("expected failure")
    }
    #expect(h.auth.rightsAsked == [ids.readAllRight])
}

@Test func authorizedAllUsersIsAdminAndChecksTheReadAllRightOnce() throws {
    let h = try Harness(modify: false, readAll: true)
    defer { h.dir.remove() }
    #expect(try h.commands.viewer(callerUID: 501, allUsers: true, authorization: authForm).get() == .admin)
    #expect(h.auth.calls == [FakeAuthorization.Call(externalForm: authForm, right: ids.readAllRight)])
}

@Test func adminViewerSeesRowsOfEveryUser() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    h.live.merge([delta(flowKey(uid: 501), flowStats(out: 1)), delta(flowKey(uid: 0), flowStats(out: 2))])
    let viewer = try h.commands.viewer(callerUID: 501, allUsers: true, authorization: authForm).get()
    #expect(h.live.rows(for: viewer).count == 2)
}

@Test func userViewerSeesOnlyTheCallersRows() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    h.live.merge([delta(flowKey(uid: 501), flowStats(out: 1)), delta(flowKey(uid: 0), flowStats(out: 2))])
    let viewer = try h.commands.viewer(callerUID: 501, allUsers: false, authorization: authForm).get()
    #expect(h.live.rows(for: viewer).map(\.key.origin.process.uid) == [501])
}

// MARK: - Storage failures

@Test(.enabled(if: getuid() != 0, notRootReason))
func importIntoAnUnwritablePoliciesDirectoryIsStorageFailedAndPublishesNothing() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(id: testID(1), name: "Alpha"))
    try setMode(0o500, h.dir.sub("policies"))
    let before = observe(h)
    #expect(failureValue(h.importPolicy(policyJSON(id: testID(2), name: "Bravo")))?.code == .storageFailed)
    #expect(observe(h) == before)
    #expect(h.snapshots.current.revision == 1)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func deleteFromAnUnwritablePoliciesDirectoryIsStorageFailedAndPublishesNothing() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON())
    try setMode(0o500, h.dir.sub("policies"))
    let before = observe(h)
    #expect(failureValue(h.deletePolicy(testID(1)))?.code == .storageFailed)
    #expect(observe(h) == before)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func snapshotWriteFailureAfterTheStoreWriteIsStorageFailedThenTheNextMutationRepublishes() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let a = try #require(okValue(h.importPolicy(policyJSON(id: testID(1), name: "Alpha"))))
    try setMode(0o400, h.dir.sub("state.json"))
    try setMode(0o500, h.dir.url)
    #expect(failureValue(h.importPolicy(policyJSON(id: testID(2), name: "Bravo")))?.code == .storageFailed)
    #expect(h.published.all.count == 1)
    #expect(h.snapshots.current.revision == 1)
    try setMode(0o700, h.dir.url)
    try setMode(0o600, h.dir.sub("state.json"))
    #expect(okValue(h.importPolicy(policyJSON(id: testID(3), name: "Charlie"))) != nil)
    #expect(h.published.all.count == 2)
    #expect(h.published.all.last?.revision == 2)
    #expect(h.published.all.last?.policies.map(\.name) == ["Alpha", "Bravo", "Charlie"])
    #expect(h.published.all.last?.policies.first == a)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func deleteOfAPolicyGoneFromTheStoreButStillInTheSnapshotRepublishesAndSucceeds() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(id: testID(1), name: "Alpha"))
    #expect(h.published.all.count == 1)
    try setMode(0o400, h.dir.sub("state.json"))
    try setMode(0o500, h.dir.url)
    #expect(failureValue(h.deletePolicy(testID(1)))?.code == .storageFailed)
    #expect(try h.store.all().isEmpty, "the store write succeeded before the snapshot write failed")
    #expect(h.snapshots.current.policies.count == 1, "the snapshot still lists the policy")
    #expect(h.published.all.count == 1)
    try setMode(0o700, h.dir.url)
    try setMode(0o600, h.dir.sub("state.json"))

    #expect(okValue(h.deletePolicy(testID(1))) != nil)
    #expect(h.published.all.count == 2)
    #expect(h.published.all.last?.revision == 2)
    #expect(h.published.all.last?.policies.isEmpty == true)
    #expect(h.snapshots.current == h.published.all.last)

    let before = observe(h)
    #expect(failureValue(h.deletePolicy(testID(1)))?.code == .invalidInput)
    #expect(observe(h) == before)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func snapshotWriteFailureOnTheFirstEverMutationDoesNotPublish() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try setMode(0o500, h.dir.url)
    #expect(failureValue(h.importPolicy(policyJSON()))?.code == .storageFailed)
    #expect(h.published.all.isEmpty)
    #expect(h.snapshots.current.revision == 0)
}

// MARK: - Concurrency

@Test func concurrentImportsOfOneIDLoseNoUpdate() async throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let commands = h.commands
    let data = policyJSON(revision: 1)
    let count = 50
    let results = await withTaskGroup(of: Int?.self) { group in
        for _ in 0..<count {
            group.addTask { okValue(commands.importPolicy(json: data, authorization: authForm))?.revision }
        }
        var out: [Int?] = []
        for await result in group { out.append(result) }
        return out
    }
    #expect(results.compactMap { $0 }.count == count, "every import succeeds")
    #expect(Set(results.compactMap { $0 }) == Set(1...count), "each import saw a distinct stored revision")
    let stored = try h.store.all()
    #expect(stored.map(\.revision) == [count])
    #expect(policyFiles(in: h.dir.url).count == 1)
    let published = h.published.all
    #expect(published.count == count)
    #expect(Set(published.map(\.revision)) == Set((1...UInt64(count))))
    for snapshot in published {
        #expect(snapshot.policies.map(\.revision) == [Int(snapshot.revision)], "snapshot \(snapshot.revision)")
    }
    #expect(h.snapshots.current.revision == UInt64(count))
    #expect(try SnapshotState(directory: h.dir.url).current.revision == UInt64(count))
}

@Test func concurrentImportsOfDistinctIDsAreAllStoredAndNumberedOnce() async throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let commands = h.commands
    let count = 50
    let ok = await withTaskGroup(of: Bool.self) { group in
        for n in 1...count {
            let data = policyJSON(id: testID(n), name: String(format: "Name %03d", n))
            group.addTask { okValue(commands.importPolicy(json: data, authorization: authForm)) != nil }
        }
        var all = true
        for await result in group { all = all && result }
        return all
    }
    #expect(ok)
    #expect(try h.store.all().count == count)
    let published = h.published.all
    #expect(Set(published.map(\.revision)) == Set((1...UInt64(count))))
    #expect(published.count == count)
    for snapshot in published {
        #expect(snapshot.policies.count == Int(snapshot.revision), "snapshot \(snapshot.revision)")
    }
    #expect(published.first { $0.revision == UInt64(count) }?.policies.count == count)
}

@Test func concurrentImportsAndDeletesKeepSnapshotsInStepWithTheStore() async throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let commands = h.commands
    for n in 1...10 { _ = h.importPolicy(policyJSON(id: testID(n), name: String(format: "Name %03d", n))) }
    await withTaskGroup(of: Void.self) { group in
        for n in 1...10 {
            group.addTask { _ = commands.deletePolicy(id: testID(n), authorization: authForm) }
            group.addTask {
                _ = commands.importPolicy(
                    json: policyJSON(id: testID(n + 10), name: String(format: "Name %03d", n + 10)), authorization: authForm)
            }
        }
    }
    let stored = try h.store.all()
    #expect(stored.map(\.name) == (11...20).map { String(format: "Name %03d", $0) })
    #expect(h.published.all.count == 30)
    #expect(Set(h.published.all.map(\.revision)) == Set((1...UInt64(30))))
    let last = h.published.all.first { $0.revision == 30 }
    #expect(last == PolicySnapshot(revision: 30, policies: stored))
}

// MARK: - Sequence test against a model

@Test func randomCommandSequencesMatchAModel() throws {
    struct Model {
        var policies: [Int: (revision: Int, enabled: Bool)] = [:]
        var snapshotRevision: UInt64 = 0
        var publishedCount = 0
    }
    for seed: UInt64 in [1, 2, 3] {
        var rng = SeededGenerator(seed: seed)
        let h = try Harness()
        defer { h.dir.remove() }
        var model = Model()
        func name(_ n: Int) -> String { "Policy \(n)" }
        for step in 0..<150 {
            let n = rng.int(0..<5)
            let op = rng.int(0..<6)
            let context = "seed \(seed) step \(step) op \(op) policy \(n)"
            var mutated = false
            switch op {
            case 0, 1, 2:
                let revision = rng.pick([-1, 0, 1, 5, 100])
                let enabled = rng.int(0..<3) != 0
                let response = h.importPolicy(policyJSON(id: testID(n + 1), name: name(n), revision: revision, enabled: enabled))
                let expectedRevision = model.policies[n].map { $0.revision + 1 } ?? max(revision, 1)
                #expect(okValue(response)?.revision == expectedRevision, "\(context)")
                model.policies[n] = (expectedRevision, enabled)
                mutated = true
            case 3:
                let response = h.deletePolicy(testID(n + 1))
                if model.policies[n] != nil {
                    #expect(okValue(response) != nil, "\(context)")
                    model.policies[n] = nil
                    mutated = true
                } else {
                    #expect(failureValue(response)?.code == .invalidInput, "\(context)")
                }
            case 4:
                #expect(failureValue(h.importPolicy(json("garbage")))?.code == .invalidInput, "\(context)")
            default:
                h.auth.setGranted([])
                let response = rng.int(0..<2) == 0
                    ? failureValue(h.importPolicy(policyJSON(id: testID(n + 1), name: name(n))))
                    : failureValue(h.deletePolicy(testID(n + 1)))
                #expect(response?.code == .notAuthorized, "\(context)")
                h.auth.setGranted([ids.modifyRight])
            }
            if mutated {
                model.snapshotRevision += 1
                model.publishedCount += 1
            }
            let expected = model.policies.sorted { name($0.key) < name($1.key) }
            let stored = try h.store.all()
            #expect(stored.map(\.name) == expected.map { name($0.key) }, "\(context)")
            #expect(stored.map(\.revision) == expected.map(\.value.revision), "\(context)")
            #expect(h.published.all.count == model.publishedCount, "\(context)")
            #expect(h.snapshots.current.revision == model.snapshotRevision, "\(context)")
            if mutated, let last = h.published.all.last {
                #expect(last.revision == model.snapshotRevision, "\(context)")
                #expect(last.policies.map(\.name) == expected.filter(\.value.enabled).map { name($0.key) }, "\(context)")
                #expect(last == h.snapshots.current, "\(context)")
            }
        }
    }
}
