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

@Test func importedPolicyFileAndDirectoriesAreOwnerOnly() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON())
    #expect(policyFiles(in: h.dir.url).compactMap(mode) == [0o600])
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

@Test func eachSuccessfulMutationPublishesExactlyOnceWithTheNextRevision() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(id: testID(1), name: "Alpha"))
    #expect(h.published.all.count == 1)
    _ = h.importPolicy(policyJSON(id: testID(2), name: "Bravo"))
    #expect(h.published.all.count == 2)
    _ = h.deletePolicy(testID(1))
    #expect(h.published.all.count == 3)
    #expect(h.published.all.map(\.revision) == [1, 2, 3])
    #expect(h.published.all.last == PolicySnapshot(revision: 3, policies: try h.store.all()))
}

// MARK: - Viewer

@Test func viewerWithoutAllUsersIsTheCallerAndDoesNotConsultAuthorization() throws {
    let h = try Harness(modify: false, readAll: false)
    defer { h.dir.remove() }
    #expect(try h.commands.viewer(caller: caller(501), allUsers: false, authorization: authForm).get() == .user(501))
    #expect(h.auth.calls.isEmpty)
}

@Test func viewerForRootWithoutAllUsersIsStillAUserViewer() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(try h.commands.viewer(caller: caller(0), allUsers: false, authorization: authForm).get() == .user(0))
    #expect(h.auth.calls.isEmpty)
}

@Test func allUsersNeedsReadAllRight() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    let result = h.commands.viewer(caller: caller(501), allUsers: true, authorization: authForm)
    #expect(throws: XPCError.self) { try result.get() }
    if case .failure(let error) = result { #expect(error.code == .notAuthorized) } else { Issue.record("expected failure") }
}

@Test func allUsersWithOnlyTheModifyRightIsNotAuthorized() throws {
    let h = try Harness(modify: true, readAll: false)
    defer { h.dir.remove() }
    if case .failure(let error) = h.commands.viewer(caller: caller(0), allUsers: true, authorization: authForm) {
        #expect(error.code == .notAuthorized)
    } else {
        Issue.record("expected failure")
    }
    #expect(h.auth.rightsAsked == [ids.readAllRight])
}

@Test func authorizedAllUsersIsAdminAndChecksTheReadAllRightOnce() throws {
    let h = try Harness(modify: false, readAll: true)
    defer { h.dir.remove() }
    #expect(try h.commands.viewer(caller: caller(501), allUsers: true, authorization: authForm).get() == .admin)
    #expect(h.auth.calls == [FakeAuthorization.Call(externalForm: authForm, right: ids.readAllRight)])
}

@Test func adminViewerSeesRowsOfEveryUser() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    h.live.merge([delta(flowKey(uid: 501), flowStats(out: 1)), delta(flowKey(uid: 0), flowStats(out: 2))])
    let viewer = try h.commands.viewer(caller: caller(501), allUsers: true, authorization: authForm).get()
    #expect(h.live.rows(for: viewer).count == 2)
}

@Test func userViewerSeesOnlyTheCallersRows() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    h.live.merge([delta(flowKey(uid: 501), flowStats(out: 1)), delta(flowKey(uid: 0), flowStats(out: 2))])
    let viewer = try h.commands.viewer(caller: caller(501), allUsers: false, authorization: authForm).get()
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

// MARK: - Concurrency

@Test func concurrentImportsOfOneIDLoseNoUpdate() async throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let commands = h.commands
    let data = policyJSON(revision: 1)
    let count = 50
    let results = await withTaskGroup(of: Int?.self) { group in
        for _ in 0..<count {
            group.addTask { okValue(commands.importPolicy(json: data, authorization: authForm, caller: caller(501)))?.revision }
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
}

@Test func concurrentImportsOfDistinctIDsAreAllStoredAndNumberedOnce() async throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let commands = h.commands
    let count = 50
    let ok = await withTaskGroup(of: Bool.self) { group in
        for n in 1...count {
            let data = policyJSON(id: testID(n), name: String(format: "Name %03d", n))
            group.addTask { okValue(commands.importPolicy(json: data, authorization: authForm, caller: caller(501))) != nil }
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
            group.addTask { _ = commands.deletePolicy(id: testID(n), authorization: authForm, caller: caller(501)) }
            group.addTask {
                _ = commands.importPolicy(
                    json: policyJSON(id: testID(n + 10), name: String(format: "Name %03d", n + 10)), authorization: authForm,
                    caller: caller(501))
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

// MARK: - Audit and edit helpers

private let policyID = UUID(uuidString: testID(1)) ?? UUID()
private let otherPolicyID = UUID(uuidString: testID(2)) ?? UUID()
private let denied = Data("{}".utf8)

/// The summary an entry's detail must carry, built by hand so the expectation does not come from `PolicyChange`.
private func summary(
    _ name: String = "Alpha", added: [String] = [], removed: [String] = [], changed: [String] = [],
    enabled: Bool? = nil, auditToEnforce: [String] = [], enforceToAudit: [String] = []
) -> PolicyChangeSummary {
    PolicyChangeSummary(
        addedRules: added, removedRules: removed, changedRules: changed, enabled: enabled,
        auditToEnforce: auditToEnforce, enforceToAudit: enforceToAudit, targetChanged: false, name: name)
}

private func netRule(_ id: String, action: NetworkAction = .block, ask: AskSettings? = nil) -> NetworkRule {
    NetworkRule(id: id, dest: Destination(hosts: ["example.org"], ports: [443], transport: .tcp), action: action, ask: ask)
}

private func newPolicy(_ id: UUID = otherPolicyID, name: String = "Beta", rules: [NetworkRule] = []) -> Policy {
    Policy(
        id: id, name: name, target: Target(match: [.signed(signingID: "com.example.beta", teamID: "ABCDE12345")]),
        networkRules: rules)
}

/// The `ok` entry at `index`, field by field. `AuditDraft` is not Equatable.
private func expectOK(
    _ h: Harness, _ index: Int, action: String, target: UUID, before: Int?, after: Int?, detail: PolicyChangeSummary,
    actor: AuditActor = AuditActor(uid: 501, name: "user501", authenticatedAs: "admin"), context: String = ""
) throws {
    let entries = h.audit.entries
    guard entries.indices.contains(index) else {
        Issue.record("no entry \(index) (\(entries.count) written) \(context)")
        return
    }
    let draft = entries[index].draft
    #expect(draft.result == .ok, "\(context)")
    #expect(draft.action == action, "\(context)")
    #expect(draft.target.flatMap { UUID(uuidString: $0) } == target, "\(context)")
    #expect(draft.revBefore == before, "\(context)")
    #expect(draft.revAfter == after, "\(context)")
    #expect(draft.detail == (try detail.encoded()), "\(context): \(String(decoding: draft.detail, as: UTF8.self))")
    #expect(draft.actor == actor, "\(context)")
    #expect(entries[index].at == h.clock.now, "\(context)")
}

private func expectDenied(
    _ h: Harness, _ index: Int, action: String, uid: UInt32?, name: String?, at date: Date = TestClock.start,
    context: String = ""
) {
    let entries = h.audit.entries
    guard entries.indices.contains(index) else {
        Issue.record("no entry \(index) (\(entries.count) written) \(context)")
        return
    }
    let draft = entries[index].draft
    #expect(draft.result == .denied, "\(context)")
    #expect(draft.action == action, "\(context)")
    #expect(draft.target == nil, "\(context)")
    #expect(draft.revBefore == nil && draft.revAfter == nil, "\(context)")
    #expect(draft.detail == denied, "\(context)")
    #expect(draft.actor == AuditActor(uid: uid, name: name, authenticatedAs: nil), "\(context)")
    #expect(entries[index].at == date, "\(context)")
}

private func seeded(modify: Bool = true) throws -> Harness {
    let h = try Harness(modify: modify)
    if modify {
        #expect(okValue(h.importPolicy(policyJSON())) != nil)
    } else {
        try h.store.put(makePolicy())
    }
    return h
}

// MARK: - Every mutation is audited

@Test func everyMutationWritesOneEntry() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var count = 0
    func step(
        _ label: String, action: String, target: UUID, before: Int?, after: Int?, detail: PolicyChangeSummary,
        succeeded: Bool
    ) throws {
        #expect(succeeded, "\(label) succeeds")
        count += 1
        #expect(h.audit.entries.count == count, "\(label): exactly one entry")
        #expect(h.published.all.count == count, "\(label): exactly one snapshot")
        try expectOK(h, count - 1, action: action, target: target, before: before, after: after, detail: detail, context: label)
        h.clock.advance(by: 1)
    }

    try step(
        "import new", action: "import", target: policyID, before: nil, after: 1,
        detail: summary(added: ["r1", "r2"], enabled: true), succeeded: okValue(h.importPolicy(policyJSON())) != nil)
    try step(
        "import replace", action: "import", target: policyID, before: 1, after: 2, detail: summary(changed: ["r2"]),
        succeeded: okValue(h.importPolicy(policyJSON(revision: 99, ports: "[80]"))) != nil)
    try step(
        "disable", action: "disable", target: policyID, before: 2, after: 3, detail: summary(enabled: false),
        succeeded: okValue(h.editPolicy(.setEnabled(policy: policyID, enabled: false))) != nil)
    try step(
        "enable", action: "enable", target: policyID, before: 3, after: 4, detail: summary(enabled: true),
        succeeded: okValue(h.editPolicy(.setEnabled(policy: policyID, enabled: true))) != nil)
    try step(
        "audit", action: "audit", target: policyID, before: 4, after: 5, detail: summary(enforceToAudit: ["r2"]),
        succeeded: okValue(h.editPolicy(.setRuleAudit(policy: policyID, rule: "r2", audit: true))) != nil)
    try step(
        "enforce", action: "enforce", target: policyID, before: 5, after: 6, detail: summary(auditToEnforce: ["r2"]),
        succeeded: okValue(h.editPolicy(.setRuleAudit(policy: policyID, rule: "r2", audit: false))) != nil)
    try step(
        "add network rule", action: "edit", target: policyID, before: 6, after: 7, detail: summary(added: ["r9"]),
        succeeded: okValue(h.editPolicy(.addNetworkRule(policy: policyID, rule: netRule("r9")))) != nil)
    try step(
        "delete network rule", action: "edit", target: policyID, before: 7, after: 8, detail: summary(removed: ["r9"]),
        succeeded: okValue(h.editPolicy(.deleteRule(policy: policyID, rule: "r9"))) != nil)
    try step(
        "delete file rule", action: "edit", target: policyID, before: 8, after: 9, detail: summary(removed: ["r1"]),
        succeeded: okValue(h.editPolicy(.deleteRule(policy: policyID, rule: "r1"))) != nil)
    let beta = try makePolicy(id: testID(2), name: "Beta")
    try step(
        "create", action: "create", target: otherPolicyID, before: nil, after: 1,
        detail: summary("Beta", added: ["r1", "r2"], enabled: true),
        succeeded: okValue(h.editPolicy(.createPolicy(beta))) != nil)
    try step(
        "delete", action: "delete", target: policyID, before: 9, after: nil,
        detail: summary(removed: ["r2"]), succeeded: okValue(h.deletePolicy(testID(1))) != nil)
    try step(
        "delete the created policy", action: "delete", target: otherPolicyID, before: 1, after: nil,
        detail: summary("Beta", removed: ["r1", "r2"]), succeeded: okValue(h.deletePolicy(testID(2))) != nil)
    #expect(try h.store.all().isEmpty)
}

@Test func importDetailIsTheSortedKeySummaryJSONWithThePolicyName() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON(name: "Alpha"))
    let expected =
        #"{"addedRules":["r1","r2"],"auditToEnforce":[],"changedRules":[],"enabled":true,"enforceToAudit":[],"#
        + #""name":"Alpha","removedRules":[],"targetChanged":false}"#
    #expect(h.audit.entries.map { String(decoding: $0.draft.detail, as: UTF8.self) } == [expected])
}

@Test func deleteDetailCarriesThePolicyName() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    #expect(okValue(h.deletePolicy(testID(1))) != nil)
    let detail = String(decoding: try #require(h.audit.entries.last).draft.detail, as: UTF8.self)
    #expect(detail.contains(#""name":"Alpha""#), "\(detail)")
}

@Test func editReturnsTheStoredPolicyAndPublishesIt() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let edited = try #require(okValue(h.editPolicy(.setRuleAudit(policy: policyID, rule: "r2", audit: true))))
    #expect(edited.revision == 2)
    #expect(edited.networkRules.map(\.audit) == [true])
    #expect(try h.store.all() == [edited])
    #expect(h.published.all.last == PolicySnapshot(revision: 2, policies: [edited]))
}

@Test func disablingByEditRemovesThePolicyFromTheNextSnapshot() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    #expect(okValue(h.editPolicy(.setEnabled(policy: policyID, enabled: false)))?.enabled == false)
    #expect(h.published.all.last == PolicySnapshot(revision: 2, policies: []))
    #expect(try h.store.all().map(\.enabled) == [false])
}

@Test func createPolicyStoresAndPublishesTheNewPolicy() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let created = try #require(okValue(h.editPolicy(.createPolicy(newPolicy(rules: [netRule("n1")])))))
    #expect(created.id == otherPolicyID)
    #expect(created.revision == 1)
    #expect(try h.store.all() == [created])
    #expect(h.published.all == [PolicySnapshot(revision: 1, policies: [created])])
}

@Test func askRuleAcceptsTheBoundaryTimeouts() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    for (index, seconds) in [5, 60].enumerated() {
        let rule = netRule("ask\(index)", action: .ask, ask: AskSettings(timeoutSeconds: seconds, defaultAnswer: .block))
        #expect(okValue(h.editPolicy(.addNetworkRule(policy: policyID, rule: rule))) != nil, "timeout \(seconds)")
    }
}

// MARK: - Edit authorization

@Test func editRequiresTheModifyRightAndChecksItWithTheCallersForm() throws {
    let h = try seeded(modify: false)
    defer { h.dir.remove() }
    h.auth.setGranted([ids.readAllRight])
    let before = observe(h)
    #expect(failureValue(h.editPolicy(.setEnabled(policy: policyID, enabled: false)))?.code == .notAuthorized)
    #expect(h.auth.calls == [FakeAuthorization.Call(externalForm: authForm, right: ids.modifyRight)])
    #expect(observe(h) == before)
}

@Test func unauthorizedEditOfGarbageIsNotAuthorizedRatherThanInvalidInput() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    #expect(failureValue(h.editPolicy(data: json("not json")))?.code == .notAuthorized)
    #expect(failureValue(h.editPolicy(data: Data(), as: caller(502)))?.code == .notAuthorized)
}

// MARK: - Audit failure undoes the store write

enum Mutation: String, CaseIterable, Sendable {
    case importNew, importReplace, delete, setEnabled, setRuleAudit, deleteRule, addRule, createPolicy

    /// The failure the command replies with, or nil when it succeeds.
    func run(_ h: Harness) -> XPCError? {
        switch self {
        case .importNew: failureValue(h.importPolicy(policyJSON(id: testID(2), name: "Bravo")))
        case .importReplace: failureValue(h.importPolicy(policyJSON(name: "Renamed", revision: 40)))
        case .delete: failureValue(h.deletePolicy(testID(1)))
        case .setEnabled: failureValue(h.editPolicy(.setEnabled(policy: policyID, enabled: false)))
        case .setRuleAudit: failureValue(h.editPolicy(.setRuleAudit(policy: policyID, rule: "r2", audit: true)))
        case .deleteRule: failureValue(h.editPolicy(.deleteRule(policy: policyID, rule: "r1")))
        case .addRule: failureValue(h.editPolicy(.addNetworkRule(policy: policyID, rule: netRule("r9"))))
        case .createPolicy: failureValue(h.editPolicy(.createPolicy(newPolicy())))
        }
    }
}

@Test(arguments: Mutation.allCases)
func auditFailureUndoesTheStoreWrite(_ mutation: Mutation) throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let before = observe(h)
    let entriesBefore = h.audit.entries.count
    let callsBefore = h.changes.calls.count
    h.audit.setFailing(true)
    #expect(mutation.run(h)?.code == .storageFailed, "\(mutation)")
    #expect(observe(h) == before, "\(mutation)")
    #expect(try h.store.all() == [try makePolicy()], "\(mutation)")
    #expect(h.audit.entries.count == entriesBefore, "\(mutation)")
    #expect(h.changes.calls.count == callsBefore, "\(mutation): rulesChanged not called")

    h.audit.setFailing(false)
    let next = try #require(okValue(h.importPolicy(policyJSON(revision: 77))), "\(mutation)")
    #expect(next.revision == 2, "\(mutation): the failed change consumed no revision")
    #expect(h.published.all.map(\.revision) == [1, 2], "\(mutation): the failed change consumed no snapshot number")
}

@Test func auditFailureOnTheFirstEverImportLeavesNoFileBehind() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let before = observe(h)
    h.audit.setFailing(true)
    #expect(failureValue(h.importPolicy(policyJSON()))?.code == .storageFailed)
    #expect(observe(h) == before)
    #expect(policyFiles(in: h.dir.url).isEmpty)
}

// MARK: - Denied authorizations

@Test func deniedEditRecordsAndChangesNothing() throws {
    let h = try seeded(modify: false)
    defer { h.dir.remove() }
    let before = observe(h)
    let spoofed = AuditActor(uid: 501, name: "alice", authenticatedAs: "mallory")
    let response = h.editPolicy(.setEnabled(policy: policyID, enabled: false), as: spoofed)
    #expect(failureValue(response)?.code == .notAuthorized)
    #expect(observe(h) == before)
    #expect(h.audit.entries.count == 1)
    expectDenied(h, 0, action: "editPolicy", uid: 501, name: "alice")
    #expect(h.changes.calls.isEmpty)
}

@Test func deniedEditWithGarbageOrOversizedDataIsRecordedWithoutThePayload() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    let huge = Data(repeating: 0x41, count: PolicyCodec.maxBytes + 1)
    #expect(failureValue(h.editPolicy(data: json("not json"), as: caller(601)))?.code == .notAuthorized)
    #expect(failureValue(h.editPolicy(data: huge, as: caller(602)))?.code == .notAuthorized)
    #expect(h.audit.entries.count == 2)
    expectDenied(h, 0, action: "editPolicy", uid: 601, name: "user601")
    expectDenied(h, 1, action: "editPolicy", uid: 602, name: "user602")
}

@Test func deniedImportAndDeleteRecordTheirMethodNames() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    #expect(failureValue(h.importPolicy(policyJSON()))?.code == .notAuthorized)
    #expect(failureValue(h.deletePolicy("not-a-uuid"))?.code == .notAuthorized)
    #expect(h.audit.entries.count == 2)
    expectDenied(h, 0, action: "importPolicy", uid: 501, name: "user501")
    expectDenied(h, 1, action: "deletePolicy", uid: 501, name: "user501")
}

@Test func deniedEntriesThrottledPerUIDAndAction() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    let start = TestClock.start
    let ask = { (uid: UInt32) in _ = h.importPolicy(policyJSON(), as: caller(uid)) }

    ask(501)
    h.clock.set(start.addingTimeInterval(59.999))
    ask(501)
    #expect(h.audit.entries.count == 1, "inside 60 s: dropped")

    h.clock.set(start.addingTimeInterval(60))
    ask(501)
    #expect(h.audit.entries.count == 2, "at 60 s: recorded again")
    expectDenied(h, 1, action: "importPolicy", uid: 501, name: "user501", at: start.addingTimeInterval(60))

    h.clock.set(start.addingTimeInterval(119))
    ask(501)
    #expect(h.audit.entries.count == 2, "the window runs from the last recorded entry")
    h.clock.set(start.addingTimeInterval(120))
    ask(501)
    #expect(h.audit.entries.count == 3)

    ask(502)
    #expect(h.audit.entries.count == 4, "another UID is recorded")
    expectDenied(h, 3, action: "importPolicy", uid: 502, name: "user502", at: start.addingTimeInterval(120))

    #expect(failureValue(h.deletePolicy(testID(1)))?.code == .notAuthorized)
    #expect(h.audit.entries.count == 5, "another action is recorded")
    expectDenied(h, 4, action: "deletePolicy", uid: 501, name: "user501", at: start.addingTimeInterval(120))
    _ = h.editPolicy(.setEnabled(policy: policyID, enabled: true))
    #expect(h.audit.entries.count == 6, "editPolicy is a third action")
}

@Test func concurrentDenialsInsideOneWindowWriteOneEntry() async throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    let commands = h.commands
    let data = policyJSON()
    await withTaskGroup(of: Void.self) { group in
        for _ in 0..<50 {
            group.addTask { _ = commands.importPolicy(json: data, authorization: authForm, caller: caller(501)) }
        }
    }
    #expect(h.audit.entries.count == 1)
}

@Test func deniedReadAllRecorded() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    let spoofed = AuditActor(uid: 501, name: "alice", authenticatedAs: "mallory")
    if case .failure(let error) = h.commands.viewer(caller: spoofed, allUsers: true, authorization: authForm) {
        #expect(error.code == .notAuthorized)
    } else {
        Issue.record("expected failure")
    }
    #expect(h.audit.entries.count == 1)
    expectDenied(h, 0, action: "readAllActivity", uid: 501, name: "alice")
}

@Test func emptyAuthorizationProbeForAllUsersRecordsNothingAndStartsNoThrottle() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    for _ in 0..<3 {
        if case .failure(let error) = h.commands.viewer(caller: caller(501), allUsers: true, authorization: Data()) {
            #expect(error.code == .notAuthorized)
        } else {
            Issue.record("expected failure")
        }
    }
    #expect(h.audit.entries.isEmpty)
    _ = h.commands.viewer(caller: caller(501), allUsers: true, authorization: authForm)
    #expect(h.audit.entries.count == 1, "a real denial at the same instant is still recorded")
    _ = h.commands.viewer(caller: caller(501), allUsers: true, authorization: Data())
    #expect(h.audit.entries.count == 1)
}

@Test func emptyAuthorizationDeniedImportRecordsNothing() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    #expect(failureValue(h.commands.importPolicy(json: policyJSON(), authorization: Data(), caller: caller(501)))?.code == .notAuthorized)
    #expect(h.audit.entries.isEmpty)
}

@Test func ownUserViewerRecordsNothing() throws {
    let h = try Harness(modify: false, readAll: false)
    defer { h.dir.remove() }
    #expect(try h.commands.viewer(caller: caller(501), allUsers: false, authorization: authForm).get() == .user(501))
    #expect(h.audit.entries.isEmpty)
}

@Test(arguments: [false, true])
func viewerWithoutACallerUIDIsNotAuthorized(allUsers: Bool) throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let result = h.commands.viewer(
        caller: AuditActor(uid: nil, name: nil, authenticatedAs: nil), allUsers: allUsers, authorization: authForm)
    if case .failure(let error) = result {
        #expect(error.code == .notAuthorized)
    } else {
        Issue.record("expected failure, got \(result)")
    }
    #expect(h.auth.calls.isEmpty)
    #expect(h.audit.entries.isEmpty)
}

@Test func deniedAppendFailureStillNotAuthorized() throws {
    let h = try seeded(modify: false)
    defer { h.dir.remove() }
    h.auth.setGranted([])
    h.audit.setFailing(true)
    let before = observe(h)
    #expect(failureValue(h.importPolicy(policyJSON(), as: caller(501)))?.code == .notAuthorized)
    #expect(failureValue(h.deletePolicy(testID(1), as: caller(502)))?.code == .notAuthorized)
    #expect(failureValue(h.editPolicy(.setEnabled(policy: policyID, enabled: false), as: caller(503)))?.code == .notAuthorized)
    if case .failure(let error) = h.commands.viewer(caller: caller(504), allUsers: true, authorization: authForm) {
        #expect(error.code == .notAuthorized)
    } else {
        Issue.record("expected failure")
    }
    #expect(h.audit.entries.isEmpty)
    #expect(observe(h) == before)
}

// MARK: - Invalid edits

@Test func editRejectsInvalidResult() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let tooSlow = AskSettings(timeoutSeconds: 61, defaultAnswer: .block)
    let tooFast = AskSettings(timeoutSeconds: 4, defaultAnswer: .block)
    let cases: [(String, PolicyEdit)] = [
        ("enforce a file rule", .setRuleAudit(policy: policyID, rule: "r1", audit: false)),
        ("audit a file rule", .setRuleAudit(policy: policyID, rule: "r1", audit: true)),
        ("duplicate network rule id", .addNetworkRule(policy: policyID, rule: netRule("r2"))),
        ("network rule id of a file rule", .addNetworkRule(policy: policyID, rule: netRule("r1"))),
        ("ask without settings", .addNetworkRule(policy: policyID, rule: netRule("r9", action: .ask))),
        ("ask timeout above 60", .addNetworkRule(policy: policyID, rule: netRule("r9", action: .ask, ask: tooSlow))),
        ("ask timeout below 5", .addNetworkRule(policy: policyID, rule: netRule("r9", action: .ask, ask: tooFast))),
        ("unknown policy: enable", .setEnabled(policy: otherPolicyID, enabled: false)),
        ("unknown policy: audit", .setRuleAudit(policy: otherPolicyID, rule: "r2", audit: true)),
        ("unknown policy: delete rule", .deleteRule(policy: otherPolicyID, rule: "r2")),
        ("unknown policy: add rule", .addNetworkRule(policy: otherPolicyID, rule: netRule("r9"))),
        ("unknown rule: audit", .setRuleAudit(policy: policyID, rule: "nope", audit: true)),
        ("unknown rule: delete", .deleteRule(policy: policyID, rule: "nope")),
        ("rule ids are case sensitive", .deleteRule(policy: policyID, rule: "R2")),
        ("created policy with an invalid rule", .createPolicy(newPolicy(rules: [netRule("x", action: .ask)]))),
        ("created policy without a name", .createPolicy(newPolicy(name: ""))),
    ]
    for (label, edit) in cases {
        let before = observe(h)
        let entries = h.audit.entries.count
        let calls = h.changes.calls.count
        #expect(failureValue(h.editPolicy(edit))?.code == .invalidInput, "\(label)")
        #expect(observe(h) == before, "\(label): nothing changed")
        #expect(h.audit.entries.count == entries, "\(label): no entry")
        #expect(h.changes.calls.count == calls, "\(label): rulesChanged not called")
    }
    #expect(try h.store.all() == [try makePolicy()])
}

@Test(arguments: [Data(), Data("not json".utf8), Data(#"{"setEnabled":{}}"#.utf8), Data("[]".utf8), Data("null".utf8)])
func undecodableEditIsInvalidInputAndChangesNothing(data: Data) throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let before = observe(h)
    let entries = h.audit.entries.count
    #expect(failureValue(h.editPolicy(data: data))?.code == .invalidInput)
    #expect(observe(h) == before)
    #expect(h.audit.entries.count == entries)
}

@Test func oversizedEditRejectedBeforeDecoding() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let edit = XPCCodec.encode(PolicyEdit.setEnabled(policy: policyID, enabled: false))
    let before = observe(h)
    let entries = h.audit.entries.count
    #expect(failureValue(h.editPolicy(data: padded(edit, to: PolicyCodec.maxBytes + 1)))?.code == .invalidInput)
    #expect(observe(h) == before, "a valid edit past the limit is not applied")
    #expect(h.audit.entries.count == entries)

    let atLimit = padded(edit, to: PolicyCodec.maxBytes)
    #expect(atLimit.count == PolicyCodec.maxBytes)
    #expect(okValue(h.editPolicy(data: atLimit))?.enabled == false, "exactly the limit is accepted")
}

@Test func createPolicyRejectsExistingID() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let before = observe(h)
    let entries = h.audit.entries.count
    let clash = newPolicy(policyID, name: "Impostor")
    #expect(failureValue(h.editPolicy(.createPolicy(clash)))?.code == .invalidInput)
    #expect(observe(h) == before)
    #expect(h.audit.entries.count == entries)
    #expect(try h.store.all().map(\.name) == ["Alpha"])
}

// MARK: - Storage failure

@Test(.enabled(if: getuid() != 0, notRootReason))
func storageFailureRecordsFailed() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    try setMode(0o500, h.dir.sub("policies"))
    let before = observe(h)
    let seedEntries = h.audit.entries.count
    let callsBefore = h.changes.calls.count
    let spoofed = AuditActor(uid: 501, name: "user501", authenticatedAs: "mallory")
    let operations: [(label: String, action: String, target: UUID, run: () -> XPCError?)] = [
        ("import new", "import", otherPolicyID, { failureValue(h.importPolicy(policyJSON(id: testID(2), name: "Bravo"), as: spoofed)) }),
        ("import replace", "import", policyID, { failureValue(h.importPolicy(policyJSON(name: "Renamed"), as: spoofed)) }),
        ("delete", "delete", policyID, { failureValue(h.deletePolicy(testID(1), as: spoofed)) }),
        ("edit", "disable", policyID, { failureValue(h.editPolicy(.setEnabled(policy: policyID, enabled: false), as: spoofed)) }),
    ]
    for (index, operation) in operations.enumerated() {
        #expect(operation.run()?.code == .storageFailed, "\(operation.label)")
        let entries = h.audit.entries
        #expect(entries.count == seedEntries + index + 1, "\(operation.label): one entry")
        guard let draft = entries.last?.draft else { continue }
        #expect(draft.result == .failed, "\(operation.label)")
        #expect(draft.action == operation.action, "\(operation.label)")
        #expect(draft.target.flatMap { UUID(uuidString: $0) } == operation.target, "\(operation.label)")
        #expect(draft.actor == AuditActor(uid: 501, name: "user501", authenticatedAs: "admin"), "\(operation.label)")
        let detail = try? JSONSerialization.jsonObject(with: draft.detail) as? [String: Any]
        #expect((detail?["operation"] as? String)?.isEmpty == false, "\(operation.label): detail names the operation")
    }
    #expect(observe(h) == before)
    #expect(h.changes.calls.count == callsBefore)

    h.audit.setFailing(true)
    #expect(failureValue(h.importPolicy(policyJSON(name: "Renamed")))?.code == .storageFailed, "a failing `failed` append still replies")
    #expect(h.audit.entries.count == seedEntries + operations.count)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func invalidInputIsNotRecordedAsFailed() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    try setMode(0o500, h.dir.sub("policies"))
    let entries = h.audit.entries.count
    #expect(failureValue(h.editPolicy(.deleteRule(policy: policyID, rule: "nope")))?.code == .invalidInput)
    #expect(failureValue(h.importPolicy(json("garbage")))?.code == .invalidInput)
    #expect(failureValue(h.deletePolicy(testID(9)))?.code == .invalidInput)
    #expect(h.audit.entries.count == entries)
}

// MARK: - rulesChanged

@Test func rulesChangedCalledOnAddAndRemove() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var calls = 0
    var snapshots = 0
    func step(_ label: String, expecting ids: [String]?, policy: UUID = policyID, _ succeeded: Bool) {
        #expect(succeeded, "\(label) succeeds")
        snapshots += 1
        #expect(h.published.all.count == snapshots, "\(label): published")
        if let ids {
            calls += 1
            #expect(h.changes.calls.count == calls, "\(label): one call")
            guard let call = h.changes.calls.last else { return }
            #expect(call.policyID == policy, "\(label)")
            #expect(call.ruleIDs.sorted() == ids, "\(label): \(call.ruleIDs)")
            #expect(call.publishedCount == snapshots, "\(label): called after the publish")
        } else {
            #expect(h.changes.calls.count == calls, "\(label): no call")
        }
    }

    step("import new", expecting: ["r1", "r2"], okValue(h.importPolicy(policyJSON())) != nil)
    step("identical re-import", expecting: nil, okValue(h.importPolicy(policyJSON())) != nil)
    step("re-import changing only a rule's ports", expecting: nil, okValue(h.importPolicy(policyJSON(ports: "[80]"))) != nil)
    step("re-import swapping r2 for r3", expecting: ["r2", "r3"], okValue(h.importPolicy(policyJSON(secondRuleID: "r3"))) != nil)
    step("disable", expecting: nil, okValue(h.editPolicy(.setEnabled(policy: policyID, enabled: false))) != nil)
    step("audit flip", expecting: nil, okValue(h.editPolicy(.setRuleAudit(policy: policyID, rule: "r3", audit: true))) != nil)
    step("add rule", expecting: ["r9"], okValue(h.editPolicy(.addNetworkRule(policy: policyID, rule: netRule("r9")))) != nil)
    step("delete network rule", expecting: ["r9"], okValue(h.editPolicy(.deleteRule(policy: policyID, rule: "r9"))) != nil)
    step("delete file rule", expecting: ["r1"], okValue(h.editPolicy(.deleteRule(policy: policyID, rule: "r1"))) != nil)
    let beta = newPolicy(rules: [netRule("b1"), netRule("b2")])
    step("create", expecting: ["b1", "b2"], policy: otherPolicyID, okValue(h.editPolicy(.createPolicy(beta))) != nil)
    step("delete the created policy", expecting: ["b1", "b2"], policy: otherPolicyID, okValue(h.deletePolicy(testID(2))) != nil)
    step("delete the policy", expecting: ["r3"], okValue(h.deletePolicy(testID(1))) != nil)
}

@Test func rulesChangedIsNotCalledWhenAnAuthorizationOrAuditFails() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let calls = h.changes.calls
    h.audit.setFailing(true)
    _ = h.editPolicy(.deleteRule(policy: policyID, rule: "r1"))
    _ = h.deletePolicy(testID(1))
    _ = h.importPolicy(policyJSON(secondRuleID: "r3"))
    h.audit.setFailing(false)
    h.auth.setGranted([])
    _ = h.editPolicy(.deleteRule(policy: policyID, rule: "r1"))
    _ = h.deletePolicy(testID(1))
    #expect(h.changes.calls == calls)
}

// MARK: - Revisions and actors

@Test func revisionSaturates() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.importPolicy(policyJSON(revision: Int.max - 1)))?.revision == Int.max - 1)
    #expect(okValue(h.editPolicy(.setEnabled(policy: policyID, enabled: false)))?.revision == Int.max)
    #expect(okValue(h.editPolicy(.setEnabled(policy: policyID, enabled: true)))?.revision == Int.max)
    #expect(okValue(h.editPolicy(.deleteRule(policy: policyID, rule: "r1")))?.revision == Int.max)
    #expect(try h.store.all().map(\.revision) == [Int.max])
    try expectOK(
        h, 1, action: "disable", target: policyID, before: Int.max - 1, after: Int.max, detail: summary(enabled: false))
    try expectOK(h, 2, action: "enable", target: policyID, before: Int.max, after: Int.max, detail: summary(enabled: true))
    try expectOK(h, 3, action: "edit", target: policyID, before: Int.max, after: Int.max, detail: summary(removed: ["r1"]))
}

@Test func actorFieldsStored() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let spoofed = AuditActor(uid: 1234, name: "alice", authenticatedAs: "mallory")
    let expected = AuditActor(uid: 1234, name: "alice", authenticatedAs: "admin")
    #expect(okValue(h.importPolicy(policyJSON(), as: spoofed)) != nil)
    #expect(okValue(h.editPolicy(.setEnabled(policy: policyID, enabled: false), as: spoofed)) != nil)
    #expect(okValue(h.deletePolicy(testID(1), as: spoofed)) != nil)
    #expect(h.audit.entries.map(\.draft.actor) == [expected, expected, expected])

    let nameless = AuditActor(uid: 7, name: nil, authenticatedAs: nil)
    #expect(okValue(h.importPolicy(policyJSON(), as: nameless)) != nil)
    #expect(h.audit.entries.last?.draft.actor == AuditActor(uid: 7, name: nil, authenticatedAs: "admin"))
}

@Test func entriesAreStampedWithTheCommandClock() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let later = Date(timeIntervalSince1970: 1_900_000_000)
    h.clock.set(later)
    _ = h.importPolicy(policyJSON())
    #expect(h.audit.entries.map(\.at) == [later])
}

@Test func deniedThrottleFollowsTheMonotonicClockNotTheWallClock() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    #expect(failureValue(h.importPolicy(policyJSON()))?.code == .notAuthorized)
    #expect(h.audit.entries.count == 1)

    h.clock.advanceMonotonic(by: 10)
    h.clock.advanceWall(by: 3_600)
    #expect(failureValue(h.importPolicy(policyJSON()))?.code == .notAuthorized)
    #expect(h.audit.entries.count == 1, "10 s of monotonic time: dropped although the wall clock jumped an hour")

    h.clock.advanceMonotonic(by: 50)
    h.clock.advanceWall(by: -3_600)
    #expect(failureValue(h.importPolicy(policyJSON()))?.code == .notAuthorized)
    #expect(h.audit.entries.count == 2, "60 s of monotonic time: recorded although the wall clock went back")
    #expect(h.audit.entries.last?.at == h.clock.now, "entries still carry the wall time")
}

// MARK: - Audit entries

private let systemActor = AuditActor(uid: nil, name: nil, authenticatedAs: nil)

private func appendEntry(_ h: Harness, _ action: String, by actor: AuditActor) throws {
    try h.audit.append(
        AuditDraft(actor: actor, action: action, target: nil, revBefore: nil, revAfter: nil, result: .ok, detail: denied),
        at: TestClock.start)
}

/// Appends one entry per `(action, uid)` in order; a nil uid is the daemon itself.
private func seededLog(_ h: Harness, _ items: [(String, UInt32?)]) throws {
    for (action, uid) in items {
        try appendEntry(h, action, by: uid.map { caller($0) } ?? systemActor)
    }
}

private let mixedLog: [(String, UInt32?)] = [
    ("a501", 501), ("a502", 502), ("sys1", nil), ("a0", 0), ("b501", 501), ("sys2", nil), ("a503", 503),
]

@Test func userReadsOnlyOwnAndSystemEntriesNewestFirst() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    let entries = try #require(okValue(h.commands.auditEntries(caller: caller(501), allUsers: false, authorization: Data())))
    #expect(entries.map(\.action) == ["sys2", "b501", "sys1", "a501"])
    #expect(entries.map(\.seq) == [6, 5, 3, 1])
    #expect(h.auth.calls.isEmpty, "an own-user read asks for no right")
    #expect(h.audit.entries.count == mixedLog.count, "an own-user read records nothing")
}

@Test func userReadIgnoresAuthorizationData() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    let entries = try #require(okValue(h.commands.auditEntries(caller: caller(502), allUsers: false, authorization: authForm)))
    #expect(entries.map(\.action) == ["sys2", "sys1", "a502"])
    #expect(h.auth.calls.isEmpty)
}

@Test func rootWithoutAllUsersSeesOnlyItsOwnAndSystemEntries() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    let entries = try #require(okValue(h.commands.auditEntries(caller: caller(0), allUsers: false, authorization: Data())))
    #expect(entries.map(\.action) == ["sys2", "a0", "sys1"])
}

@Test func userWithNoEntriesOfTheirOwnSeesOnlySystemEntries() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    let entries = try #require(okValue(h.commands.auditEntries(caller: caller(999), allUsers: false, authorization: Data())))
    #expect(entries.map(\.action) == ["sys2", "sys1"])
    #expect(entries.allSatisfy { $0.actorUID == nil })
}

@Test func emptyLogRepliesWithAnEmptyList() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.commands.auditEntries(caller: caller(501), allUsers: false, authorization: Data()))?.isEmpty == true)
    #expect(okValue(h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm))?.isEmpty == true)
}

@Test func adminAllUsersReadSeesEveryEntryNewestFirst() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    let entries = try #require(okValue(h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm)))
    #expect(entries.map(\.action) == ["a503", "sys2", "b501", "a0", "sys1", "a502", "a501"])
    #expect(h.auth.rightsAsked == [ids.readAllRight])
    #expect(h.auth.calls.first?.externalForm == authForm)
    #expect(h.audit.entries.count == mixedLog.count, "a granted read records nothing")
}

@Test func entriesCarryTheStoredFields() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    h.clock.set(Date(timeIntervalSince1970: 1_700_000_123))
    let actor = AuditActor(uid: 501, name: "alice", authenticatedAs: "admin")
    try h.audit.append(
        AuditDraft(
            actor: actor, action: "editPolicy", target: testID(1), revBefore: 2, revAfter: 3, result: .failed,
            detail: json(#"{"k":1}"#)),
        at: h.clock.now)
    let entry = try #require(okValue(h.commands.auditEntries(caller: caller(501), allUsers: false, authorization: Data())).flatMap(\.first))
    #expect(entry == AuditEntry(
        seq: 1, at: Date(timeIntervalSince1970: 1_700_000_123), actorUID: 501, actorName: "alice", authenticatedAs: "admin",
        action: "editPolicy", target: testID(1), revBefore: 2, revAfter: 3, result: .failed, detail: #"{"k":1}"#))
}

@Test(arguments: [false, true])
func auditReadWithoutACallerUIDIsNotAuthorized(allUsers: Bool) throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    let response = h.commands.auditEntries(
        caller: AuditActor(uid: nil, name: nil, authenticatedAs: nil), allUsers: allUsers, authorization: authForm)
    #expect(failureValue(response)?.code == .notAuthorized)
    #expect(h.auth.calls.isEmpty)
    #expect(h.audit.entries.count == mixedLog.count, "nothing is recorded for a caller that cannot be identified")
}

@Test func allUsersNeedsAdminOnEveryCall() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)

    #expect(okValue(h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm))?.count == 7)
    #expect(okValue(h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm))?.count == 7)
    #expect(h.auth.rightsAsked == [ids.readAllRight, ids.readAllRight], "each granted call is checked again")

    h.auth.setGranted([])
    let refused = h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm)
    #expect(failureValue(refused)?.code == .notAuthorized, "the earlier grants give nothing")
    let probe = h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: Data())
    #expect(failureValue(probe)?.code == .notAuthorized, "an empty authorization is refused too")
    #expect(h.auth.rightsAsked == Array(repeating: ids.readAllRight, count: 4))

    h.auth.setGranted([ids.readAllRight])
    let again = okValue(h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm))
    #expect(again?.count == 8, "the 7 seeded entries and the recorded denial")
    #expect(again?.first?.action == "readAllActivity")
    #expect(h.auth.rightsAsked.count == 5)
}

@Test func anAllUsersGrantForOneCallerDoesNotCarryToAnotherCaller() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    #expect(okValue(h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm)) != nil)
    h.auth.setGranted([])
    #expect(failureValue(h.commands.auditEntries(caller: caller(502), allUsers: true, authorization: authForm))?.code == .notAuthorized)
    let own = try #require(okValue(h.commands.auditEntries(caller: caller(502), allUsers: false, authorization: Data())))
    #expect(own.map(\.action) == ["readAllActivity", "sys2", "sys1", "a502"], "the own-user view still works after a refusal")
}

@Test func modifyRightDoesNotGrantAnAllUsersRead() throws {
    let h = try Harness(modify: true, readAll: false)
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    #expect(failureValue(h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm))?.code == .notAuthorized)
    #expect(h.auth.rightsAsked == [ids.readAllRight])
}

@Test func deniedAllUsersRecordsReadAllActivity() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    let spoofed = AuditActor(uid: 501, name: "alice", authenticatedAs: "mallory")
    let response = h.commands.auditEntries(caller: spoofed, allUsers: true, authorization: authForm)
    #expect(failureValue(response)?.code == .notAuthorized)
    #expect(h.audit.entries.count == mixedLog.count + 1)
    expectDenied(h, mixedLog.count, action: "readAllActivity", uid: 501, name: "alice")
}

@Test func deniedAllUsersCallsAreThrottledToOneEntryPerMinutePerUID() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    let start = TestClock.start
    let ask = { (uid: UInt32, data: Data) in
        _ = h.commands.auditEntries(caller: caller(uid), allUsers: true, authorization: data)
    }

    ask(501, authForm)
    h.clock.set(start.addingTimeInterval(59.999))
    ask(501, authForm)
    #expect(h.audit.entries.count == 1, "inside 60 s: dropped")

    ask(502, authForm)
    #expect(h.audit.entries.count == 2, "another UID is recorded")
    expectDenied(h, 1, action: "readAllActivity", uid: 502, name: "user502", at: start.addingTimeInterval(59.999))

    h.clock.set(start.addingTimeInterval(60))
    ask(501, authForm)
    #expect(h.audit.entries.count == 3, "at 60 s: recorded again")
    expectDenied(h, 2, action: "readAllActivity", uid: 501, name: "user501", at: start.addingTimeInterval(60))

    ask(501, Data())
    #expect(h.audit.entries.count == 3, "an empty authorization is never recorded")
}

@Test func deniedReadsDoNotShareAThrottleWindowWithOtherActions() throws {
    let h = try Harness(modify: false, readAll: false)
    defer { h.dir.remove() }
    _ = h.importPolicy(policyJSON())
    _ = h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm)
    #expect(h.audit.entries.map(\.draft.action) == ["importPolicy", "readAllActivity"])
}

@Test func deniedAllUsersEntryIsRecordedEvenWhenTheLogCannotBeRead() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    h.audit.setFailingReads(true)
    #expect(failureValue(h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm))?.code == .notAuthorized)
    #expect(h.audit.entries.map(\.draft.action) == ["readAllActivity"])
}

@Test func deniedReadStillRepliesNotAuthorizedWhenTheDenialCannotBeRecorded() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    h.audit.setFailing(true)
    #expect(failureValue(h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm))?.code == .notAuthorized)
    #expect(h.audit.entries.isEmpty)
}

@Test func deniedAllUsersReadRevealsNothingButIsVisibleToTheCallerAfterwards() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    try seededLog(h, [("a502", 502)])
    _ = h.commands.auditEntries(caller: caller(501), allUsers: true, authorization: authForm)
    let own = try #require(okValue(h.commands.auditEntries(caller: caller(501), allUsers: false, authorization: Data())))
    #expect(own.map(\.action) == ["readAllActivity"])
    #expect(own.first?.result == .denied)
    #expect(own.first?.actorUID == 501)
    let other = try #require(okValue(h.commands.auditEntries(caller: caller(502), allUsers: false, authorization: Data())))
    #expect(other.map(\.action) == ["a502"], "another user does not see the denial")
}

@Test(arguments: [false, true])
func unavailableLogRepliesUnavailable(allUsers: Bool) throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    h.audit.setFailingReads(true)
    let response = h.commands.auditEntries(caller: caller(501), allUsers: allUsers, authorization: allUsers ? authForm : Data())
    #expect(failureValue(response)?.code == .unavailable)
    #expect(h.audit.entries.count == mixedLog.count)
}

@Test func readRecoversWhenTheLogComesBack() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, [("a501", 501)])
    h.audit.setFailingReads(true)
    #expect(failureValue(h.commands.auditEntries(caller: caller(501), allUsers: false, authorization: Data()))?.code == .unavailable)
    h.audit.setFailingReads(false)
    #expect(okValue(h.commands.auditEntries(caller: caller(501), allUsers: false, authorization: Data()))?.map(\.action) == ["a501"])
}

@Test func unavailableLogDoesNotHideAnAuthorizationRefusal() throws {
    let h = try Harness(readAll: false)
    defer { h.dir.remove() }
    h.audit.setFailingReads(true)
    let nameless = AuditActor(uid: nil, name: nil, authenticatedAs: nil)
    #expect(failureValue(h.commands.auditEntries(caller: nameless, allUsers: false, authorization: Data()))?.code == .notAuthorized)
}

@Test func concurrentReadsAllSucceedWithoutSharedGrants() async throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try seededLog(h, mixedLog)
    let commands = h.commands
    let counts = await withTaskGroup(of: Int?.self, returning: [Int?].self) { group in
        for index in 0..<40 {
            let allUsers = index % 2 == 0
            group.addTask {
                let response = commands.auditEntries(
                    caller: caller(501), allUsers: allUsers, authorization: allUsers ? authForm : Data())
                return okValue(response)?.count
            }
        }
        return await group.reduce(into: []) { $0.append($1) }
    }
    #expect(counts.filter { $0 == 7 }.count == 20)
    #expect(counts.filter { $0 == 4 }.count == 20)
    #expect(h.auth.calls.count == 20, "every all-users call asked for the right")
}

// MARK: - History retention

private let retentionAction = "setHistoryRetention"
private let retentionTarget = "history_retention"

private func retentionDetail(before: Int, after: Int) -> Data {
    Data(#"{"after":\#(after),"before":\#(before)}"#.utf8)
}

private func expectRetentionEntry(
    _ h: Harness, _ index: Int, before: Int, after: Int, context: String = "",
    sourceLocation: SourceLocation = #_sourceLocation
) {
    let entries = h.audit.entries
    guard entries.indices.contains(index) else {
        Issue.record("no entry \(index) (\(entries.count) written) \(context)", sourceLocation: sourceLocation)
        return
    }
    let draft = entries[index].draft
    #expect(draft.result == .ok, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.action == retentionAction, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.target == retentionTarget, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.revBefore == nil && draft.revAfter == nil, "\(context)", sourceLocation: sourceLocation)
    #expect(
        draft.detail == retentionDetail(before: before, after: after),
        "\(context): \(String(decoding: draft.detail, as: UTF8.self))", sourceLocation: sourceLocation)
    #expect(
        draft.actor == AuditActor(uid: 501, name: "user501", authenticatedAs: "admin"), "\(context)",
        sourceLocation: sourceLocation)
    #expect(entries[index].at == h.clock.now, "\(context)", sourceLocation: sourceLocation)
}

private func freshStoreHours(_ h: Harness) -> Int { SettingsStore(directory: h.dir.url).historyRetentionHours }

@Test func retentionChangeWritesOneEntry() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.setHistoryRetention(6)) != nil)
    #expect(h.audit.entries.count == 1)
    expectRetentionEntry(h, 0, before: 24, after: 6)
    #expect(h.retentions.all == [6])
    #expect(h.settings.historyRetentionHours == 6)
    #expect(freshStoreHours(h) == 6)
    #expect(h.commands.historyRetentionHours == 6)
}

@Test func retentionChangeChecksTheModifyRightWithTheCallersAuthorizationForm() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.setHistoryRetention(6)
    #expect(h.auth.calls == [FakeAuthorization.Call(externalForm: authForm, right: ids.modifyRight)])
}

@Test func retentionChangesRecordTheValueBeforeEachChange() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.setHistoryRetention(6)) != nil)
    h.clock.advance(by: 5)
    #expect(okValue(h.setHistoryRetention(72)) != nil)
    h.clock.advance(by: 5)
    #expect(okValue(h.setHistoryRetention(1)) != nil)
    #expect(h.audit.entries.count == 3)
    #expect(h.audit.entries.map(\.draft.detail) == [
        retentionDetail(before: 24, after: 6), retentionDetail(before: 6, after: 72),
        retentionDetail(before: 72, after: 1),
    ])
    #expect(h.retentions.all == [6, 72, 1])
    #expect(freshStoreHours(h) == 1)
}

@Test(arguments: [1, 72])
func retentionAcceptsTheRangeBoundaries(hours: Int) throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.setHistoryRetention(hours)) != nil)
    #expect(h.retentions.all == [hours])
    #expect(freshStoreHours(h) == hours)
}

@Test func retentionChangeDoesNotTouchThePolicyState() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.importPolicy(policyJSON())) != nil)
    let before = observe(h).files.filter { $0.key.hasPrefix("policies") }
    let published = h.published.all.count
    _ = h.setHistoryRetention(6)
    #expect(observe(h).files.filter { $0.key.hasPrefix("policies") } == before)
    #expect(h.published.all.count == published)
    #expect(h.changes.calls.count == 1)
}

@Test(arguments: [0, 73, -1, 100, Int.max, Int.min])
func retentionOutOfRangeChangesNothing(hours: Int) throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let before = tree(h.dir.url)
    #expect(failureValue(h.setHistoryRetention(hours))?.code == .invalidInput, "\(hours)")
    #expect(h.audit.entries.isEmpty, "\(hours)")
    #expect(h.retentions.all.isEmpty, "\(hours)")
    #expect(h.settings.historyRetentionHours == 24, "\(hours)")
    #expect(freshStoreHours(h) == 24, "\(hours)")
    #expect(tree(h.dir.url) == before, "\(hours)")
}

@Test func retentionOutOfRangeAfterAChangeKeepsTheChangedValue() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    _ = h.setHistoryRetention(6)
    #expect(failureValue(h.setHistoryRetention(73))?.code == .invalidInput)
    #expect(h.audit.entries.count == 1)
    #expect(h.retentions.all == [6])
    #expect(freshStoreHours(h) == 6)
}

@Test(arguments: [6, 0, 73])
func retentionDeniedRecordsAndChangesNothing(hours: Int) throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    let before = tree(h.dir.url)
    #expect(failureValue(h.setHistoryRetention(hours))?.code == .notAuthorized, "\(hours)")
    #expect(h.audit.entries.count == 1, "\(hours)")
    expectDenied(h, 0, action: retentionAction, uid: 501, name: "user501", context: "\(hours)")
    #expect(h.retentions.all.isEmpty, "\(hours)")
    #expect(h.settings.historyRetentionHours == 24, "\(hours)")
    #expect(tree(h.dir.url) == before, "\(hours)")
}

@Test func retentionWithOnlyTheReadAllRightIsNotAuthorized() throws {
    let h = try Harness(modify: false, readAll: true)
    defer { h.dir.remove() }
    #expect(failureValue(h.setHistoryRetention(6))?.code == .notAuthorized)
    #expect(h.retentions.all.isEmpty)
    #expect(freshStoreHours(h) == 24)
}

@Test func retentionDeniedStillRepliesNotAuthorizedWhenTheDenialCannotBeRecorded() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    h.audit.setFailing(true)
    #expect(failureValue(h.setHistoryRetention(6))?.code == .notAuthorized)
    #expect(h.retentions.all.isEmpty)
    #expect(freshStoreHours(h) == 24)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func retentionStoreFailureRecordsFailed() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try setMode(0o500, h.dir.url)
    #expect(failureValue(h.setHistoryRetention(6))?.code == .storageFailed)
    #expect(h.audit.entries.count == 1)
    let draft = h.audit.entries[0].draft
    #expect(draft.result == .failed)
    #expect(draft.action == retentionAction)
    #expect(draft.target == retentionTarget)
    #expect(draft.actor == AuditActor(uid: 501, name: "user501", authenticatedAs: "admin"))
    #expect(h.retentions.all.isEmpty)
    #expect(h.settings.historyRetentionHours == 24)
    try setMode(0o700, h.dir.url)
    #expect(freshStoreHours(h) == 24)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func retentionStoreFailureStillRepliesStorageFailedWhenTheFailedEntryCannotBeRecorded() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try setMode(0o500, h.dir.url)
    h.audit.setFailing(true)
    #expect(failureValue(h.setHistoryRetention(6))?.code == .storageFailed)
    #expect(h.audit.entries.isEmpty)
    #expect(h.retentions.all.isEmpty)
    #expect(h.settings.historyRetentionHours == 24)
}

@Test func retentionAppendFailureRestoresSetting() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    h.audit.setFailing(true)
    #expect(failureValue(h.setHistoryRetention(6))?.code == .storageFailed)
    #expect(h.audit.entries.isEmpty)
    #expect(h.settings.historyRetentionHours == 24)
    #expect(freshStoreHours(h) == 24)
    #expect(h.retentions.all.isEmpty)
}

@Test func retentionAppendFailureRestoresAPreviouslyChangedValue() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.setHistoryRetention(12)) != nil)
    h.audit.setFailing(true)
    #expect(failureValue(h.setHistoryRetention(6))?.code == .storageFailed)
    #expect(h.settings.historyRetentionHours == 12)
    #expect(freshStoreHours(h) == 12)
    #expect(h.retentions.all == [12])
    #expect(h.audit.entries.count == 1)
    h.audit.setFailing(false)
    #expect(okValue(h.setHistoryRetention(6)) != nil)
    expectRetentionEntry(h, 1, before: 12, after: 6)
    #expect(h.retentions.all == [12, 6])
}

@Test func retentionRepeatedSameValueIsRecordedEachTime() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.setHistoryRetention(6)) != nil)
    #expect(okValue(h.setHistoryRetention(6)) != nil)
    #expect(h.audit.entries.map(\.draft.detail) == [
        retentionDetail(before: 24, after: 6), retentionDetail(before: 6, after: 6),
    ])
    #expect(h.retentions.all == [6, 6])
}

@Test func retentionSequencesNeverLeaveAnUnrecordedChange() throws {
    var rng = SeededGenerator(seed: 0x5E77_1465)
    let h = try Harness()
    defer { h.dir.remove() }
    var model = 24
    var applied: [Int] = []
    var recorded: [Data] = []
    let values = [0, 1, 2, 6, 24, 48, 71, 72, 73, -5, 1000]
    for step in 0..<150 {
        let allowed = rng.int(0..<4) != 0
        let auditFails = rng.int(0..<3) == 0
        let hours = rng.pick(values)
        h.auth.setGranted(allowed ? [ids.modifyRight] : [])
        h.audit.setFailing(auditFails)
        h.clock.advance(by: 61)
        let before = h.audit.entries.filter { $0.draft.result == .ok }.count
        let response = h.setHistoryRetention(hours)
        let context = "seed 0x5E771465 step \(step): hours \(hours) allowed \(allowed) auditFails \(auditFails)"
        let okEntries = h.audit.entries.filter { $0.draft.result == .ok }
        if !allowed {
            #expect(failureValue(response)?.code == .notAuthorized, "\(context)")
        } else if !(1...72).contains(hours) {
            #expect(failureValue(response)?.code == .invalidInput, "\(context)")
        } else if auditFails {
            #expect(failureValue(response)?.code == .storageFailed, "\(context)")
        } else {
            #expect(okValue(response) != nil, "\(context)")
            recorded.append(retentionDetail(before: model, after: hours))
            applied.append(hours)
            model = hours
        }
        #expect(okEntries.count == before + (okValue(response) != nil ? 1 : 0), "\(context)")
        #expect(okEntries.map(\.draft.detail) == recorded, "\(context)")
        #expect(h.retentions.all == applied, "\(context)")
        #expect(h.settings.historyRetentionHours == model, "\(context)")
        #expect(freshStoreHours(h) == model, "\(context)")
    }
}

// MARK: - Mute list

private let muteAction = "editMuteList"
private let muteTarget = "mute_list"
private let pathA = MuteEntry.path("/data/a/**")
private let pathB = MuteEntry.path("~/Library/Caches/**")
private let appFoo = MuteEntry.app(.signed(signingID: "com.example.foo", teamID: "ABCDE12345"), name: "Foo")
private let appBar = MuteEntry.app(.platform(signingID: "com.apple.bar"), name: "Bar")

private func freshMuteEntries(_ h: Harness) -> [MuteEntry] { SettingsStore(directory: h.dir.url).muteEntries }

private func seedMutes(_ h: Harness, _ entries: [MuteEntry], sourceLocation: SourceLocation = #_sourceLocation) {
    #expect(okValue(h.editMuteList(MuteListEdit(add: entries))) != nil, sourceLocation: sourceLocation)
}

private struct MuteDetail {
    var keys: Set<String>
    var added: [MuteEntry]
    var removed: [MuteEntry]
}

private func muteDetail(_ data: Data) -> MuteDetail? {
    guard let lists = try? JSONDecoder().decode([String: [MuteEntry]].self, from: data) else { return nil }
    return MuteDetail(keys: Set(lists.keys), added: lists["added"] ?? [], removed: lists["removed"] ?? [])
}

private func expectMuteEntry(
    _ h: Harness, _ index: Int, added: [MuteEntry], removed: [MuteEntry], context: String = "",
    sourceLocation: SourceLocation = #_sourceLocation
) {
    let entries = h.audit.entries
    guard entries.indices.contains(index) else {
        Issue.record("no entry \(index) (\(entries.count) written) \(context)", sourceLocation: sourceLocation)
        return
    }
    let draft = entries[index].draft
    #expect(draft.result == .ok, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.action == muteAction, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.target == muteTarget, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.revBefore == nil && draft.revAfter == nil, "\(context)", sourceLocation: sourceLocation)
    #expect(
        draft.actor == AuditActor(uid: 501, name: "user501", authenticatedAs: "admin"), "\(context)",
        sourceLocation: sourceLocation)
    #expect(entries[index].at == h.clock.now, "\(context)", sourceLocation: sourceLocation)
    let text = String(decoding: draft.detail, as: UTF8.self)
    #expect(text.hasPrefix(#"{"added":["#), "\(context): \(text)", sourceLocation: sourceLocation)
    guard let detail = muteDetail(draft.detail) else {
        Issue.record("detail is not {added, removed}: \(text) \(context)", sourceLocation: sourceLocation)
        return
    }
    #expect(detail.keys == ["added", "removed"], "\(context): \(text)", sourceLocation: sourceLocation)
    #expect(described(detail.added) == described(added), "\(context): \(text)", sourceLocation: sourceLocation)
    #expect(described(detail.removed) == described(removed), "\(context): \(text)", sourceLocation: sourceLocation)
}

@Test(arguments: ["garbage", "oversize", "invalid entry"])
func editMuteListNeedsAuthorizationBeforeParsing(kind: String) throws {
    let data: Data
    switch kind {
    case "garbage": data = Data("not json".utf8)
    case "oversize": data = Data(repeating: 0x20, count: 70_000)
    default: data = XPCCodec.encode(MuteListEdit(add: [.path("relative")]))
    }

    let refused = try Harness(modify: false)
    defer { refused.dir.remove() }
    let before = tree(refused.dir.url)
    #expect(failureValue(refused.editMuteList(data: data))?.code == .notAuthorized, "\(kind)")
    #expect(refused.audit.entries.count == 1, "\(kind)")
    expectDenied(refused, 0, action: muteAction, uid: 501, name: "user501", context: kind)
    #expect(refused.auth.calls == [FakeAuthorization.Call(externalForm: authForm, right: ids.modifyRight)], "\(kind)")
    #expect(refused.mutes.calls.isEmpty, "\(kind)")
    #expect(tree(refused.dir.url) == before, "\(kind)")

    let granted = try Harness()
    defer { granted.dir.remove() }
    let grantedBefore = tree(granted.dir.url)
    #expect(failureValue(granted.editMuteList(data: data))?.code == .invalidInput, "\(kind)")
    #expect(granted.audit.entries.isEmpty, "\(kind): a rejected edit is not recorded")
    #expect(granted.mutes.calls.isEmpty, "\(kind)")
    #expect(tree(granted.dir.url) == grantedBefore, "\(kind)")
}

@Test func editMuteListDeniedChangesNothing() throws {
    let h = try Harness(modify: false, readAll: true)
    defer { h.dir.remove() }
    let before = tree(h.dir.url)
    #expect(failureValue(h.editMuteList(MuteListEdit(add: [pathA, appFoo])))?.code == .notAuthorized)
    #expect(h.mutes.calls.isEmpty)
    #expect(h.commands.muteEntries.isEmpty)
    #expect(tree(h.dir.url) == before)
    h.audit.setFailing(true)
    h.clock.advance(by: 61)
    #expect(failureValue(h.editMuteList(MuteListEdit(add: [pathA])))?.code == .notAuthorized, "even when the denial cannot be recorded")
}

@Test func editMuteListRecordsAddedAndRemoved() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let first = try #require(okValue(h.editMuteList(MuteListEdit(add: [pathA, appFoo]))))
    #expect(described(first) == described([pathA, appFoo]))
    expectMuteEntry(h, 0, added: [pathA, appFoo], removed: [], context: "first")
    let text = String(decoding: h.audit.entries[0].draft.detail, as: UTF8.self)
    #expect(text.hasSuffix(#""removed":[]}"#), "an empty list is written, not omitted: \(text)")

    h.clock.advance(by: 5)
    let renamed = MuteEntry.app(.signed(signingID: "com.example.foo", teamID: "ABCDE12345"), name: "Renamed")
    let second = try #require(okValue(h.editMuteList(
        MuteListEdit(add: [renamed, pathB, pathB, appBar], remove: [pathA, .path("/never/added/**")]))))
    #expect(
        described(second) == described([appFoo, pathB, appBar]),
        "the old list minus the removals, then the new entries in order; the stored name stays")
    expectMuteEntry(h, 1, added: [pathB, appBar], removed: [pathA], context: "second")
    #expect(h.audit.entries.count == 2)
    #expect(described(h.settings.muteEntries) == described(second))
    #expect(described(freshMuteEntries(h)) == described(second))
    #expect(described(h.commands.muteEntries) == described(second))
    #expect(h.retentions.all.isEmpty)
}

@Test func editMuteListRemovesByTargetIgnoringName() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    seedMutes(h, [appFoo, pathA])
    let other = MuteEntry.app(.signed(signingID: "com.example.foo", teamID: "ABCDE12345"), name: "Other name")
    let result = try #require(okValue(h.editMuteList(MuteListEdit(remove: [other]))))
    #expect(described(result) == described([pathA]))
    expectMuteEntry(h, 1, added: [], removed: [appFoo], context: "the removed entry is recorded as stored")
}

@Test func noOpEditWritesNoEntry() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let empty = try #require(okValue(h.editMuteList(MuteListEdit())))
    #expect(empty.isEmpty)
    #expect(h.audit.entries.isEmpty && h.mutes.calls.isEmpty)
    #expect(entryNames(h.dir.url).contains("settings.json") == false, "nothing is written")

    seedMutes(h, [pathA, appFoo, pathB])
    let seeded = tree(h.dir.url)
    let noOps: [(String, MuteListEdit)] = [
        ("empty", MuteListEdit()),
        ("add existing", MuteListEdit(add: [pathA, MuteEntry.app(.signed(signingID: "com.example.foo", teamID: "ABCDE12345"), name: "Renamed")])),
        ("remove absent", MuteListEdit(remove: [appBar, .path("/nope/**")])),
        ("remove and re-add", MuteListEdit(add: [pathA], remove: [pathA])),
        ("remove the built-in", MuteListEdit(remove: [.path("/dev/**"), .path("/private/var/db/uuidtext/**")])),
    ]
    for (label, edit) in noOps {
        let result = try #require(okValue(h.editMuteList(edit)), "\(label)")
        #expect(described(result) == described([pathA, appFoo, pathB]), "\(label): the list and its order are unchanged")
        #expect(h.audit.entries.count == 1, "\(label)")
        #expect(h.mutes.calls.count == 1, "\(label): nothing to apply")
        #expect(tree(h.dir.url) == seeded, "\(label)")
    }
}

@Test func editMuteListUndoneWhenAuditFails() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    seedMutes(h, [pathA, appFoo])
    #expect(okValue(h.setHistoryRetention(12)) != nil)
    let stored = described([pathA, appFoo])
    h.audit.setFailing(true)
    #expect(failureValue(h.editMuteList(MuteListEdit(add: [pathB], remove: [pathA])))?.code == .storageFailed)
    #expect(described(h.settings.muteEntries) == stored)
    #expect(described(freshMuteEntries(h)) == stored, "restored on disk, not emptied")
    #expect(SettingsStore(directory: h.dir.url).historyRetentionHours == 12, "the retention is untouched")
    #expect(h.audit.entries.count == 2)
    #expect(h.mutes.calls.count == 1 && h.retentions.all == [12])

    h.audit.setFailing(false)
    let retry = try #require(okValue(h.editMuteList(MuteListEdit(add: [pathB], remove: [pathA]))))
    #expect(described(retry) == described([appFoo, pathB]))
    expectMuteEntry(h, 2, added: [pathB], removed: [pathA], context: "retry")
}

@Test func editMuteListUndoneToEmptyWhenTheFirstAuditFails() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    h.audit.setFailing(true)
    #expect(failureValue(h.editMuteList(MuteListEdit(add: [pathA])))?.code == .storageFailed)
    #expect(h.settings.muteEntries.isEmpty && freshMuteEntries(h).isEmpty)
    #expect(SettingsStore(directory: h.dir.url).historyRetentionHours == 24)
    #expect(h.audit.entries.isEmpty && h.mutes.calls.isEmpty)
}

@Test(.enabled(if: getuid() != 0, notRootReason))
func editMuteListStoreFailureRecordsFailed() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    try setMode(0o500, h.dir.url)
    #expect(failureValue(h.editMuteList(MuteListEdit(add: [pathA])))?.code == .storageFailed)
    #expect(h.audit.entries.count == 1)
    let draft = h.audit.entries[0].draft
    #expect(draft.result == .failed)
    #expect(draft.action == muteAction)
    #expect(draft.target == muteTarget)
    #expect(draft.actor == AuditActor(uid: 501, name: "user501", authenticatedAs: "admin"))
    #expect(h.mutes.calls.isEmpty)
    #expect(h.settings.muteEntries.isEmpty)
    try setMode(0o700, h.dir.url)
    #expect(freshMuteEntries(h).isEmpty)
}

private func paddedEntry(_ index: Int) -> MuteEntry { .path("/p\(index)/" + String(repeating: "a", count: 990)) }

@Test func editMuteListRejectsInvalidAndOverCap() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    seedMutes(h, [pathA])
    let before = tree(h.dir.url)
    let invalid: [(String, MuteListEdit)] = [
        ("relative path", MuteListEdit(add: [.path("relative/**")])),
        ("misplaced **", MuteListEdit(add: [.path("/a/b**")])),
        ("path over 1 024 bytes", MuteListEdit(add: [.path("/" + String(repeating: "a", count: 1_024))])),
        ("cdhash", MuteListEdit(add: [.app(.path("/Applications/Foo.app", cdhash: "abcdef"), name: "Foo")])),
        ("empty signing id", MuteListEdit(add: [.app(.signed(signingID: "", teamID: "ABCDE12345"), name: "Foo")])),
        ("empty team id", MuteListEdit(add: [.app(.signed(signingID: "x", teamID: ""), name: "Foo")])),
        ("empty platform id", MuteListEdit(add: [.app(.platform(signingID: ""), name: "Foo")])),
        ("name over 256 bytes", MuteListEdit(add: [.app(.platform(signingID: "x"), name: String(repeating: "n", count: 257))])),
        ("invalid among valid", MuteListEdit(add: [pathB, .path("relative"), appFoo])),
        ("invalid removal", MuteListEdit(add: [pathB], remove: [.path("relative")])),
        ("only an invalid removal", MuteListEdit(remove: [.app(.platform(signingID: ""), name: "x")])),
    ]
    for (label, edit) in invalid {
        #expect(failureValue(h.editMuteList(edit))?.code == .invalidInput, "\(label)")
        #expect(h.audit.entries.count == 1, "\(label)")
        #expect(h.mutes.calls.count == 1, "\(label)")
        #expect(tree(h.dir.url) == before, "\(label)")
    }
    #expect(failureValue(h.editMuteList(data: Data(#"{"add":[{"bogus":1}],"remove":[]}"#.utf8)))?.code == .invalidInput)
    #expect(failureValue(h.editMuteList(data: Data()))?.code == .invalidInput)
    #expect(described(h.settings.muteEntries) == described([pathA]))
}

@Test func muteListCapIs100Entries() throws {
    func many(_ range: Range<Int>) -> [MuteEntry] { range.map { .path("/muted/\($0)/**") } }
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(failureValue(h.editMuteList(MuteListEdit(add: many(0..<101))))?.code == .invalidInput, "101 at once")
    #expect(h.audit.entries.isEmpty && h.settings.muteEntries.isEmpty)

    #expect(okValue(h.editMuteList(MuteListEdit(add: many(0..<99)))) != nil)
    let hundred = try #require(okValue(h.editMuteList(MuteListEdit(add: many(99..<100)))))
    #expect(hundred.count == 100, "the 100th entry is accepted")
    #expect(failureValue(h.editMuteList(MuteListEdit(add: many(100..<101))))?.code == .invalidInput, "the 101st is not")
    #expect(h.settings.muteEntries.count == 100 && h.audit.entries.count == 2)
    #expect(h.mutes.calls.count == 2)

    #expect(okValue(h.editMuteList(MuteListEdit(add: many(100..<101), remove: many(0..<1)))) != nil, "swap one at the cap")
    #expect(h.settings.muteEntries.count == 100)
    #expect(okValue(h.editMuteList(MuteListEdit(add: many(1..<101)))) != nil, "re-adding present entries is a no-op")
    #expect(failureValue(h.editMuteList(MuteListEdit(add: many(200..<202), remove: many(1..<2))))?.code == .invalidInput)
    #expect(h.settings.muteEntries.count == 100)
    #expect(h.audit.entries.count == 3)

    let g = try Harness()
    defer { g.dir.remove() }
    let duplicated = many(0..<100) + many(0..<1)
    #expect(duplicated.count == 101)
    #expect(okValue(g.editMuteList(MuteListEdit(add: duplicated)))?.count == 100, "the cap counts the stored list, not the edit")
}

@Test func editMuteListRejectsAnEditOver64KiB() throws {
    let over = XPCCodec.encode(MuteListEdit(add: (0..<66).map(paddedEntry)))
    let under = XPCCodec.encode(MuteListEdit(add: (0..<60).map(paddedEntry)))
    try #require(over.count > 64 * 1_024 && under.count < 64 * 1_024, "the sizes straddle the limit")
    let h = try Harness()
    defer { h.dir.remove() }
    let before = tree(h.dir.url)
    #expect(failureValue(h.editMuteList(data: over))?.code == .invalidInput, "valid entries, but the edit is too large")
    #expect(tree(h.dir.url) == before && h.audit.entries.isEmpty && h.mutes.calls.isEmpty)
    #expect(okValue(h.editMuteList(data: under))?.count == 60)
    #expect(h.audit.entries.count == 1)
}

@Test func muteChangedCalledAfterRecord() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let first = try #require(okValue(h.editMuteList(MuteListEdit(add: [pathA, appFoo]))))
    let second = try #require(okValue(h.editMuteList(MuteListEdit(add: [pathB], remove: [pathA]))))
    let calls = h.mutes.calls
    #expect(calls.count == 2)
    #expect(described(calls[0].entries) == described(first) && described(calls[0].entries) == described([pathA, appFoo]))
    #expect(described(calls[1].entries) == described(second) && described(calls[1].entries) == described([appFoo, pathB]))
    #expect(calls.map(\.auditCount) == [1, 2], "each call comes after its audit entry was written")
}

@Test func muteChangedIsNotCalledWithoutARecordedChange() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    seedMutes(h, [pathA])
    #expect(h.mutes.calls.count == 1)
    _ = h.editMuteList(MuteListEdit(add: [pathA]))
    _ = h.editMuteList(MuteListEdit(add: [.path("relative")]))
    _ = h.editMuteList(data: Data("junk".utf8))
    h.audit.setFailing(true)
    _ = h.editMuteList(MuteListEdit(add: [pathB]))
    h.audit.setFailing(false)
    h.auth.setGranted([])
    _ = h.editMuteList(MuteListEdit(add: [pathB]))
    #expect(h.mutes.calls.count == 1)
}

@Test func retentionStillRecordedAndUndone() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    seedMutes(h, [pathA, appFoo])
    #expect(okValue(h.setHistoryRetention(6)) != nil)
    expectRetentionEntry(h, 1, before: 24, after: 6)
    #expect(h.retentions.all == [6])
    #expect(freshStoreHours(h) == 6)
    #expect(described(freshMuteEntries(h)) == described([pathA, appFoo]), "a retention change keeps the mute entries")

    h.audit.setFailing(true)
    #expect(failureValue(h.setHistoryRetention(72))?.code == .storageFailed)
    #expect(freshStoreHours(h) == 6, "undone")
    #expect(described(freshMuteEntries(h)) == described([pathA, appFoo]), "an undone retention change keeps the mute entries")
    #expect(h.retentions.all == [6] && h.audit.entries.count == 2)

    h.audit.setFailing(false)
    #expect(okValue(h.editMuteList(MuteListEdit(add: [pathB]))) != nil)
    #expect(freshStoreHours(h) == 6, "a mute edit keeps the retention")
    h.audit.setFailing(true)
    #expect(failureValue(h.editMuteList(MuteListEdit(remove: [pathA])))?.code == .storageFailed)
    #expect(freshStoreHours(h) == 6, "an undone mute edit keeps the retention")
    #expect(described(freshMuteEntries(h)) == described([pathA, appFoo, pathB]))
}

@Test func muteEditSequencesNeverLeaveAnUnrecordedChange() throws {
    let seed: UInt64 = 0x4D07_E115
    var rng = SeededGenerator(seed: seed)
    let sameTargetOtherName = MuteEntry.app(.signed(signingID: "com.example.foo", teamID: "ABCDE12345"), name: "Foo2")
    let pool: [MuteEntry] = [
        pathA, pathB, .path("/x/**"), .path("~/.ssh/**"), appFoo, sameTargetOtherName, appBar,
        .app(.path("/Applications/Z.app", cdhash: nil), name: "Z"),
    ]
    func key(_ entry: MuteEntry) -> String {
        switch entry {
        case .path(let pattern): "path \(pattern)"
        case .app(let target, _): "app \(target)"
        }
    }
    let h = try Harness()
    defer { h.dir.remove() }
    var model: [MuteEntry] = []
    var recorded: [(added: [MuteEntry], removed: [MuteEntry])] = []
    var applied: [[MuteEntry]] = []
    for step in 0..<200 {
        let allowed = rng.int(0..<5) != 0
        let auditFails = rng.int(0..<4) == 0
        let invalid = rng.int(0..<8) == 0
        var add = (0..<rng.int(0..<4)).map { _ in rng.pick(pool) }
        let remove = (0..<rng.int(0..<3)).map { _ in rng.pick(pool) }
        if invalid { add.append(.path("relative")) }
        h.auth.setGranted(allowed ? [ids.modifyRight] : [])
        h.audit.setFailing(auditFails)
        h.clock.advance(by: 61)
        let before = h.audit.entries.filter { $0.draft.result == .ok }.count

        var expected = model.filter { old in !remove.contains { key($0) == key(old) } }
        for entry in add where !expected.contains(where: { key($0) == key(entry) }) { expected.append(entry) }
        let added = expected.filter { new in !model.contains { key($0) == key(new) } }
        let removed = model.filter { old in !expected.contains { key($0) == key(old) } }
        let changes = !added.isEmpty || !removed.isEmpty

        let response = h.editMuteList(MuteListEdit(add: add, remove: remove))
        let context = "seed \(seed) step \(step): allowed \(allowed) auditFails \(auditFails) invalid \(invalid)"
        if !allowed {
            #expect(failureValue(response)?.code == .notAuthorized, "\(context)")
        } else if invalid {
            #expect(failureValue(response)?.code == .invalidInput, "\(context)")
        } else if !changes {
            #expect(described(okValue(response) ?? []) == described(model), "\(context)")
        } else if auditFails {
            #expect(failureValue(response)?.code == .storageFailed, "\(context)")
        } else {
            #expect(described(okValue(response) ?? []) == described(expected), "\(context)")
            recorded.append((added, removed))
            applied.append(expected)
            model = expected
        }
        let okEntries = h.audit.entries.filter { $0.draft.result == .ok }
        #expect(okEntries.count == before + (okValue(response) != nil && changes ? 1 : 0), "\(context)")
        #expect(okEntries.count == recorded.count, "\(context)")
        #expect(h.mutes.calls.map { described($0.entries) } == applied.map(described), "\(context)")
        #expect(described(h.settings.muteEntries) == described(model), "\(context)")
        #expect(described(freshMuteEntries(h)) == described(model), "\(context)")
        for (entry, change) in zip(okEntries, recorded) {
            let detail = muteDetail(entry.draft.detail)
            #expect(described(detail?.added ?? []) == described(change.added), "\(context)")
            #expect(described(detail?.removed ?? []) == described(change.removed), "\(context)")
        }
    }
    #expect(recorded.count > 15, "seed \(seed): the sequence must make real changes")
}

// MARK: - Uninstall

private let uninstallAction = "uninstall"
private let cancelAction = "uninstallCancelled"

private func expectUninstallEntry(
    _ h: Harness, _ index: Int, action: String = uninstallAction, uid: UInt32 = 501, authenticated: Bool = true,
    context: String = "", sourceLocation: SourceLocation = #_sourceLocation
) {
    let entries = h.audit.entries
    guard entries.indices.contains(index) else {
        Issue.record("no entry \(index) (\(entries.count) written) \(context)", sourceLocation: sourceLocation)
        return
    }
    let draft = entries[index].draft
    #expect(draft.result == .ok, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.action == action, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.target == nil, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.revBefore == nil && draft.revAfter == nil, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.detail == denied, "\(context)", sourceLocation: sourceLocation)
    #expect(draft.actor.uid == uid && draft.actor.name == "user\(uid)", "\(context)", sourceLocation: sourceLocation)
    if authenticated {
        #expect(draft.actor.authenticatedAs == "admin", "\(context)", sourceLocation: sourceLocation)
    }
    #expect(entries[index].at == h.clock.now, "\(context)", sourceLocation: sourceLocation)
}

/// A state directory with a policy, a settings file and a stand-in audit file, to prove an uninstall leaves them alone.
private func populated() throws -> Harness {
    let h = try Harness()
    #expect(okValue(h.importPolicy(policyJSON())) != nil)
    #expect(okValue(h.setHistoryRetention(6)) != nil)
    try Data("audit".utf8).write(to: h.dir.sub("audit.sqlite"))
    try Data("history".utf8).write(to: h.dir.sub("history.sqlite"))
    h.clock.advance(by: 61)
    return h
}

@Test func uninstallRecordsEntryAndDeletesNothing() throws {
    let h = try populated()
    defer { h.dir.remove() }
    let files = tree(h.dir.url)
    let entriesBefore = h.audit.entries.count
    let published = h.published.all.count
    let policies = try h.store.all()
    h.auth.clearCalls()
    #expect(!h.commands.pendingUninstall)

    #expect(okValue(h.uninstall(owner: 7)) != nil)

    #expect(h.audit.entries.count == entriesBefore + 1)
    expectUninstallEntry(h, entriesBefore)
    #expect(h.commands.pendingUninstall)
    #expect(tree(h.dir.url) == files)
    #expect(try h.store.all() == policies)
    #expect(h.settings.historyRetentionHours == 6)
    #expect(freshStoreHours(h) == 6)
    #expect(h.published.all.count == published, "uninstall must not publish a snapshot")
    #expect(h.auth.calls == [FakeAuthorization.Call(externalForm: authForm, right: ids.modifyRight)])
}

@Test func uninstallDeniedChangesNothing() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    try Data("audit".utf8).write(to: h.dir.sub("audit.sqlite"))
    let files = tree(h.dir.url)

    #expect(failureValue(h.uninstall(owner: 7, as: caller(501)))?.code == .notAuthorized)

    #expect(h.audit.entries.count == 1)
    expectDenied(h, 0, action: uninstallAction, uid: 501, name: "user501")
    #expect(!h.commands.pendingUninstall)
    #expect(tree(h.dir.url) == files)
}

@Test func uninstallWithOnlyTheReadAllRightIsNotAuthorized() throws {
    let h = try Harness(modify: false, readAll: true)
    defer { h.dir.remove() }
    #expect(failureValue(h.uninstall(owner: 7))?.code == .notAuthorized)
    #expect(!h.commands.pendingUninstall)
}

@Test func uninstallDeniedStillRepliesNotAuthorizedWhenTheDenialCannotBeRecorded() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    h.audit.setFailing(true)
    #expect(failureValue(h.uninstall(owner: 7))?.code == .notAuthorized)
    #expect(!h.commands.pendingUninstall)
}

@Test func emptyAuthorizationDeniedUninstallRecordsNothingAndArmsNothing() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    let response = h.commands.uninstall(caller: caller(501), owner: 7, authorization: Data())
    #expect(failureValue(response)?.code == .notAuthorized)
    #expect(h.audit.entries.isEmpty)
    #expect(!h.commands.pendingUninstall)
}

@Test func deniedUninstallLeavesAnArmedUninstallOwnedByItsOriginalOwner() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 1)) != nil)
    h.auth.setGranted([])
    #expect(failureValue(h.uninstall(owner: 2))?.code == .notAuthorized)
    #expect(h.commands.pendingUninstall)
    h.commands.cancelUninstall(owner: 2)
    #expect(h.commands.pendingUninstall, "the denied caller must not have become the owner")
    h.commands.cancelUninstall(owner: 1)
    #expect(!h.commands.pendingUninstall)
}

@Test func uninstallAppendFailureFailsAndArmsNothing() throws {
    let h = try populated()
    defer { h.dir.remove() }
    let files = tree(h.dir.url)
    let entriesBefore = h.audit.entries.count
    h.audit.setFailing(true)

    #expect(failureValue(h.uninstall(owner: 7))?.code == .storageFailed)

    #expect(!h.commands.pendingUninstall)
    #expect(h.audit.entries.count == entriesBefore)
    #expect(tree(h.dir.url) == files)
    h.audit.setFailing(false)
    h.commands.cancelUninstall(owner: 7)
    #expect(h.audit.entries.count == entriesBefore, "nothing was armed, so a cancel has nothing to record")
}

@Test func uninstallAppendFailureDoesNotMakeTheCallerTheOwner() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 1)) != nil)
    h.audit.setFailing(true)
    #expect(failureValue(h.uninstall(owner: 2))?.code == .storageFailed)
    h.audit.setFailing(false)
    h.commands.cancelUninstall(owner: 2)
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction], "owner 2 was never armed")
}

@Test func uninstallSucceedsAgainAfterAFailedAppend() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    h.audit.setFailing(true)
    #expect(failureValue(h.uninstall(owner: 7))?.code == .storageFailed)
    h.audit.setFailing(false)
    #expect(okValue(h.uninstall(owner: 7)) != nil)
    #expect(h.commands.pendingUninstall)
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction])
}

@Test func cancelClearsPendingAndRecords() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 7)) != nil)
    h.clock.advance(by: 30)
    h.auth.clearCalls()

    h.commands.cancelUninstall(owner: 7)

    #expect(!h.commands.pendingUninstall)
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction, cancelAction])
    expectUninstallEntry(h, 1, action: cancelAction, authenticated: false)
    #expect(h.audit.entries[1].at > h.audit.entries[0].at)
    #expect(h.auth.calls.isEmpty, "a cancel needs no authorization")
}

@Test func cancelIsRecordedUnderTheUninstallsCallerNotTheCancellingConnection() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 7, as: caller(503))) != nil)
    h.commands.cancelUninstall(owner: 7)
    expectUninstallEntry(h, 1, action: cancelAction, uid: 503, authenticated: false)
}

@Test func cancelWhoseAppendFailsStillClearsPending() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 7)) != nil)
    h.audit.setFailing(true)

    h.commands.cancelUninstall(owner: 7)

    #expect(!h.commands.pendingUninstall, "an unrecordable cancel must still disarm the deletion")
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction])
}

@Test func cancelWithoutPendingRecordsNothing() throws {
    let h = try Harness(modify: false)
    defer { h.dir.remove() }
    let files = tree(h.dir.url)
    h.commands.cancelUninstall(owner: 7)
    #expect(h.audit.entries.isEmpty)
    #expect(!h.commands.pendingUninstall)
    #expect(h.auth.calls.isEmpty)
    #expect(tree(h.dir.url) == files)
}

@Test func secondCancelOfTheSameUninstallRecordsNothing() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 7)) != nil)
    h.commands.cancelUninstall(owner: 7)
    h.commands.cancelUninstall(owner: 7)
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction, cancelAction])
}

@Test func connectionLossCancels() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 42)) != nil)
    #expect(h.commands.pendingUninstall)

    h.commands.cancelUninstall(owner: 42)

    #expect(!h.commands.pendingUninstall)
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction, cancelAction])
}

@Test func otherConnectionCannotCancel() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 1)) != nil)
    let entries = h.audit.entries.count

    h.commands.cancelUninstall(owner: 2)
    h.commands.cancelUninstall(owner: 0)
    h.commands.cancelUninstall(owner: .max)

    #expect(h.commands.pendingUninstall)
    #expect(h.audit.entries.count == entries)
    h.commands.cancelUninstall(owner: 1)
    #expect(!h.commands.pendingUninstall)
}

@Test func secondUninstallReplacesPending() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 1, as: caller(501))) != nil)
    #expect(okValue(h.uninstall(owner: 2, as: caller(502))) != nil)
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction, uninstallAction])

    h.commands.cancelUninstall(owner: 1)
    #expect(h.commands.pendingUninstall, "A no longer owns the pending uninstall")
    #expect(h.audit.entries.count == 2)

    h.commands.cancelUninstall(owner: 2)
    #expect(!h.commands.pendingUninstall)
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction, uninstallAction, cancelAction])
    expectUninstallEntry(h, 2, action: cancelAction, uid: 502, authenticated: false)
}

@Test func uninstallByTheSameOwnerTwiceRecordsBothAndOneCancelClearsIt() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 1)) != nil)
    #expect(okValue(h.uninstall(owner: 1)) != nil)
    h.commands.cancelUninstall(owner: 1)
    #expect(!h.commands.pendingUninstall)
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction, uninstallAction, cancelAction])
}

@Test func uninstallCanBeRetriedAfterACancel() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    #expect(okValue(h.uninstall(owner: 1)) != nil)
    h.commands.cancelUninstall(owner: 1)
    #expect(okValue(h.uninstall(owner: 1)) != nil)
    #expect(h.commands.pendingUninstall)
    #expect(h.audit.entries.map(\.draft.action) == [uninstallAction, cancelAction, uninstallAction])
}

@Test func uninstallSequencesMatchAModel() throws {
    var rng = SeededGenerator(seed: 0x0C0F_FEE6)
    let h = try Harness()
    defer { h.dir.remove() }
    var pending: (owner: UInt64, uid: UInt32)?
    var expected: [(action: String, uid: UInt32)] = []
    for step in 0..<300 {
        h.clock.advance(by: 61)
        let owner = UInt64(rng.int(1..<4))
        let uid = UInt32(500 + rng.int(0..<3))
        let allowed = rng.int(0..<4) != 0
        let auditFails = rng.int(0..<4) == 0
        h.auth.setGranted(allowed ? [ids.modifyRight] : [])
        h.audit.setFailing(auditFails)
        let isUninstall = rng.int(0..<2) == 0
        var context = "seed 0x0C0FFEE6 step \(step): "
        if isUninstall {
            context += "uninstall owner \(owner) uid \(uid) allowed \(allowed) auditFails \(auditFails)"
            let response = h.uninstall(owner: owner, as: caller(uid))
            if !allowed {
                #expect(failureValue(response)?.code == .notAuthorized, "\(context)")
            } else if auditFails {
                #expect(failureValue(response)?.code == .storageFailed, "\(context)")
            } else {
                #expect(okValue(response) != nil, "\(context)")
                pending = (owner, uid)
                expected.append((uninstallAction, uid))
            }
        } else {
            context += "cancel owner \(owner) auditFails \(auditFails)"
            h.commands.cancelUninstall(owner: owner)
            if let armed = pending, armed.owner == owner {
                if !auditFails { expected.append((cancelAction, armed.uid)) }
                pending = nil
            }
        }
        #expect(h.commands.pendingUninstall == (pending != nil), "\(context)")
        let recorded = h.audit.entries.filter { $0.draft.result == .ok }.map { ($0.draft.action, $0.draft.actor.uid) }
        #expect(recorded.count == expected.count, "\(context)")
        #expect(
            zip(recorded, expected).allSatisfy { $0.0 == $1.action && $0.1 == $1.uid }, "\(context): \(recorded)")
    }
}

@Test func concurrentUninstallsAndCancelsLeaveNothingArmedAndOneCancelEntry() async throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let commands = h.commands
    await withTaskGroup(of: Void.self) { group in
        for owner in 1...20 {
            group.addTask { _ = commands.uninstall(caller: caller(501), owner: UInt64(owner), authorization: authForm) }
        }
    }
    #expect(commands.pendingUninstall)
    #expect(h.audit.entries.map(\.draft.action) == Array(repeating: uninstallAction, count: 20))
    await withTaskGroup(of: Void.self) { group in
        for owner in 1...20 {
            group.addTask { commands.cancelUninstall(owner: UInt64(owner)) }
        }
    }
    #expect(!commands.pendingUninstall)
    #expect(h.audit.entries.filter { $0.draft.action == cancelAction }.count == 1, "only the last uninstall's owner is cancelled")
}

// MARK: - File rules by edit

private func fileRule(
    _ id: String, paths: [String] = ["~/Library/**"], except: [String] = [], ops: [FileOp] = [.read, .write],
    audit: Bool = true
) -> FileRule {
    FileRule(id: id, paths: paths, except: except, ops: ops, action: .block, audit: audit)
}

@Test func addFileRuleAppendsAndRecordsEdit() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let rule = fileRule("sel-file", paths: ["~/Library/Keychains/**", "/etc/hosts"], except: ["~/Library/Keychains/tmp"])
    let edited = try #require(okValue(h.editPolicy(.addFileRule(policy: policyID, rule: rule))))
    #expect(edited.fileRules.map(\.id) == ["r1", "sel-file"])
    #expect(edited.fileRules.last == rule)
    #expect(edited.networkRules.map(\.id) == ["r2"])
    #expect(edited.revision == 2)
    #expect(try h.store.all() == [edited])
    #expect(h.published.all.last == PolicySnapshot(revision: 2, policies: [edited]))
    #expect(h.audit.entries.count == 2)
    try expectOK(h, 1, action: "edit", target: policyID, before: 1, after: 2, detail: summary(added: ["sel-file"]))
    #expect(h.changes.calls.last?.policyID == policyID)
    #expect(h.changes.calls.last?.ruleIDs.sorted() == ["sel-file"])
}

@Test func addFileRuleTwiceKeepsBothInOrder() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    #expect(okValue(h.editPolicy(.addFileRule(policy: policyID, rule: fileRule("f1")))) != nil)
    let edited = try #require(okValue(h.editPolicy(.addFileRule(policy: policyID, rule: fileRule("f2", ops: [.exec])))))
    #expect(edited.fileRules.map(\.id) == ["r1", "f1", "f2"])
    #expect(edited.revision == 3)
    #expect(try h.store.all().first?.fileRules.map(\.id) == ["r1", "f1", "f2"])
}

@Test func addFileRuleRejectsInvalidGlob() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let cases: [(String, FileRule)] = [
        ("relative path", fileRule("f", paths: ["Library/Keychains"])),
        ("empty pattern", fileRule("f", paths: [""])),
        ("one bad path among good ones", fileRule("f", paths: ["/etc/hosts", "relative"])),
        ("double star inside a component", fileRule("f", paths: ["/a/b**/c"])),
        ("double star suffix on a name", fileRule("f", paths: ["/a/**b"])),
        ("tilde user", fileRule("f", paths: ["~alice/x"])),
        ("invalid exception", fileRule("f", paths: ["/a/**"], except: ["relative"])),
        ("no paths", fileRule("f", paths: [])),
        ("no ops", fileRule("f", ops: [])),
        ("enforced file rule", fileRule("f", audit: false)),
        ("id of a file rule", fileRule("r1")),
        ("id of a network rule", fileRule("r2")),
    ]
    for (label, rule) in cases {
        let before = observe(h)
        let entries = h.audit.entries.count
        let calls = h.changes.calls.count
        #expect(failureValue(h.editPolicy(.addFileRule(policy: policyID, rule: rule)))?.code == .invalidInput, "\(label)")
        #expect(observe(h) == before, "\(label): nothing changed")
        #expect(h.audit.entries.count == entries, "\(label): no entry")
        #expect(h.changes.calls.count == calls, "\(label): rulesChanged not called")
    }
    #expect(try h.store.all() == [try makePolicy()])
}

@Test func addFileRuleAcceptsTheGlobForms() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let paths = ["/", "~", "~/", "~/**", "**", "**/id_rsa", "/a/**/b/*.txt", "/Users/Ünï cödé/*"]
    for (index, path) in paths.enumerated() {
        #expect(
            okValue(h.editPolicy(.addFileRule(policy: policyID, rule: fileRule("g\(index)", paths: [path])))) != nil,
            "\(path)")
    }
}

@Test func addFileRuleOnMissingPolicyFails() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let before = observe(h)
    let entries = h.audit.entries.count
    #expect(failureValue(h.editPolicy(.addFileRule(policy: otherPolicyID, rule: fileRule("f"))))?.code == .invalidInput)
    #expect(observe(h) == before)
    #expect(h.audit.entries.count == entries)
    #expect(h.changes.calls.count == 1)

    let empty = try Harness()
    defer { empty.dir.remove() }
    #expect(failureValue(empty.editPolicy(.addFileRule(policy: policyID, rule: fileRule("f"))))?.code == .invalidInput)
    #expect(try empty.store.all().isEmpty)
    #expect(empty.audit.entries.isEmpty)
    #expect(empty.published.all.isEmpty)
}

@Test func addFileRuleNeedsTheModifyRight() throws {
    let h = try seeded(modify: false)
    defer { h.dir.remove() }
    let before = observe(h)
    #expect(failureValue(h.editPolicy(.addFileRule(policy: policyID, rule: fileRule("f"))))?.code == .notAuthorized)
    #expect(observe(h) == before)
    #expect(try h.store.all() == [try makePolicy()])
    #expect(h.audit.entries.count == 1)
    expectDenied(h, 0, action: "editPolicy", uid: 501, name: "user501")
}

@Test func addFileRuleUndoneWhenTheAuditEntryFails() throws {
    let h = try seeded()
    defer { h.dir.remove() }
    let before = observe(h)
    let entries = h.audit.entries.count
    let calls = h.changes.calls.count
    h.audit.setFailing(true)
    #expect(failureValue(h.editPolicy(.addFileRule(policy: policyID, rule: fileRule("f"))))?.code == .storageFailed)
    #expect(observe(h) == before)
    #expect(try h.store.all() == [try makePolicy()])
    #expect(h.audit.entries.count == entries)
    #expect(h.changes.calls.count == calls)
}

@Test func createPolicyWithFileRule() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    let rule = fileRule("sel-file", paths: ["~/Library/Messages/**"], ops: [.read])
    var policy = newPolicy()
    policy.fileRules = [rule]
    let created = try #require(okValue(h.editPolicy(.createPolicy(policy))))
    #expect(created.id == otherPolicyID)
    #expect(created.revision == 1)
    #expect(created.fileRules == [rule])
    #expect(created.networkRules.isEmpty)
    #expect(try h.store.all() == [created])
    #expect(h.published.all == [PolicySnapshot(revision: 1, policies: [created])])
    try expectOK(
        h, 0, action: "create", target: otherPolicyID, before: nil, after: 1,
        detail: summary("Beta", added: ["sel-file"], enabled: true))
    #expect(h.changes.calls.last?.ruleIDs == ["sel-file"])
}

@Test func createPolicyWithAnInvalidFileRuleIsRejected() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    for rule in [fileRule("f", paths: ["relative"]), fileRule("f", audit: false), fileRule("f", ops: [])] {
        var policy = newPolicy()
        policy.fileRules = [rule]
        #expect(failureValue(h.editPolicy(.createPolicy(policy)))?.code == .invalidInput)
    }
    #expect(try h.store.all().isEmpty)
    #expect(h.audit.entries.isEmpty)
    #expect(h.published.all.isEmpty)
}
