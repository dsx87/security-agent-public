import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing

private let counterTeam = "TEAM123456"

private func counterIdentity(_ signingID: String, path: String, uid: UInt32 = 501) -> ProcessIdentity {
    ProcessIdentity(
        signingID: signingID, teamID: counterTeam, cdhash: nil, isPlatform: false, path: path, uid: uid)
}

private let counterApp = counterIdentity("com.foo.app", path: "/Applications/Foo.app/Contents/MacOS/Foo")
private let counterHelper = counterIdentity(
    "com.foo.helper", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper")
private let counterOtherApp = counterIdentity("com.bar.app", path: "/Applications/Bar.app/Contents/MacOS/Bar")

private let fooTarget = Target(match: [.signed(signingID: "com.foo.app", teamID: counterTeam)])

private func fileRow(
    _ path: String, _ op: FileOp = .read, count: UInt64 = 1, process: ProcessIdentity = counterApp,
    app: ProcessIdentity? = nil
) -> FileRow {
    FileRow(
        key: FileKey(origin: FlowOrigin(process: process, app: app), path: path, op: op),
        // The other counters are large on purpose: only `count` may contribute.
        stats: FileStats(
            count: count, wouldBlock: 1_000_000, sensitive: 1_000_000, firstSeen: ts(0), lastSeen: ts(0)))
}

private func filesRule(_ paths: [String], ops: [FileOp] = [.read], except: [String] = []) -> FileRule {
    FileRule(id: "r", paths: paths, except: except, ops: ops, action: .block, audit: true)
}

private func fileCount(
    _ rule: FileRule, target: Target = fooTarget, _ rows: [FileRow], home: @escaping (UInt32) -> String? = { _ in nil }
) -> UInt64 {
    FileRuleMatchCounter.count(rule: rule, target: target, rows: rows, home: home)
}

@Test func countsMatchingRows() {
    let rows = [
        fileRow("/data/clients/a.txt", count: 3),
        fileRow("/data/clients/deep/b.txt", count: 4),
        fileRow("/data/other/c.txt", count: 100),
        fileRow("/data/clients/d.txt", count: 1000, process: counterOtherApp),
    ]
    #expect(fileCount(filesRule(["/data/clients/**"]), rows) == 7)
}

@Test func emptyRowsCountZero() {
    #expect(fileCount(filesRule(["/**"]), []) == 0)
}

@Test func rowsOfTheSameFileWithOtherOpsAreSeparateRowsAndAllCountWhenOpsAllow() {
    let rows = [fileRow("/d/a", .read, count: 2), fileRow("/d/a", .write, count: 5), fileRow("/d/a", .delete, count: 11)]
    #expect(fileCount(filesRule(["/d/a"], ops: [.read, .write]), rows) == 7)
}

@Test func exceptionsAreHonoured() {
    let rows = [fileRow("/d/a.txt", count: 2), fileRow("/d/skip/b.txt", count: 50)]
    #expect(fileCount(filesRule(["/d/**"], except: ["/d/skip/**"]), rows) == 2)
}

@Test func helperRowCountsForTheTargetedApp() {
    let rows = [
        fileRow("/d/a", count: 3, process: counterHelper, app: counterApp),
        fileRow("/d/b", count: 5, process: counterHelper, app: counterOtherApp),
        fileRow("/d/c", count: 9, process: counterHelper),
    ]
    #expect(fileCount(filesRule(["/d/*"]), rows) == 3)
}

@Test func foldedRowsNotCounted() {
    let folded = fileRow("/d/a", count: 50).key.folded
    let rows = [
        fileRow("/d/a", count: 2),
        FileRow(key: folded, stats: FileStats(count: 50, wouldBlock: 0, firstSeen: ts(0), lastSeen: ts(0))),
        fileRow("(other)", count: 70),
    ]
    #expect(fileCount(filesRule(["/**"]), rows) == 2)
    #expect(fileCount(filesRule(["**"]), rows) == 2)
}

@Test func tildeCountedPerRowUser() {
    let alice = counterIdentity("com.foo.app", path: counterApp.path, uid: 501)
    let bob = counterIdentity("com.foo.app", path: counterApp.path, uid: 502)
    let nobody = counterIdentity("com.foo.app", path: counterApp.path, uid: 503)
    let rows = [
        fileRow("/Users/alice/Library/a", count: 2, process: alice),
        fileRow("/Users/bob/Library/b", count: 3, process: bob),
        // Bob's file by alice's process: not alice's `~`.
        fileRow("/Users/bob/Library/c", count: 7, process: alice),
        // A user without a known home never matches a `~` pattern.
        fileRow("/Users/alice/Library/d", count: 11, process: nobody),
    ]
    let homes: [UInt32: String] = [501: "/Users/alice", 502: "/Users/bob"]
    let total = fileCount(filesRule(["~/Library/**"]), rows) { homes[$0] }
    #expect(total == 5)
}

@Test func tildeNeverMatchesWithoutAHome() {
    let rows = [fileRow("/Users/alice/Library/a", count: 4)]
    #expect(fileCount(filesRule(["~/Library/**"]), rows) == 0)
    #expect(fileCount(filesRule(["/Users/alice/Library/**"]), rows) == 4)
}

@Test func opsMustMatch() {
    let rows = [
        fileRow("/d/a", .read, count: 10),
        fileRow("/d/a", .write, count: 1),
        fileRow("/d/a", .create, count: 100),
        fileRow("/d/a", .exec, count: 1000),
    ]
    #expect(fileCount(filesRule(["/d/a"], ops: [.write]), rows) == 1)
    #expect(fileCount(filesRule(["/d/a"], ops: [.read, .exec]), rows) == 1010)
    #expect(fileCount(filesRule(["/d/a"], ops: [.rename]), rows) == 0)
}

@Test func targetMustMatch() {
    let rows = [fileRow("/d/a", count: 3), fileRow("/d/a", count: 8, process: counterOtherApp)]
    #expect(fileCount(filesRule(["/d/a"]), target: fooTarget, rows) == 3)
    let both = Target(match: [
        .signed(signingID: "com.foo.app", teamID: counterTeam), .signed(signingID: "com.bar.app", teamID: counterTeam),
    ])
    #expect(fileCount(filesRule(["/d/a"]), target: both, rows) == 11)
    #expect(fileCount(filesRule(["/d/a"]), target: Target(match: [.path("/nowhere", cdhash: nil)]), rows) == 0)
}

@Test func countSaturatesInsteadOfWrapping() {
    let rows = [fileRow("/d/a", count: UInt64.max - 1), fileRow("/d/b", count: 5)]
    #expect(fileCount(filesRule(["/d/*"]), rows) == UInt64.max)
}

@Test func caseDifferencesDoNotHideRows() {
    let rows = [fileRow("/Users/Alice/Library/A.DB", count: 4)]
    #expect(fileCount(filesRule(["/users/alice/library/a.db"]), rows) == 4)
}

@Test func draftRuleCountsItsOwnRowAtEveryScope() throws {
    let home = "/Users/alice"
    let row = fileRow("/Users/alice/Library/Mail/inbox.db", .write, count: 6)
    let sibling = fileRow("/Users/alice/Library/Mail/other.db", .write, count: 100)
    let elsewhere = fileRow("/Users/alice/Library/Notes/n.db", .write, count: 1000)
    let draft = try #require(FileRuleDraft(key: row.key, home: home))
    let expected: [FileRuleDraft.Scope.Kind: UInt64] = [.file: 6, .folder: 106, .custom: 106]
    for scope in draft.scopes {
        let rule = draft.rule(paths: [scope.pattern], ops: [draft.op], in: nil)
        let total = fileCount(rule, target: Target(match: [draft.targetEntry]), [row, sibling, elsewhere]) { _ in home }
        #expect(total == expected[scope.kind], "\(scope.kind) \(scope.pattern)")
    }
}
