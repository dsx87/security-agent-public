import Foundation
import AgentIPC
import DaemonCore
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing

// Expectations come from the plan's "Pipeline order" and "Launched by" rules, written out per scenario.

private let ownPID: Int32 = 4_242
private let now = ts(1_000)
private let processStart = Date(timeIntervalSinceReferenceDate: 800_000_000)

private func pk(_ pid: Int32, _ pidversion: UInt32 = 1) -> ProcKey { ProcKey(pid: pid, pidversion: pidversion) }

private func program(_ name: String, platform: Bool = false, path: String? = nil, uid: UInt32 = 501) -> ProcessIdentity {
    ProcessIdentity(
        signingID: "test.\(name)", teamID: platform ? nil : "TEAM123456", cdhash: nil, isPlatform: platform,
        path: path ?? (platform ? "/bin/\(name)" : "/opt/\(name)/\(name)"), uid: uid)
}

private func event(
    _ pid: Int32, parent: Int32, _ identity: ProcessIdentity, _ op: FileOp, _ paths: [String],
    execTarget: (ProcKey, ProcessIdentity)? = nil, version: UInt32 = 1
) -> FileEvent {
    FileEvent(
        process: pk(pid, version), parent: pk(parent), identity: identity, op: op, paths: paths,
        execTarget: execTarget.map { ExecTarget(process: $0.0, identity: $0.1) }, processStart: processStart)
}

private func event(_ pid: Int32, parent: Int32, _ identity: ProcessIdentity, _ paths: [String], version: UInt32 = 1) -> FileEvent {
    event(pid, parent: parent, identity, .read, paths, version: version)
}

/// One pipeline over a lineage that knows only what events tell it (`lookup` and `identity` find nothing), sharing
/// one `EnclosingAppCache` with it the way the daemon does.
private final class Rig: Sendable {
    let pipeline: FileActivityPipeline
    let lineage: ProcessLineage

    init(
        policies: [Policy] = [], mute: MuteList = MuteList(), sensitive: SensitivePaths = .builtIn,
        apps: [String: ProcessIdentity] = [:], homes: [UInt32: String] = [501: "/Users/alice"]
    ) {
        let cache = EnclosingAppCache { bundle, _ in apps[bundle] }
        let lineage = ProcessLineage(apps: cache, lookup: { _ in nil }, identity: { _, _ in nil })
        self.lineage = lineage
        pipeline = FileActivityPipeline(
            rules: CompiledFileRules(policies: policies), mute: mute, sensitive: sensitive, apps: cache,
            lineage: lineage, home: { homes[$0] }, ownPID: ownPID)
    }

    func handle(_ events: FileEvent..., at: Date = now) { pipeline.handle(events, now: at) }
}

private let claude = program("claude")
private let codex = program("codex")
private let shell = program("sh", platform: true)
private let rm = program("rm", platform: true)
private let git = program("git", platform: true)

private func rule(
    _ paths: [String], id: String = "r1", except: [String] = [], ops: [String] = ["read"]
) -> FileRuleSpec {
    FileRuleSpec(id: id, paths: paths, except: except, ops: ops)
}

private func ref(_ policy: Int = 1, _ name: String = "Files", _ rule: String = "r1") -> RuleRef {
    RuleRef(policyID: UUID(uuidString: testID(policy)) ?? UUID(), policyName: name, ruleID: rule)
}

private func origin(_ process: ProcessIdentity, app: ProcessIdentity? = nil, by launcher: ProcessIdentity? = nil) -> FlowOrigin {
    FlowOrigin(process: process, app: app, launchedBy: launcher)
}

private func rows(_ rig: Rig, path: String? = nil) -> [FileRow] {
    rig.pipeline.flush().rows.filter { path == nil || $0.key.path == path }
}

// MARK: - Muting

@Test func mutedEventsNotEvaluated() throws {
    let noisy = program("noisy", platform: true)
    var lookalike = noisy
    lookalike.isPlatform = false
    lookalike.path = "/opt/noisy/noisy"
    let policies = [
        try filePolicy(n: 1, name: "Files", target: noisy.path, rules: [rule(["/Users/alice/**"])]),
        try filePolicy(n: 2, name: "Other", target: lookalike.path, rules: [rule(["/Users/alice/**"])]),
        try filePolicy(n: 3, name: "Path", target: claude.path, rules: [rule(["/Users/alice/muted/**"])]),
    ]
    let mute = MuteList(signingIDs: ["test.noisy"], paths: ["/Users/alice/muted/**"].compactMap(PathGlob.init))
    let rig = Rig(policies: policies, mute: mute)

    rig.handle(
        event(100, parent: 1, noisy, ["/Users/alice/a"]),
        event(101, parent: 1, claude, ["/Users/alice/muted/x"]),
        event(102, parent: 1, claude, .rename, ["/Users/alice/muted/x", "/Users/alice/muted/y"]))
    let muted = rig.pipeline.flush()
    #expect(muted.rows.isEmpty, "muted events leave no rows")
    #expect(muted.auditCounts.isEmpty, "muted activity never counts toward a rule")

    rig.handle(
        event(103, parent: 1, lookalike, ["/Users/alice/a"]),
        event(104, parent: 1, claude, ["/Users/alice/other"]),
        event(105, parent: 1, claude, .rename, ["/Users/alice/muted/x", "/Users/alice/kept"]))
    let unmuted = rig.pipeline.flush()
    #expect(
        Set(unmuted.rows.map(\.key.path))
            == ["/Users/alice/a", "/Users/alice/other", "/Users/alice/muted/x", "/Users/alice/kept"],
        "a signing id mutes only platform binaries, and a rename is muted only when every path is")
    #expect(unmuted.auditCounts.map(\.rule) == [ref(2, "Other")])
}

@Test func mutedProcessStillRecordedInLineage() {
    let mds = program("mds", platform: true)
    let rig = Rig(mute: MuteList(signingIDs: ["test.mds"]))
    rig.handle(event(100, parent: 1, claude, ["/tmp/seed"]))
    rig.handle(event(200, parent: 100, mds, ["/tmp/muted"]))
    #expect(rig.pipeline.flush().rows.map(\.key.path) == ["/tmp/seed"], "the muted event leaves no row")

    rig.handle(event(300, parent: 200, rm, ["/tmp/child"]))
    #expect(
        rows(rig).map(\.key.origin) == [origin(rm, by: claude)],
        "the muted process was an ancestor: only its recorded event links the child to claude")
    #expect(rig.lineage.launchedBy(pk(200)) == claude)
}

@Test func ownPIDEventsDroppedButRecordedInLineage() throws {
    let daemon = program("daemon")
    let policy = try filePolicy(target: daemon.path, rules: [rule(["/tmp/**"])])
    let rig = Rig(policies: [policy])
    rig.handle(event(100, parent: 1, claude, ["/tmp/seed"]))
    rig.handle(event(ownPID, parent: 100, daemon, ["/tmp/history.sqlite"]))
    let dropped = rig.pipeline.flush()
    #expect(dropped.rows.map(\.key.path) == ["/tmp/seed"], "no row for the daemon's own process")
    #expect(dropped.auditCounts.isEmpty, "and no rule hit")
    #expect(rig.lineage.launchedBy(pk(ownPID)) == claude, "the event was still recorded in the lineage")

    rig.handle(event(500, parent: ownPID, rm, ["/tmp/child"]))
    #expect(
        rows(rig).map(\.key.origin) == [origin(rm, by: daemon)],
        "only the process itself is dropped: its child's events are kept and name the daemon as launcher")
}

@Test func ownPIDIsMatchedByPIDAlone() {
    let daemon = program("daemon")
    let rig = Rig()
    rig.handle(event(ownPID, parent: 1, daemon, ["/tmp/a"], version: 7))
    #expect(rig.pipeline.flush().rows.isEmpty)
}

// MARK: - Origin

@Test func appIsEnclosingBundle() throws {
    let fooApp = program("foo", path: "/Applications/Foo.app", uid: 0)
    let helper = program("fooHelper", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app", uid: 502)
    let policy = try filePolicy(target: "/Applications/Foo.app", rules: [rule(["/tmp/**"])])
    let rig = Rig(policies: [policy], apps: ["/Applications/Foo.app": fooApp], homes: [:])
    let curl = program("curl", platform: true, path: "/usr/bin/curl", uid: 502)
    let orphan = program("orphan", path: "/Applications/Gone.app/Contents/Helpers/orphan", uid: 502)

    rig.handle(
        event(100, parent: 1, helper, ["/tmp/helper"]),
        event(101, parent: 1, curl, ["/tmp/curl"]),
        event(102, parent: 1, orphan, ["/tmp/orphan"]))
    let result = rig.pipeline.flush()
    var stamped = fooApp
    stamped.uid = 502
    #expect(
        Dictionary(uniqueKeysWithValues: result.rows.map { ($0.key.path, $0.key.origin) }) == [
            "/tmp/helper": origin(helper, app: stamped),
            "/tmp/curl": origin(curl),
            "/tmp/orphan": origin(orphan),
        ],
        "the app is the bundle's code with the process's uid; a CLI tool or an unreadable bundle has none")
    #expect(result.auditCounts == [AuditCount(rule: ref(), count: 1)], "an app target matches the helper through its app")
    #expect(result.rows.first { $0.key.path == "/tmp/helper" }?.stats.wouldBlock == 1)
}

@Test func rowsSplitByLauncher() {
    let rig = Rig()
    rig.handle(
        event(100, parent: 1, claude, ["/tmp/a"]),
        event(101, parent: 1, codex, ["/tmp/a"]),
        event(200, parent: 100, shell, ["/tmp/a"]),
        event(201, parent: 101, shell, ["/tmp/a"]),
        event(300, parent: 200, rm, ["/tmp/f"]),
        event(301, parent: 201, rm, ["/tmp/f"]),
        event(302, parent: 200, rm, ["/tmp/f"]),
        event(400, parent: 1, rm, ["/tmp/f"]))
    let byLauncher = Dictionary(
        uniqueKeysWithValues: rows(rig, path: "/tmp/f").map { ($0.key.origin.launchedBy?.signingID ?? "none", $0.stats.count) })
    #expect(byLauncher == ["test.claude": 2, "test.codex": 1, "none": 1])
}

@Test func helperNotLaunchedByOwnApp() {
    let fooApp = program("foo", path: "/Applications/Foo.app")
    let helper = program("fooHelper", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app")
    let rig = Rig(apps: ["/Applications/Foo.app": fooApp])
    rig.handle(
        event(100, parent: 1, fooApp, ["/tmp/main"]),
        event(200, parent: 100, helper, ["/tmp/helper"]),
        event(300, parent: 1, claude, ["/tmp/agent"]),
        event(400, parent: 300, helper, ["/tmp/agentHelper"]))
    let result = Dictionary(uniqueKeysWithValues: rig.pipeline.flush().rows.map { ($0.key.path, $0.key.origin) })
    #expect(result["/tmp/helper"] == origin(helper, app: fooApp), "launched by its own app: not shown as launched by it")
    #expect(result["/tmp/main"] == origin(fooApp))
    #expect(
        result["/tmp/agentHelper"] == origin(helper, app: fooApp, by: claude),
        "a different launcher is kept even when the app is set")
}

@Test func cliExecNotLaunchedByItself() {
    let rig = Rig()
    rig.handle(
        event(100, parent: 1, claude, ["/tmp/seed"]),
        event(200, parent: 100, claude, ["/tmp/forked"]),
        event(200, parent: 100, claude, .exec, ["/usr/bin/git"], execTarget: (pk(200, 2), git)),
        event(200, parent: 100, git, ["/tmp/fromGit"], version: 2))
    let result = Dictionary(uniqueKeysWithValues: rig.pipeline.flush().rows.map { ($0.key.path, $0.key) })
    #expect(result["/tmp/forked"]?.origin == origin(claude), "the forked child runs claude's image: not launched by itself")
    #expect(result["/usr/bin/git"]?.op == .exec, "an exec row uses the target executable path")
    #expect(result["/usr/bin/git"]?.origin == origin(claude), "and the image that called exec as its origin")
    #expect(result["/tmp/fromGit"]?.origin == origin(git, by: claude), "the exec target is launched by the caller")
}

// MARK: - Rename and rule hits

@Test func renameRecordsBothPathsAndOneHit() throws {
    let policy = try filePolicy(target: claude.path, rules: [rule(["/Users/alice/**"], ops: ["rename"])])
    let rig = Rig(policies: [policy])
    rig.handle(event(100, parent: 1, claude, .rename, ["/Users/alice/a", "/Users/alice/b"]))
    let result = rig.pipeline.flush()
    let byPath = Dictionary(uniqueKeysWithValues: result.rows.map { ($0.key.path, $0.stats) })
    #expect(Set(byPath.keys) == ["/Users/alice/a", "/Users/alice/b"])
    #expect(result.rows.allSatisfy { $0.key.op == .rename && $0.stats.count == 1 })
    #expect(byPath.values.map(\.wouldBlock).reduce(0, +) == 1, "a rename adds one would-block, however many sides match")
    #expect(result.auditCounts == [AuditCount(rule: ref(), count: 1)], "a rule matching both sides counts once")
}

@Test func renameHitMarksSourceRowWhenSourceMatched() throws {
    let policy = try filePolicy(target: claude.path, rules: [rule(["/Users/alice/secret/**"], ops: ["rename"])])
    let rig = Rig(policies: [policy])
    rig.handle(
        event(100, parent: 1, claude, .rename, ["/Users/alice/secret/a", "/Users/alice/secret/b"]),
        event(101, parent: 1, claude, .rename, ["/Users/alice/secret/c", "/tmp/c"]),
        event(102, parent: 1, claude, .rename, ["/tmp/d", "/Users/alice/secret/d"]),
        event(103, parent: 1, claude, .rename, ["/tmp/e", "/tmp/f"]))
    let wouldBlock = Dictionary(uniqueKeysWithValues: rig.pipeline.flush().rows.map { ($0.key.path, $0.stats.wouldBlock) })
    #expect(wouldBlock == [
        "/Users/alice/secret/a": 1, "/Users/alice/secret/b": 0,
        "/Users/alice/secret/c": 1, "/tmp/c": 0,
        "/tmp/d": 0, "/Users/alice/secret/d": 1,
        "/tmp/e": 0, "/tmp/f": 0,
    ])
}

@Test func renameMatchedByDifferentRulesOnEachSideCountsEachRuleOnceAndOneWouldBlock() throws {
    let policy = try filePolicy(target: claude.path, rules: [
        rule(["/Users/alice/a/**"], id: "src", ops: ["rename"]),
        rule(["/Users/alice/b/**"], id: "dst", ops: ["rename"]),
    ])
    let rig = Rig(policies: [policy])
    rig.handle(event(100, parent: 1, claude, .rename, ["/Users/alice/a/x", "/Users/alice/b/x"]))
    let result = rig.pipeline.flush()
    #expect(Dictionary(uniqueKeysWithValues: result.auditCounts.map { ($0.rule.ruleID, $0.count) }) == ["src": 1, "dst": 1])
    #expect(Dictionary(uniqueKeysWithValues: result.rows.map { ($0.key.path, $0.stats.wouldBlock) })
        == ["/Users/alice/a/x": 1, "/Users/alice/b/x": 0])
}

@Test func oneWouldBlockPerEventWhenSeveralRulesMatch() throws {
    let policy = try filePolicy(target: claude.path, rules: [
        rule(["/Users/alice/**"], id: "a"), rule(["/Users/alice/secret/**"], id: "b"),
    ])
    let rig = Rig(policies: [policy])
    rig.handle(
        event(100, parent: 1, claude, ["/Users/alice/secret/x"]), event(100, parent: 1, claude, ["/Users/alice/other"]))
    let result = rig.pipeline.flush()
    #expect(Dictionary(uniqueKeysWithValues: result.rows.map { ($0.key.path, $0.stats.wouldBlock) })
        == ["/Users/alice/secret/x": 1, "/Users/alice/other": 1])
    #expect(Dictionary(uniqueKeysWithValues: result.auditCounts.map { ($0.rule.ruleID, $0.count) }) == ["a": 2, "b": 1])
}

@Test func snapshotReplacesRules() throws {
    let first = try filePolicy(n: 1, name: "First", target: claude.path, rules: [rule(["/a/**"])])
    let second = try filePolicy(n: 2, name: "Second", target: claude.path, rules: [rule(["/b/**"])])
    let rig = Rig(policies: [first])
    rig.handle(event(100, parent: 1, claude, ["/a/x"]), event(100, parent: 1, claude, ["/b/x"]))
    #expect(rig.pipeline.flush().auditCounts == [AuditCount(rule: ref(1, "First"), count: 1)])

    rig.pipeline.apply(PolicySnapshot(revision: 2, policies: [second]))
    rig.handle(event(100, parent: 1, claude, ["/a/x"]), event(100, parent: 1, claude, ["/b/x"]))
    let result = rig.pipeline.flush()
    #expect(result.auditCounts == [AuditCount(rule: ref(2, "Second"), count: 1)])
    #expect(Dictionary(uniqueKeysWithValues: result.rows.map { ($0.key.path, $0.stats.wouldBlock) }) == ["/a/x": 0, "/b/x": 1])

    rig.pipeline.apply(PolicySnapshot(revision: 3, policies: []))
    rig.handle(event(100, parent: 1, claude, ["/b/x"]))
    #expect(rig.pipeline.flush().auditCounts.isEmpty)
}

@Test func applyKeepsAuditCountsAlreadyCollected() throws {
    let first = try filePolicy(n: 1, name: "First", target: claude.path, rules: [rule(["/a/**"])])
    let rig = Rig(policies: [first])
    rig.handle(event(100, parent: 1, claude, ["/a/x"]))
    rig.pipeline.apply(PolicySnapshot(revision: 2, policies: []))
    let result = rig.pipeline.flush()
    #expect(result.auditCounts == [AuditCount(rule: ref(1, "First"), count: 1)])
    #expect(result.rows.map(\.stats.wouldBlock) == [1], "the pending row keeps the would-block it earned under the old rules")
}

@Test func flushReturnsAuditCountsPerRule() throws {
    let policy = try filePolicy(target: claude.path, rules: [
        rule(["/Users/alice/a/**"], id: "a"), rule(["/Users/alice/**"], id: "b", except: ["/Users/alice/a/**"]),
        rule(["/Users/alice/a/**", "/Users/alice/c/**"], id: "c"),
    ])
    let rig = Rig(policies: [policy])
    rig.handle(
        event(100, parent: 1, claude, ["/Users/alice/a/1"]),  // a, c
        event(100, parent: 1, claude, ["/Users/alice/a/2"]),  // a, c
        event(100, parent: 1, claude, ["/Users/alice/c/1"]),  // b, c
        event(100, parent: 1, claude, ["/tmp/none"]))
    let first = rig.pipeline.flush()
    #expect(Dictionary(uniqueKeysWithValues: first.auditCounts.map { ($0.rule, $0.count) }) == [
        ref(1, "Files", "a"): 2, ref(1, "Files", "b"): 1, ref(1, "Files", "c"): 3,
    ])
    #expect(first.rows.count == 4)
    let second = rig.pipeline.flush()
    #expect(second.rows.isEmpty && second.auditCounts.isEmpty, "flush drains both")
}

@Test func homeDirectoryComesFromTheProcessUID() throws {
    let policy = try filePolicy(target: claude.path, rules: [rule(["~/secret/**"])])
    let rig = Rig(policies: [policy], homes: [501: "/Users/alice", 502: "/Users/bob"])
    let alice = claude, bob = program("claude", uid: 502), nobody = program("claude", uid: 503)
    rig.handle(
        event(100, parent: 1, alice, ["/Users/alice/secret/a"]),
        event(101, parent: 1, alice, ["/Users/bob/secret/a"]),
        event(102, parent: 1, bob, ["/Users/bob/secret/a"]),
        event(103, parent: 1, bob, ["/Users/alice/secret/a"]),
        event(104, parent: 1, nobody, ["/Users/alice/secret/a"]))
    let result = rig.pipeline.flush()
    let hits = result.rows.filter { $0.stats.wouldBlock == 1 }.map { "\($0.key.origin.process.uid):\($0.key.path)" }
    #expect(Set(hits) == ["501:/Users/alice/secret/a", "502:/Users/bob/secret/a"])
    #expect(result.rows.count == 5)
    #expect(result.auditCounts == [AuditCount(rule: ref(), count: 2)], "no home: a ~ pattern never matches")
}

// MARK: - Aggregation

@Test func rowsAreStampedWithNowAndMergeAcrossBatches() {
    let rig = Rig()
    rig.handle(event(100, parent: 1, claude, ["/tmp/a"]), at: ts(1_000))
    rig.handle(
        event(100, parent: 1, claude, ["/tmp/a"]), event(100, parent: 1, claude, .write, ["/tmp/a"]), at: ts(1_005))
    let result = Dictionary(uniqueKeysWithValues: rig.pipeline.flush().rows.map { ($0.key.op, $0.stats) })
    #expect(result == [
        .read: FileStats(count: 2, wouldBlock: 0, firstSeen: ts(1_000), lastSeen: ts(1_005)),
        .write: FileStats(count: 1, wouldBlock: 0, firstSeen: ts(1_005), lastSeen: ts(1_005)),
    ])
}

@Test func emptyBatchAndEmptyPathsLeaveNothing() {
    let rig = Rig()
    rig.pipeline.handle([], now: now)
    rig.handle(event(100, parent: 1, claude, []))
    let result = rig.pipeline.flush()
    #expect(result.rows.isEmpty && result.auditCounts.isEmpty)
}

@Test func pathsBeyondThePerOriginCapFoldAndKeepTheirWouldBlock() throws {
    let policy = try filePolicy(target: claude.path, rules: [rule(["/Users/alice/**"], ops: ["read", "write"])])
    let rig = Rig(policies: [policy])
    var events = (0..<205).map { event(100, parent: 1, claude, ["/Users/alice/f\($0)"]) }
    events += (0..<3).map { event(100, parent: 1, claude, .write, ["/Users/alice/w\($0)"]) }
    events.append(event(101, parent: 1, codex, ["/Users/alice/other"]))
    rig.pipeline.handle(events, now: now)
    let result = rig.pipeline.flush()
    let mine = result.rows.filter { $0.key.origin.process == claude }
    let named = mine.filter { $0.key.path != "(other)" }
    #expect(named.count == 200)
    #expect(Set(named.map(\.key.path)) == Set((0..<200).map { "/Users/alice/f\($0)" }), "the first 200 paths keep their rows")
    #expect(named.allSatisfy { $0.key.op == .read && $0.stats == FileStats(count: 1, wouldBlock: 1, firstSeen: now, lastSeen: now) })
    let folded = Dictionary(
        uniqueKeysWithValues: mine.filter { $0.key.path == "(other)" }.map { ($0.key.op, $0.stats) })
    #expect(folded == [
        .read: FileStats(count: 5, wouldBlock: 5, firstSeen: now, lastSeen: now),
        .write: FileStats(count: 3, wouldBlock: 3, firstSeen: now, lastSeen: now),
    ], "folded rows keep their op, count, would-block and first/last seen")
    #expect(result.rows.filter { $0.key.origin.process == codex }.map(\.key.path) == ["/Users/alice/other"], "the cap is per origin")
    #expect(result.auditCounts == [AuditCount(rule: ref(), count: 208)], "rules ran before folding")
}

@Test func foldedRowsKeepWouldBlockWhenOnlyTheOverflowMatches() throws {
    let policy = try filePolicy(target: claude.path, rules: [rule(["/Users/alice/secret/**"])])
    let rig = Rig(policies: [policy])
    var events = (0..<200).map { event(100, parent: 1, claude, ["/tmp/n\($0)"]) }
    events += (0..<4).map { event(100, parent: 1, claude, ["/Users/alice/secret/\($0)"]) }
    rig.pipeline.handle(events, now: now)
    let folded = rig.pipeline.flush().rows.filter { $0.key.path == "(other)" }
    #expect(folded.count == 1)
    #expect(folded.first?.stats.count == 4)
    #expect(folded.first?.stats.wouldBlock == 4)
}

// MARK: - Sensitive counts

private func sensitiveByPath(_ rows: [FileRow]) -> [String: UInt64] {
    Dictionary(rows.map { ($0.key.path, $0.stats.sensitive) }, uniquingKeysWith: +)
}

@Test func sensitiveCountedPerPathRow() {
    let rig = Rig()
    rig.handle(
        event(100, parent: 1, claude, .read, ["/Users/alice/.ssh/id_ed25519"]),
        event(100, parent: 1, claude, .read, ["/Users/alice/.ssh/id_ed25519"]),
        event(100, parent: 1, claude, .write, ["/Users/alice/.ssh/id_ed25519"]),
        event(100, parent: 1, claude, .read, ["/Users/alice/.zshrc"]),
        event(100, parent: 1, claude, .write, ["/Users/alice/.zshrc"]),
        event(100, parent: 1, claude, .write, ["/Users/alice/.zshrc"]),
        event(100, parent: 1, claude, .read, ["/Users/alice/notes.txt"]),
        event(100, parent: 1, claude, .read, ["/work/app/.env"]))
    let result = rig.pipeline.flush().rows
    let byRow = Dictionary(uniqueKeysWithValues: result.map { ("\($0.key.op.rawValue) \($0.key.path)", $0.stats) })
    #expect(byRow["read /Users/alice/.ssh/id_ed25519"]?.count == 2)
    #expect(byRow["read /Users/alice/.ssh/id_ed25519"]?.sensitive == 2, "a secret counts reads")
    #expect(byRow["write /Users/alice/.ssh/id_ed25519"]?.sensitive == 1)
    #expect(byRow["read /Users/alice/.zshrc"]?.count == 1)
    #expect(byRow["read /Users/alice/.zshrc"]?.sensitive == 0, "reading a startup file is routine")
    #expect(byRow["write /Users/alice/.zshrc"]?.count == 2)
    #expect(byRow["write /Users/alice/.zshrc"]?.sensitive == 2)
    #expect(byRow["read /Users/alice/notes.txt"]?.sensitive == 0)
    #expect(byRow["read /work/app/.env"]?.sensitive == 1)
}

@Test func renameCountsEachSensitiveSide() {
    let rig = Rig()
    rig.handle(
        event(100, parent: 1, claude, .rename, ["/Users/alice/.ssh/a", "/Users/alice/.ssh/b"]),
        event(101, parent: 1, claude, .rename, ["/Users/alice/.ssh/c", "/tmp/c"]),
        event(102, parent: 1, claude, .rename, ["/tmp/d", "/Users/alice/.zshrc"]),
        event(103, parent: 1, claude, .rename, ["/tmp/e", "/tmp/f"]))
    let result = rig.pipeline.flush().rows
    #expect(result.allSatisfy { $0.stats.count == 1 })
    #expect(sensitiveByPath(result) == [
        "/Users/alice/.ssh/a": 1, "/Users/alice/.ssh/b": 1,
        "/Users/alice/.ssh/c": 1, "/tmp/c": 0,
        "/tmp/d": 0, "/Users/alice/.zshrc": 1,
        "/tmp/e": 0, "/tmp/f": 0,
    ], "each side is classified on its own, unlike would-block, which marks one row per event")
}

@Test func renameOfOneSensitivePathTwiceCountsOnEachEventSide() {
    let rig = Rig()
    rig.handle(event(100, parent: 1, claude, .rename, ["/Users/alice/.ssh/a", "/Users/alice/.ssh/a"]))
    let row = rig.pipeline.flush().rows
    #expect(row.count == 1)
    #expect(row.first?.stats.count == 2)
    #expect(row.first?.stats.sensitive == 2, "sensitive follows count, as each path row counts once")
}

@Test func sensitiveDoesNotChangeRowsOrHits() throws {
    let policies = [
        try filePolicy(n: 1, name: "Files", target: claude.path, rules: [
            rule(["/Users/alice/.ssh/**", "/Users/alice/notes/**"], id: "r1", ops: ["read", "write", "rename"]),
            rule(["/Users/alice/.zshrc"], id: "r2", ops: ["write"]),
        ])
    ]
    var events: [FileEvent] = []
    for index in 0..<230 { events.append(event(100, parent: 1, claude, ["/Users/alice/.ssh/k\(index)"])) }
    events += [
        event(100, parent: 1, claude, .write, ["/Users/alice/.zshrc"]),
        event(100, parent: 1, claude, .read, ["/Users/alice/.zshrc"]),
        event(100, parent: 1, claude, .rename, ["/Users/alice/.ssh/x", "/Users/alice/notes/x"]),
        event(100, parent: 1, claude, .rename, ["/Users/alice/notes/y", "/Users/alice/.ssh/y"]),
        event(101, parent: 1, codex, .read, ["/Users/alice/.aws/credentials"]),
        event(101, parent: 1, codex, .read, ["/tmp/plain"]),
        event(102, parent: 1, rm, .delete, ["/work/.env"]),
    ]
    func run(_ sensitive: SensitivePaths) -> (rows: [FileKey: FileStats], audits: [RuleRef: UInt64]) {
        let rig = Rig(policies: policies, sensitive: sensitive)
        rig.pipeline.handle(events, now: now)
        let result = rig.pipeline.flush()
        return (
            Dictionary(uniqueKeysWithValues: result.rows.map { ($0.key, $0.stats) }),
            Dictionary(uniqueKeysWithValues: result.auditCounts.map { ($0.rule, $0.count) }))
    }
    let with = run(.builtIn)
    let without = run(SensitivePaths(entries: []))
    #expect(with.rows.values.map(\.sensitive).reduce(0, +) > 0, "the scenario must contain sensitive events")
    #expect(without.rows.values.allSatisfy { $0.sensitive == 0 })
    #expect(Set(with.rows.keys) == Set(without.rows.keys), "same rows, including the folded ones")
    for (key, stats) in with.rows {
        var plain = stats
        plain.sensitive = 0
        #expect(plain == without.rows[key], "\(key.path) \(key.op): count, would-block and times are the same")
    }
    #expect(with.audits == without.audits, "same rule hits")
    #expect(!with.audits.isEmpty)
}

@Test func foldedRowsKeepSensitiveCount() {
    let rig = Rig()
    var events = (0..<200).map { event(100, parent: 1, claude, ["/tmp/n\($0)"]) }
    events += (0..<4).map { event(100, parent: 1, claude, ["/Users/alice/.ssh/k\($0)"]) }
    events += [event(100, parent: 1, claude, ["/tmp/late"])]
    rig.pipeline.handle(events, now: now)
    let folded = rig.pipeline.flush().rows.filter { $0.key.path == "(other)" }
    #expect(folded.count == 1)
    #expect(folded.first?.stats.count == 5)
    #expect(folded.first?.stats.sensitive == 4, "the overflow rows lose their paths but not their sensitive count")
}

@Test func mutedNeverSensitive() {
    let mute = MuteList(signingIDs: ["test.noisy"], paths: ["/Users/alice/.ssh/**"].compactMap(PathGlob.init))
    let noisy = program("noisy", platform: true)
    let rig = Rig(mute: mute)
    rig.handle(
        event(100, parent: 1, claude, .read, ["/Users/alice/.ssh/id"]),
        event(101, parent: 1, claude, .rename, ["/Users/alice/.ssh/a", "/Users/alice/.ssh/b"]),
        event(102, parent: 1, noisy, .read, ["/work/.env"]))
    #expect(rig.pipeline.flush().rows.isEmpty, "muted events leave no row and so no sensitive count")

    rig.handle(
        event(103, parent: 1, claude, .rename, ["/Users/alice/.ssh/a", "/tmp/a"]),
        event(104, parent: 1, claude, .read, ["/work/.env"]))
    #expect(sensitiveByPath(rig.pipeline.flush().rows) == ["/Users/alice/.ssh/a": 1, "/tmp/a": 0, "/work/.env": 1],
            "a rename muted on one side only is recorded and classified")
}

@Test func ownDaemonEventsNeverSensitive() {
    let daemon = program("daemon")
    let rig = Rig()
    rig.handle(event(ownPID, parent: 1, daemon, .read, ["/Users/alice/.ssh/id"]))
    #expect(rig.pipeline.flush().rows.isEmpty)
}

@Test func sensitiveUsesTheProcessUsersHome() {
    let bob = program("claude", uid: 502), nobody = program("claude", uid: 503)
    let rig = Rig(homes: [501: "/Users/alice", 502: "/Users/bob"])
    rig.handle(
        event(100, parent: 1, claude, ["/Users/alice/.ssh/id"]),
        event(101, parent: 1, claude, ["/Users/bob/.ssh/id"]),
        event(102, parent: 1, bob, ["/Users/bob/.ssh/id"]),
        event(103, parent: 1, bob, ["/Users/alice/.ssh/id"]),
        event(104, parent: 1, nobody, ["/Users/carol/.ssh/id"]),
        event(105, parent: 1, nobody, ["/work/.env"]))
    let hits = rig.pipeline.flush().rows.filter { $0.stats.sensitive > 0 }.map { "\($0.key.origin.process.uid):\($0.key.path)" }
    #expect(Set(hits) == ["501:/Users/alice/.ssh/id", "502:/Users/bob/.ssh/id", "503:/work/.env"])
}

@Test func ownerOfALocationIsNotSensitiveInThePipeline() {
    let safariApp = ProcessIdentity(
        signingID: "com.apple.Safari", teamID: nil, cdhash: nil, isPlatform: true, path: "/Applications/Safari.app", uid: 0)
    let webContent = program("webcontent", path: "/Applications/Safari.app/Contents/XPCServices/WebContent")
    let rig = Rig(apps: ["/Applications/Safari.app": safariApp])
    rig.handle(
        event(100, parent: 1, webContent, ["/Users/alice/Library/Safari/History.db"]),
        event(101, parent: 1, claude, ["/Users/alice/Library/Safari/History.db"]))
    let byProcess = Dictionary(uniqueKeysWithValues: rig.pipeline.flush().rows.map { ($0.key.origin.process.signingID, $0.stats.sensitive) })
    #expect(byProcess == ["test.webcontent": 0, "test.claude": 1], "a helper inside the owning app counts as the owner")
}

@Test func sensitiveSurvivesMergeAcrossBatches() {
    let rig = Rig()
    rig.handle(event(100, parent: 1, claude, ["/Users/alice/.ssh/id"]), at: ts(1_000))
    rig.handle(event(100, parent: 1, claude, ["/Users/alice/.ssh/id"]), at: ts(1_005))
    #expect(rig.pipeline.flush().rows.map(\.stats) == [
        FileStats(count: 2, wouldBlock: 0, sensitive: 2, firstSeen: ts(1_000), lastSeen: ts(1_005))
    ])
}

// MARK: - User mute entries

private let claudeAppEntry = MuteEntry.app(.signed(signingID: "test.claude", teamID: "TEAM123456"), name: "Claude")

@Test func muteSwapAppliesToLaterEvents() throws {
    let policy = try filePolicy(target: claude.path, rules: [rule(["/Users/alice/Library/**"])])
    let rig = Rig(policies: [policy])
    let path = "/Users/alice/Library/a"
    rig.handle(event(100, parent: 1, claude, [path]))

    rig.pipeline.apply(mute: MuteList().adding([.path("/Users/alice/Library/**")]))
    rig.handle(event(101, parent: 1, claude, [path]), event(102, parent: 1, codex, [path]))
    let muted = rig.pipeline.flush()
    #expect(muted.rows.map(\.key.path) == [path], "only the row recorded before the swap remains")
    #expect(muted.rows.first?.stats.count == 1, "later events are not merged into it")
    #expect(muted.auditCounts == [AuditCount(rule: ref(), count: 1)], "later events do not count toward the rule")

    rig.pipeline.apply(mute: MuteList())
    rig.handle(event(103, parent: 1, claude, [path]))
    let unmuted = rig.pipeline.flush()
    #expect(unmuted.rows.first?.stats.count == 1 && unmuted.auditCounts == [AuditCount(rule: ref(), count: 1)])
}

@Test func muteSwapReplacesTheWholeList() {
    let rig = Rig(mute: MuteList.builtIn)
    let mds = program("mds", platform: true)
    let spotlight = ProcessIdentity(
        signingID: "com.apple.mds", teamID: nil, cdhash: nil, isPlatform: true, path: "/usr/libexec/mds", uid: 501)
    rig.handle(event(100, parent: 1, spotlight, ["/tmp/a"]))
    #expect(rig.pipeline.flush().rows.isEmpty)
    rig.pipeline.apply(mute: MuteList.builtIn.adding([claudeAppEntry]))
    rig.handle(event(101, parent: 1, spotlight, ["/tmp/a"]), event(102, parent: 1, claude, ["/tmp/a"]), event(103, parent: 1, mds, ["/tmp/b"]))
    #expect(Set(rows(rig).map(\.key.path)) == ["/tmp/b"], "the built-in identity and the app entry both apply")
    rig.pipeline.apply(mute: MuteList())
    rig.handle(event(104, parent: 1, spotlight, ["/tmp/a"]))
    #expect(rows(rig).map(\.key.path) == ["/tmp/a"], "a list without the built-in entries mutes nothing")
}

@Test func appMutedBeforeRules() throws {
    let fooApp = program("foo", path: "/Applications/Foo.app", uid: 501)
    let helper = program("fooHelper", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app")
    let policy = try filePolicy(target: "/Applications/Foo.app", rules: [rule(["/Users/alice/**"])])
    let entry = MuteEntry.app(.signed(signingID: "test.foo", teamID: "TEAM123456"), name: "Foo")
    let secret = "/Users/alice/.ssh/id"
    func run(_ mute: MuteList) -> (rows: [FileRow], auditCounts: [AuditCount]) {
        let rig = Rig(policies: [policy], mute: mute, apps: ["/Applications/Foo.app": fooApp])
        rig.handle(
            event(100, parent: 1, helper, [secret]), event(101, parent: 1, fooApp, ["/Users/alice/notes"]),
            event(102, parent: 1, claude, ["/Users/alice/other"]))
        return rig.pipeline.flush()
    }

    let control = run(MuteList())
    #expect(Set(control.rows.map(\.key.path)) == [secret, "/Users/alice/notes", "/Users/alice/other"])
    #expect(control.auditCounts == [AuditCount(rule: ref(), count: 2)], "the unmuted app's helper and the app hit the rule")
    #expect(control.rows.first { $0.key.path == secret }?.stats.sensitive == 1)

    let muted = run(MuteList().adding([entry]))
    #expect(muted.rows.map(\.key.path) == ["/Users/alice/other"], "the app's helper and the app leave no rows")
    #expect(muted.auditCounts.isEmpty, "muted activity never counts toward a file rule")
    #expect(muted.rows.allSatisfy { $0.stats.sensitive == 0 })
}

@Test func appEntryDoesNotMuteAHelperWhoseAppIsUnreadable() {
    let helper = program("fooHelper", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app")
    let fooApp = program("foo", path: "/Applications/Foo.app")
    let entry = MuteEntry.app(.signed(signingID: "test.foo", teamID: "TEAM123456"), name: "Foo")
    let rig = Rig(mute: MuteList().adding([entry]), apps: [:])
    rig.handle(event(100, parent: 1, helper, ["/tmp/a"]), event(101, parent: 1, fooApp, ["/tmp/b"]))
    #expect(rows(rig).map(\.key.path) == ["/tmp/a"], "no app is found for the helper, so only the app's own process is muted")
}

@Test func tildeMuteUsesEventUsersHome() {
    let bob = program("claude", uid: 502), nobody = program("claude", uid: 503)
    let mute = MuteList().adding([.path("~/Library/**")])
    let rig = Rig(mute: mute, homes: [501: "/Users/alice", 502: "/Users/bob"])
    rig.handle(
        event(100, parent: 1, claude, ["/Users/alice/Library/a"]),
        event(101, parent: 1, claude, ["/Users/bob/Library/a"]),
        event(102, parent: 1, bob, ["/Users/bob/Library/a"]),
        event(103, parent: 1, bob, ["/Users/alice/Library/a"]),
        event(104, parent: 1, nobody, ["/Users/alice/Library/a"]),
        event(105, parent: 1, claude, .rename, ["/Users/alice/Library/a", "/Users/alice/Desktop/a"]))
    let recorded = rows(rig).map { "\($0.key.origin.process.uid):\($0.key.path)" }
    #expect(Set(recorded) == [
        "501:/Users/bob/Library/a", "502:/Users/alice/Library/a", "503:/Users/alice/Library/a",
        "501:/Users/alice/Library/a", "501:/Users/alice/Desktop/a",
    ], "each user's own ~ is muted; no home mutes nothing; a rename muted on one side only is kept")
    #expect(recorded.count == 5)
}

@Test func mutedNeverSensitiveViaAppOrTildeEntry() {
    let fooApp = program("foo", path: "/Applications/Foo.app")
    let helper = program("fooHelper", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app")
    let appEntry = MuteEntry.app(.signed(signingID: "test.foo", teamID: "TEAM123456"), name: "Foo")
    let events = [
        event(100, parent: 1, helper, .read, ["/Users/alice/.ssh/id"]),
        event(101, parent: 1, claude, .read, ["/Users/alice/.ssh/id"]),
        event(102, parent: 1, claude, .rename, ["/Users/alice/.ssh/a", "/Users/alice/.ssh/b"]),
    ]
    let control = Rig(apps: ["/Applications/Foo.app": fooApp])
    control.pipeline.handle(events, now: now)
    #expect(control.pipeline.flush().rows.filter { $0.stats.sensitive > 0 }.count == 4, "the scenario is sensitive")

    let rig = Rig(mute: MuteList().adding([appEntry, .path("~/.ssh/**")]), apps: ["/Applications/Foo.app": fooApp])
    rig.pipeline.handle(events, now: now)
    #expect(rig.pipeline.flush().rows.isEmpty, "muted by the app entry or by every path under ~")
}

// MARK: - Mute swap sequence test

@Test func randomMuteSwapSequencesMatchAModel() throws {
    let seed: UInt64 = 0x5EED_0A47
    var rng = SeededGenerator(seed: seed)
    let policy = try filePolicy(
        target: claude.path, rules: [rule(["/Users/alice/secret/**"], id: "r1", ops: ["read", "rename"])])
    let rig = Rig(policies: [policy])
    let lists: [(mute: MuteList, path: Bool, app: Bool)] = [
        (MuteList(), false, false), (MuteList().adding([.path("/tmp/**")]), true, false),
        (MuteList().adding([claudeAppEntry]), false, true),
        (MuteList().adding([.path("/tmp/**"), claudeAppEntry]), true, true),
    ]
    let processes = [claude, codex, rm]
    let paths = ["/Users/alice/secret/a", "/tmp/d", "/tmp/e", "/work/f"]
    var current = lists[0]
    var expectedRows: [FileKey: UInt64] = [:]
    var expectedHits: UInt64 = 0
    var swaps = 0

    for step in 1...300 {
        if rng.chance(15) {
            current = rng.pick(lists)
            rig.pipeline.apply(mute: current.mute)
            swaps += 1
        }
        let index = rng.int(0..<processes.count)
        let identity = processes[index]
        let isRename = rng.chance(20)
        let op: FileOp = isRename ? .rename : .read
        let eventPaths = isRename ? [rng.pick(paths), rng.pick(paths)] : [rng.pick(paths)]
        rig.pipeline.handle([event(Int32(100 + index), parent: 1, identity, op, eventPaths)], now: now)

        let muted = (current.app && identity == claude) || (current.path && eventPaths.allSatisfy { $0.hasPrefix("/tmp/") })
        if muted { continue }
        for path in eventPaths { expectedRows[FileKey(origin: origin(identity), path: path, op: op), default: 0] += 1 }
        if identity == claude, eventPaths.contains(where: { $0.hasPrefix("/Users/alice/secret/") }) { expectedHits += 1 }
        if step % 40 == 0 {
            let flushed = rig.pipeline.flush()
            for row in flushed.rows { expectedRows[row.key, default: 0] -= row.stats.count }
            expectedHits -= flushed.auditCounts.map(\.count).reduce(0, +)
        }
    }
    let rest = rig.pipeline.flush()
    for row in rest.rows { expectedRows[row.key, default: 0] -= row.stats.count }
    expectedHits -= rest.auditCounts.map(\.count).reduce(0, +)
    #expect(swaps > 10, "seed \(seed)")
    #expect(expectedRows.values.allSatisfy { $0 == 0 }, "seed \(seed): rows differ from the model: \(expectedRows.filter { $0.value != 0 })")
    #expect(expectedHits == 0, "seed \(seed): rule hits differ by \(expectedHits)")
}

// MARK: - Sequence test against a model

@Test func randomPipelineSequencesMatchAModel() throws {
    let seed: UInt64 = 0x5EED_0105
    var rng = SeededGenerator(seed: seed)
    let policy = try filePolicy(
        target: claude.path, rules: [rule(["/Users/alice/secret/**"], id: "r1", ops: ["read", "rename"])])
    let rig = Rig(policies: [policy], mute: MuteList(signingIDs: ["test.sh"]))
    let daemon = program("daemon")
    let processes: [(pid: Int32, identity: ProcessIdentity)] = [
        (100, claude), (101, codex), (102, rm), (103, shell), (ownPID, daemon),
    ]
    let paths = ["/Users/alice/secret/a", "/Users/alice/secret/b", "/Users/alice/c", "/tmp/d", "/tmp/e"]
    let ops: [FileOp] = [.read, .write, .create, .delete]

    struct Model { var count: UInt64 = 0, wouldBlock: UInt64 = 0 }
    var model: [FileKey: Model] = [:]
    var audit: UInt64 = 0
    var batch: [FileEvent] = []

    for step in 1...300 {
        let (pid, identity) = rng.pick(processes)
        let isRename = rng.chance(15)
        let op: FileOp = isRename ? .rename : rng.pick(ops)
        let eventPaths = isRename ? [rng.pick(paths), rng.pick(paths)] : [rng.pick(paths)]
        batch.append(event(pid, parent: 1, identity, op, eventPaths))

        // A process that is dropped or muted leaves no trace.
        guard pid != ownPID, identity != shell else { continue }
        let matches = identity == claude && (op == .read || op == .rename)
            ? eventPaths.map { $0.hasPrefix("/Users/alice/secret/") } : eventPaths.map { _ in false }
        var marked = false
        for (path, matched) in zip(eventPaths, matches) {
            let key = FileKey(origin: origin(identity), path: path, op: op)
            model[key, default: Model()].count += 1
            if matched, !marked {
                model[key, default: Model()].wouldBlock += 1
                marked = true
            }
        }
        if matches.contains(true) { audit += 1 }

        if step % 25 == 0 {
            rig.pipeline.handle(batch, now: now)
            batch = []
        }
    }
    rig.pipeline.handle(batch, now: now)
    let result = rig.pipeline.flush()
    let actual = Dictionary(uniqueKeysWithValues: result.rows.map { ($0.key, Model(count: $0.stats.count, wouldBlock: $0.stats.wouldBlock)) })
    #expect(model.count > 10 && audit > 5, "seed \(seed): the sequence must exercise rows and hits")
    #expect(actual.count == model.count, "seed \(seed): row count")
    for (key, expected) in model {
        #expect(actual[key]?.count == expected.count && actual[key]?.wouldBlock == expected.wouldBlock,
                "seed \(seed): \(key.path) \(key.op) expected \(expected) got \(String(describing: actual[key]))")
    }
    #expect(result.auditCounts.map(\.count).reduce(0, +) == audit, "seed \(seed): audit total")
}
