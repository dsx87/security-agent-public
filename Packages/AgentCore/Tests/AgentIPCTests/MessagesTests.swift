import Foundation
import AgentIPC
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing

// MARK: - PolicySnapshot

@Test func policySnapshotRoundTripsWithARealPolicy() throws {
    let policy = try makePolicy()
    let snapshot = PolicySnapshot(revision: 12, policies: [policy])
    let back = try #require(roundTrip(snapshot))
    #expect(back == snapshot)
    #expect(back.policies.first == policy)
    #expect(back.policies.first?.target.match.count == 3)
    #expect(back.policies.first?.networkRules.count == 1)
    #expect(back.policies.first?.fileRules.count == 1)
}

@Test func policySnapshotKeepsPolicyOrderAndAllPolicies() throws {
    let a = try makePolicy(id: "00000000-0000-4000-8000-00000000000a", name: "A", revision: 1)
    let b = try makePolicy(id: "00000000-0000-4000-8000-00000000000b", name: "B", revision: 2)
    let c = try makePolicy(id: "00000000-0000-4000-8000-00000000000c", name: "C", revision: 3)
    let back = try #require(roundTrip(PolicySnapshot(revision: 3, policies: [c, a, b])))
    #expect(back.policies.map(\.name) == ["C", "A", "B"])
    #expect(back.policies == [c, a, b])
}

@Test func emptyPolicySnapshotRoundTrips() throws {
    let back = try #require(roundTrip(PolicySnapshot(revision: 0, policies: [])))
    #expect(back == PolicySnapshot(revision: 0, policies: []))
    #expect(back.policies.isEmpty)
    #expect(back.revision == 0)
}

@Test func policySnapshotRevisionZeroAndMaxAreDistinct() throws {
    #expect(PolicySnapshot(revision: 0, policies: []) != PolicySnapshot(revision: .max, policies: []))
    #expect(try #require(roundTrip(PolicySnapshot(revision: .max, policies: []))).revision == .max)
}

@Test func policySnapshotEqualityComparesRevisionAndPolicies() throws {
    let p = try makePolicy()
    #expect(PolicySnapshot(revision: 1, policies: [p]) == PolicySnapshot(revision: 1, policies: [p]))
    #expect(PolicySnapshot(revision: 1, policies: [p]) != PolicySnapshot(revision: 2, policies: [p]))
    #expect(PolicySnapshot(revision: 1, policies: [p]) != PolicySnapshot(revision: 1, policies: []))
    #expect(PolicySnapshot(revision: 1, policies: [p]) != PolicySnapshot(revision: 1, policies: [p, p]))
}

@Test func policySnapshotWithUnicodePolicyNameRoundTrips() throws {
    let p = try makePolicy(name: "Политика 日本語 😀 \"quoted\"")
    let back = try #require(roundTrip(PolicySnapshot(revision: 1, policies: [p])))
    #expect(back.policies.first?.name == "Политика 日本語 😀 \"quoted\"")
}

@Test func policySnapshotAsAResponseRoundTrips() throws {
    let snapshot = PolicySnapshot(revision: 5, policies: [try makePolicy()])
    let back = try #require(decoded(XPCResponse<PolicySnapshot>.self, XPCCodec.encode(XPCResponse.ok(snapshot))))
    #expect(okValue(back) == snapshot)
}

@Test func policySnapshotWithAnInvalidPolicyShapeThrowsInvalidInput() {
    #expect(decodeFailure(PolicySnapshot.self, json(#"{"revision":1,"policies":[{"id":"x"}]}"#))?.code == .invalidInput)
    #expect(decodeFailure(PolicySnapshot.self, json(#"{"revision":1,"policies":{}}"#))?.code == .invalidInput)
}

// MARK: - FlowDelta arrays and LiveUpdate

@Test func flowDeltaArrayRoundTripsWithAllFields() throws {
    var curl = processIdentity("curl")
    curl.isPlatform = true
    curl.teamID = nil
    curl.cdhash = nil
    let deltas = [
        FlowDelta(
            key: flowKey("a.example.com", port: 443, transport: .tcp, direction: .outbound, process: curl, app: processIdentity("Safari")),
            stats: flowStats(out: 1, in: 2, allowed: 3, blocked: 4, wouldBlock: 5, first: ts(100.25), last: ts(200.75))),
        FlowDelta(
            key: flowKey("10.0.0.1", port: 53, transport: .udp, direction: .inbound),
            stats: flowStats(out: .max, in: 0, allowed: 0, blocked: .max, wouldBlock: 1)),
    ]
    expectSame(try #require(roundTrip(deltas)), deltas)
}

@Test func emptyFlowDeltaArrayRoundTrips() throws {
    #expect(try #require(roundTrip([FlowDelta]())).isEmpty)
}

@Test func singleFlowDeltaRoundTrips() throws {
    let deltas = [FlowDelta(key: flowKey("only.example"), stats: flowStats(out: 9))]
    expectSame(try #require(roundTrip(deltas)), deltas)
}

@Test func flowDeltaArrayKeepsDuplicateKeysAndOrder() throws {
    let k = flowKey("dup.example")
    let deltas = [
        FlowDelta(key: k, stats: flowStats(out: 3)), FlowDelta(key: flowKey("other.example"), stats: flowStats(out: 2)),
        FlowDelta(key: k, stats: flowStats(out: 1)),
    ]
    let back = try #require(roundTrip(deltas))
    expectSame(back, deltas)
    #expect(back.map(\.stats.bytesOut) == [3, 2, 1])
}

@Test func flowDeltaKeepsFoldedOtherEndpointAndNilAppAndUnknownProcess() throws {
    let unknown = FlowKey(
        origin: FlowOrigin(process: .unknown(uid: 0), app: nil), endpoint: "(other)", port: 0, transport: .tcp,
        direction: .outbound)
    let back = try #require(roundTrip([FlowDelta(key: unknown, stats: flowStats())]))
    #expect(back.first?.key == unknown)
    #expect(back.first?.key.origin.app == nil)
    #expect(back.first?.key.origin.process.signingID == nil)
    #expect(back.first?.key.origin.process.uid == 0)
}

@Test func processIdentityExtremesSurviveARoundTrip() throws {
    var p = ProcessIdentity.unknown(uid: UInt32.max)
    p.path = "/Applications/Ünï 日本語.app/Contents/MacOS/x y"
    p.signingID = ""
    let k = flowKey("h", process: p, app: .unknown(uid: 0))
    let back = try #require(roundTrip([FlowDelta(key: k, stats: flowStats())]))
    #expect(back.first?.key == k)
    #expect(back.first?.key.origin.process.uid == UInt32.max)
    #expect(back.first?.key.origin.process.signingID == "")
}

@Test func liveRowEqualityComparesKeyAndStats() {
    let k = flowKey("a")
    #expect(LiveRow(key: k, stats: flowStats(out: 1)) == LiveRow(key: k, stats: flowStats(out: 1)))
    #expect(LiveRow(key: k, stats: flowStats(out: 1)) != LiveRow(key: k, stats: flowStats(out: 2)))
    #expect(LiveRow(key: k, stats: flowStats(out: 1)) != LiveRow(key: flowKey("b"), stats: flowStats(out: 1)))
}

@Test func liveUpdateRoundTripsRowsAndFullSnapshotFlag() throws {
    let rows = [
        LiveRow(key: flowKey("a.example"), stats: flowStats(out: 10, in: 20, allowed: 1, first: ts(1.5), last: ts(2.5))),
        LiveRow(key: flowKey("b.example", port: 80, transport: .udp, direction: .inbound), stats: flowStats(wouldBlock: 2)),
    ]
    for full in [true, false] {
        let back = try #require(roundTrip(LiveUpdate(rows: rows, isFullSnapshot: full)))
        #expect(back.rows == rows)
        #expect(back.isFullSnapshot == full)
    }
}

@Test func emptyLiveUpdateRoundTripsWithBothFlagValues() throws {
    for full in [true, false] {
        let back = try #require(roundTrip(LiveUpdate(rows: [], isFullSnapshot: full)))
        #expect(back.rows.isEmpty)
        #expect(back.isFullSnapshot == full)
    }
}

// MARK: - File rows and LiveUpdate.files

private let allFileOps: [FileOp] = [.read, .write, .create, .delete, .rename, .exec]

private func fileRow(
    _ path: String, op: FileOp = .write, process: ProcessIdentity = processIdentity("cat"),
    app: ProcessIdentity? = nil, launchedBy: ProcessIdentity? = nil, count: UInt64 = 1, wouldBlock: UInt64 = 0,
    first: Date = ts(0), last: Date = ts(0)
) -> FileRow {
    FileRow(
        key: FileKey(origin: FlowOrigin(process: process, app: app, launchedBy: launchedBy), path: path, op: op),
        stats: FileStats(count: count, wouldBlock: wouldBlock, firstSeen: first, lastSeen: last))
}

@Test func fileRowRoundTrip() throws {
    let launcher = processIdentity("claude")
    let rows = [
        fileRow(
            "/Users/a/.ssh/id_ed25519", op: .read, app: processIdentity("Terminal"), launchedBy: launcher, count: 7,
            wouldBlock: 3, first: ts(100.25), last: ts(200.75)),
        fileRow("/tmp/x", op: .write, app: nil, launchedBy: nil, count: 1),
    ]
    let back = try #require(roundTrip(rows))
    #expect(back == rows)
    #expect(back[0].key.origin.launchedBy == launcher)
    #expect(back[1].key.origin.launchedBy == nil)
    #expect(back[0].key.origin.app == processIdentity("Terminal"))
    #expect(back[0].stats.count == 7 && back[0].stats.wouldBlock == 3)
    #expect(back[0].stats.firstSeen == ts(100.25) && back[0].stats.lastSeen == ts(200.75))
}

@Test(arguments: [
    FileOp.read, .write, .create, .delete, .rename, .exec,
])
func fileRowRoundTripsEveryOp(op: FileOp) throws {
    for launchedBy in [nil, processIdentity("node")] as [ProcessIdentity?] {
        let row = fileRow("/p/\(op.rawValue)", op: op, launchedBy: launchedBy)
        let back = try #require(roundTrip(row))
        #expect(back == row, "\(op) launchedBy \(launchedBy?.signingID ?? "nil")")
        #expect(back.key.op == op)
    }
}

@Test func fileOpNamesAreTheWireNames() {
    #expect(allFileOps.map(\.rawValue) == ["read", "write", "create", "delete", "rename", "exec"])
}

@Test func fileRowKeepsTheFoldedPathUnicodePathsAndExtremeCounters() throws {
    let rows = [
        fileRow("(other)", op: .rename, count: .max, wouldBlock: .max, first: ts(1.5), last: ts(2.5)),
        fileRow("/Users/ünï/日本語 \"q\"/\u{1F600}.txt", op: .create, count: 0),
        fileRow("", op: .delete),
    ]
    let back = try #require(roundTrip(rows))
    #expect(back == rows)
    #expect(back[0].key.isFolded)
    #expect(back[0].stats.count == .max && back[0].stats.wouldBlock == .max)
    #expect(!back[1].key.isFolded)
}

@Test func fileRowsWithAndWithoutLaunchedByAreDistinctKeysAfterARoundTrip() throws {
    let plain = fileRow("/p", launchedBy: nil)
    let launched = fileRow("/p", launchedBy: processIdentity("claude"))
    #expect(plain != launched)
    let back = try #require(roundTrip([plain, launched]))
    #expect(back[0] != back[1])
    #expect(back[0].key != back[1].key)
}

@Test func fileRowArrayKeepsOrderAndDuplicatesAndEmpty() throws {
    let a = fileRow("/a", count: 3)
    let rows = [a, fileRow("/b"), a]
    let back = try #require(roundTrip(rows))
    #expect(back.map(\.key.path) == ["/a", "/b", "/a"])
    #expect(try #require(roundTrip([FileRow]())).isEmpty)
}

@Test func fileRowAsAResponseRoundTrips() throws {
    let rows = [fileRow("/p", launchedBy: processIdentity("claude"))]
    let back = try #require(decoded(XPCResponse<[FileRow]>.self, XPCCodec.encode(XPCResponse.ok(rows))))
    #expect(okValue(back) == rows)
}

@Test func fileRowWithAnUnknownOpFailsToDecode() throws {
    let text = String(decoding: XPCCodec.encode(fileRow("/p", op: .write)), as: UTF8.self)
    let broken = text.replacingOccurrences(of: #""op":"write""#, with: #""op":"truncate""#)
    #expect(broken != text, "the op is present in the encoding")
    #expect(decodeFailure(FileRow.self, json(broken))?.code == .invalidInput)
}

@Test func flowOriginWithoutLaunchedByIsNotEncodedWithAKey() throws {
    let encoded = String(decoding: XPCCodec.encode(flowKey("a.example")), as: UTF8.self)
    #expect(!encoded.contains("launchedBy"), "network origins keep their stored form")
}

@Test func flowOriginDecodesWithoutLaunchedByAsNil() throws {
    let origin = FlowOrigin(process: processIdentity("curl"), app: nil)
    let back = try XPCCodec.decode(FlowOrigin.self, from: XPCCodec.encode(origin))
    #expect(back == origin)
    #expect(back.launchedBy == nil)
}

@Test func liveUpdateDecodesWithoutFiles() throws {
    let legacy = try XPCCodec.decode(LiveUpdate.self, from: json(#"{"rows":[],"isFullSnapshot":true}"#))
    #expect(legacy.files == nil, "an older daemon sends no files")
    #expect(legacy.rows.isEmpty)
    #expect(legacy.isFullSnapshot)
    let explicitNull = try XPCCodec.decode(LiveUpdate.self, from: json(#"{"rows":[],"isFullSnapshot":false,"files":null}"#))
    #expect(explicitNull.files == nil)
}

@Test func liveUpdateWithoutFilesKeepsItsRowsWhenDecodedFromALegacyPayload() throws {
    let rows = [LiveRow(key: flowKey("a.example"), stats: flowStats(out: 10, first: ts(1.5), last: ts(2.5)))]
    let withoutFiles = XPCCodec.encode(LiveUpdate(rows: rows, isFullSnapshot: false))
    let object = try #require(JSONSerialization.jsonObject(with: withoutFiles) as? [String: Any])
    var legacy = object
    legacy["files"] = nil
    let back = try XPCCodec.decode(LiveUpdate.self, from: try JSONSerialization.data(withJSONObject: legacy))
    #expect(back.files == nil)
    #expect(back.rows == rows)
    #expect(!back.isFullSnapshot)
}

@Test func liveUpdateRoundTripsFilesAlongsideRows() throws {
    let rows = [LiveRow(key: flowKey("a.example"), stats: flowStats(out: 10))]
    let files = [
        fileRow("/etc/hosts", op: .read, launchedBy: processIdentity("claude"), count: 4, wouldBlock: 1, first: ts(5.5), last: ts(9.25)),
        fileRow("/tmp/out", op: .exec, count: 2),
    ]
    for full in [true, false] {
        let back = try #require(roundTrip(LiveUpdate(rows: rows, isFullSnapshot: full, files: files)))
        #expect(back.files == files)
        #expect(back.rows == rows)
        #expect(back.isFullSnapshot == full)
    }
}

@Test func liveUpdateDistinguishesEmptyFilesFromAbsentFiles() throws {
    let empty = try #require(roundTrip(LiveUpdate(rows: [], isFullSnapshot: true, files: [])))
    #expect(empty.files == [], "a daemon with the source and no activity sends an empty list")
    let absent = try #require(roundTrip(LiveUpdate(rows: [], isFullSnapshot: true)))
    #expect(absent.files == nil)
}

@Test func liveUpdateFilesDefaultsToNil() {
    #expect(LiveUpdate(rows: [], isFullSnapshot: false).files == nil)
}

@Test func liveUpdateWithMalformedFilesFailsToDecode() {
    #expect(decodeFailure(LiveUpdate.self, json(#"{"rows":[],"isFullSnapshot":true,"files":"x"}"#))?.code == .invalidInput)
    #expect(decodeFailure(LiveUpdate.self, json(#"{"rows":[],"isFullSnapshot":true,"files":[{"bogus":1}]}"#))?.code == .invalidInput)
}

// MARK: - FilterHello, DaemonStatus, Empty

@Test func filterHelloRoundTripsWithAndWithoutOptionals() throws {
    let full = FilterHello(appliedRevision: 7, pid: 4242, lastStopReason: "stopped by user")
    expectSame(try #require(roundTrip(full)), full)
    let bare = FilterHello(appliedRevision: nil, pid: 1, lastStopReason: nil)
    let back = try #require(roundTrip(bare))
    expectSame(back, bare)
    #expect(back.appliedRevision == nil)
    #expect(back.lastStopReason == nil)
}

@Test func filterHelloDistinguishesNilFromZeroAppliedRevision() throws {
    let zero = try #require(roundTrip(FilterHello(appliedRevision: 0, pid: 1, lastStopReason: nil)))
    #expect(zero.appliedRevision == 0)
    let max = try #require(roundTrip(FilterHello(appliedRevision: .max, pid: 1, lastStopReason: "")))
    #expect(max.appliedRevision == .max)
    #expect(max.lastStopReason == "")
}

@Test func daemonStatusRoundTripsEveryFieldIndependently() throws {
    let base = status(version: "v", revision: 1, connected: false, applied: nil, contact: nil, stopReason: nil)
    expectSame(try #require(roundTrip(base)), base)
    let variants = [
        status(version: "other", revision: 1, connected: false, applied: nil, contact: nil, stopReason: nil),
        status(version: "v", revision: 2, connected: false, applied: nil, contact: nil, stopReason: nil),
        status(version: "v", revision: 1, connected: true, applied: nil, contact: nil, stopReason: nil),
        status(version: "v", revision: 1, connected: false, applied: 5, contact: nil, stopReason: nil),
        status(version: "v", revision: 1, connected: false, applied: nil, contact: ts(77.125), stopReason: nil),
        status(version: "v", revision: 1, connected: false, applied: nil, contact: nil, stopReason: "why"),
    ]
    for variant in variants { expectSame(try #require(roundTrip(variant)), variant) }
}

@Test func daemonStatusDecodesWithoutRetention() throws {
    let legacy = try XPCCodec.decode(
        DaemonStatus.self, from: json(#"{"version":"1.2.3","snapshotRevision":4,"extensionConnected":true}"#))
    #expect(legacy.historyRetentionHours == nil)
    #expect(legacy.version == "1.2.3" && legacy.snapshotRevision == 4 && legacy.extensionConnected)
}

@Test(arguments: [1, 6, 72])
func daemonStatusDecodesAnExplicitRetention(hours: Int) throws {
    let decoded = try XPCCodec.decode(
        DaemonStatus.self,
        from: json(#"{"version":"v","snapshotRevision":1,"extensionConnected":false,"historyRetentionHours":\#(hours)}"#))
    #expect(decoded.historyRetentionHours == hours)
}

@Test func daemonStatusRoundTripsRetentionAndItsAbsence() throws {
    var with = status()
    with.historyRetentionHours = 6
    #expect(try #require(roundTrip(with)).historyRetentionHours == 6)
    #expect(try #require(roundTrip(status())).historyRetentionHours == nil)
}

// MARK: - Activity status

@Test(arguments: [
    ActivityStatus.State.starting, .running, .degraded, .noFullDiskAccess,
])
func activityStatusRoundTripsEveryState(state: ActivityStatus.State) throws {
    let value = ActivityStatus(state: state, detail: "eslogger exited with status 1", restarts: 3, decodeFailures: 9)
    #expect(roundTrip(value) == value)
    #expect(roundTrip(ActivityStatus(state: state, detail: nil, restarts: 0, decodeFailures: 0))?.detail == nil)
}

@Test func activityStatusStateNamesAreTheWireNames() throws {
    #expect(ActivityStatus.State.starting.rawValue == "starting")
    #expect(ActivityStatus.State.running.rawValue == "running")
    #expect(ActivityStatus.State.degraded.rawValue == "degraded")
    #expect(ActivityStatus.State.noFullDiskAccess.rawValue == "noFullDiskAccess")
}

@Test func activityStatusKeepsMaxCountersAndUnicodeDetail() throws {
    let value = ActivityStatus(state: .degraded, detail: "日本語 \u{1F600}\n\"quoted\"", restarts: .max, decodeFailures: .max)
    #expect(roundTrip(value) == value)
}

@Test func activityStatusesDifferingInAnyFieldAreNotEqual() {
    let base = ActivityStatus(state: .running, detail: "d", restarts: 1, decodeFailures: 2)
    #expect(base == ActivityStatus(state: .running, detail: "d", restarts: 1, decodeFailures: 2))
    #expect(base != ActivityStatus(state: .degraded, detail: "d", restarts: 1, decodeFailures: 2))
    #expect(base != ActivityStatus(state: .running, detail: nil, restarts: 1, decodeFailures: 2))
    #expect(base != ActivityStatus(state: .running, detail: "d", restarts: 2, decodeFailures: 2))
    #expect(base != ActivityStatus(state: .running, detail: "d", restarts: 1, decodeFailures: 3))
}

@Test func unknownActivityStateFailsToDecode() {
    #expect(throws: XPCError.self) {
        try XPCCodec.decode(
            ActivityStatus.self, from: json(#"{"state":"paused","restarts":0,"decodeFailures":0}"#))
    }
}

@Test func daemonStatusDecodesWithoutActivity() throws {
    let legacy = try XPCCodec.decode(
        DaemonStatus.self,
        from: json(#"{"version":"1.2.3","snapshotRevision":4,"extensionConnected":true,"historyRetentionHours":6}"#))
    #expect(legacy.activity == nil, "a daemon without the file activity source")
    #expect(legacy.historyRetentionHours == 6 && legacy.version == "1.2.3")
}

@Test func daemonStatusRoundTripsActivityAndItsAbsence() throws {
    var with = status()
    let activity = ActivityStatus(state: .noFullDiskAccess, detail: "d", restarts: 2, decodeFailures: 5)
    with.activity = activity
    #expect(try #require(roundTrip(with)).activity == activity)
    #expect(try #require(roundTrip(status())).activity == nil)
}

@Test func daemonStatusDecodesAnExplicitActivityObject() throws {
    let decoded = try XPCCodec.decode(
        DaemonStatus.self,
        from: json(
            #"{"version":"v","snapshotRevision":1,"extensionConnected":false,"activity":{"state":"degraded","detail":"x","restarts":4,"decodeFailures":7}}"#
        ))
    #expect(decoded.activity == ActivityStatus(state: .degraded, detail: "x", restarts: 4, decodeFailures: 7))
}

@Test func emptyRoundTrips() throws {
    #expect(roundTrip(Empty()) != nil)
}

@Test(arguments: [true, false, nil] as [Bool?])
func filterHelloRoundTripsFilterRunning(running: Bool?) throws {
    let hello = FilterHello(appliedRevision: 3, pid: 77, lastStopReason: "r", filterRunning: running)
    let back = try #require(roundTrip(hello))
    #expect(back.filterRunning == running)
    #expect(back.appliedRevision == 3 && back.pid == 77 && back.lastStopReason == "r")
}

@Test func filterHelloFilterRunningDefaultsToNil() {
    #expect(FilterHello(appliedRevision: nil, pid: 1, lastStopReason: nil).filterRunning == nil)
}

@Test func filterHelloWithoutTheFilterRunningKeyDecodesAsNil() throws {
    let legacy = try XPCCodec.decode(FilterHello.self, from: json(#"{"appliedRevision":7,"pid":42,"lastStopReason":"x"}"#))
    #expect(legacy.filterRunning == nil)
    #expect(legacy.appliedRevision == 7 && legacy.pid == 42 && legacy.lastStopReason == "x")
    let bare = try XPCCodec.decode(FilterHello.self, from: json(#"{"pid":42}"#))
    #expect(bare.filterRunning == nil)
}

@Test func filterHelloDecodesAnExplicitFilterRunningKey() throws {
    let on = try XPCCodec.decode(FilterHello.self, from: json(#"{"pid":1,"filterRunning":true}"#))
    let off = try XPCCodec.decode(FilterHello.self, from: json(#"{"pid":1,"filterRunning":false}"#))
    #expect(on.filterRunning == true)
    #expect(off.filterRunning == false)
}

// MARK: - DecisionKind

@Test func decisionKindRawValuesAreTheWireNames() {
    #expect(allDecisionKinds.map(\.rawValue) == ["blocked", "askAllowed", "askBlocked", "askTimedOutAllowed", "askTimedOutBlocked"])
}

@Test func everyDecisionKindRoundTrips() throws {
    for kind in allDecisionKinds {
        #expect(try #require(roundTrip([kind])) == [kind])
    }
}

@Test func unknownOrMiscasedDecisionKindFailsToDecode() {
    for raw in ["", "allowed", "Blocked", "ASKALLOWED", "ask_allowed", "askTimedOut"] {
        #expect(decodeFailure([DecisionKind].self, json(#"["\#(raw)"]"#))?.code == .invalidInput, "raw \(raw)")
    }
    #expect(decodeFailure([DecisionKind].self, json("[1]"))?.code == .invalidInput)
    #expect(decodeFailure([DecisionKind].self, json("[null]"))?.code == .invalidInput)
}

// MARK: - RuleHits

@Test func ruleHitsRoundTripsIncludingZeroAndMaxCounters() throws {
    for (enforced, audit): (UInt64, UInt64) in [(0, 0), (1, 0), (0, 1), (1 << 53, (1 << 53) + 1), (.max, .max)] {
        let original = RuleHits(
            policyID: ruleRef(2).policyID, ruleID: "rule/Ünï 日本語 \"q\"", enforced: enforced, audit: audit,
            lastAt: ts(1_700_000_000.25))
        let back = try #require(roundTrip(original))
        #expect(back == original, "enforced \(enforced) audit \(audit)")
        #expect(back.enforced == enforced)
        #expect(back.audit == audit)
        #expect(back.lastAt == ts(1_700_000_000.25))
    }
}

@Test func ruleHitsDifferingInAnyFieldAreNotEqual() {
    let base = RuleHits(policyID: ruleRef(1).policyID, ruleID: "r1", enforced: 1, audit: 2, lastAt: ts(10))
    #expect(base == RuleHits(policyID: ruleRef(1).policyID, ruleID: "r1", enforced: 1, audit: 2, lastAt: ts(10)))
    #expect(base != RuleHits(policyID: ruleRef(2).policyID, ruleID: "r1", enforced: 1, audit: 2, lastAt: ts(10)))
    #expect(base != RuleHits(policyID: ruleRef(1).policyID, ruleID: "r2", enforced: 1, audit: 2, lastAt: ts(10)))
    #expect(base != RuleHits(policyID: ruleRef(1).policyID, ruleID: "r1", enforced: 2, audit: 2, lastAt: ts(10)))
    #expect(base != RuleHits(policyID: ruleRef(1).policyID, ruleID: "r1", enforced: 1, audit: 3, lastAt: ts(10)))
    #expect(base != RuleHits(policyID: ruleRef(1).policyID, ruleID: "r1", enforced: 1, audit: 2, lastAt: ts(11)))
}

@Test func ruleHitsArrayRoundTripsInOrder() throws {
    let list = [
        RuleHits(policyID: ruleRef(1).policyID, ruleID: "b", enforced: 1, audit: 0, lastAt: ts(5)),
        RuleHits(policyID: ruleRef(1).policyID, ruleID: "a", enforced: 0, audit: 3, lastAt: ts(4)),
    ]
    #expect(try #require(roundTrip(list)) == list)
    #expect(try #require(roundTrip([RuleHits]())) == [])
}

@Test func malformedRuleHitsFailToDecode() throws {
    let valid = try #require(String(
        data: XPCCodec.encode(RuleHits(policyID: ruleRef().policyID, ruleID: "r1", enforced: 1, audit: 2, lastAt: ts(3))),
        encoding: .utf8))
    #expect(decodeFailure(RuleHits.self, json(valid)) == nil)
    for text in ["{}", "[]", "null", "42"] {
        #expect(decodeFailure(RuleHits.self, json(text))?.code == .invalidInput, "\(text)")
    }
    #expect(decodeFailure(RuleHits.self, json(valid.replacingOccurrences(of: "\"enforced\"", with: "\"enforcedX\"")))?.code == .invalidInput)
    #expect(decodeFailure(RuleHits.self, json(valid.replacingOccurrences(of: "\"enforced\":1", with: "\"enforced\":-1")))?.code == .invalidInput)
}

// MARK: - AuditCount

@Test func auditCountRoundTripsIncludingZeroAndMax() throws {
    for count: UInt64 in [0, 1, 1 << 53, (1 << 53) + 1, .max] {
        let original = AuditCount(rule: ruleRef(2, name: "Ünï 日本語 \"q\"", rule: "rule/1"), count: count)
        #expect(try #require(roundTrip(original)) == original, "count \(count)")
    }
}

@Test func auditCountsOfDifferentRulesOrCountsAreNotEqual() {
    let base = AuditCount(rule: ruleRef(1), count: 1)
    #expect(base == AuditCount(rule: ruleRef(1), count: 1))
    #expect(base != AuditCount(rule: ruleRef(1), count: 2))
    #expect(base != AuditCount(rule: ruleRef(2), count: 1))
    #expect(base != AuditCount(rule: ruleRef(1, rule: "r2"), count: 1))
    #expect(base != AuditCount(rule: ruleRef(1, name: "Other"), count: 1))
}

@Test func malformedAuditCountFailsToDecode() throws {
    let valid = try #require(String(data: XPCCodec.encode(AuditCount(rule: ruleRef(), count: 3)), encoding: .utf8))
    #expect(decodeFailure(AuditCount.self, json(valid)) == nil)
    #expect(decodeFailure(AuditCount.self, json("{}"))?.code == .invalidInput)
    #expect(decodeFailure(AuditCount.self, json("[]"))?.code == .invalidInput)
    #expect(decodeFailure(AuditCount.self, json("null"))?.code == .invalidInput)
    #expect(decodeFailure(AuditCount.self, json(valid.replacingOccurrences(of: #""count":3"#, with: #""count":-1"#)))?.code == .invalidInput)
    #expect(decodeFailure(AuditCount.self, json(valid.replacingOccurrences(of: #""count":3"#, with: #""count":1.5"#)))?.code == .invalidInput)
    #expect(decodeFailure(AuditCount.self, json(valid.replacingOccurrences(of: #""count":3"#, with: #""count":"3""#)))?.code == .invalidInput)
    #expect(decodeFailure(AuditCount.self, json(valid.replacingOccurrences(of: #""count":3"#, with: #""count":18446744073709551616"#)))?.code == .invalidInput)
}

// MARK: - DecisionEvent

@Test func decisionEventRoundTripsForEveryKind() throws {
    for kind in allDecisionKinds {
        let original = decisionEvent("host-\(kind.rawValue).example", kind: kind, at: ts(1_234.125))
        let back = try #require(roundTrip(original))
        #expect(back == original)
        #expect(back.kind == kind)
        #expect(back.at == ts(1_234.125))
        #expect(back.rule == ruleRef())
    }
}

@Test func decisionEventKeepsTheWholeFlowKey() throws {
    var key = flowKey("10.1.2.3", port: 53, transport: .udp, direction: .inbound, app: processIdentity("Safari"))
    key.origin.process.uid = 0
    let original = DecisionEvent(at: ts(5), key: key, kind: .askTimedOutAllowed, rule: ruleRef(9, rule: "x"))
    let back = try #require(roundTrip(original))
    #expect(back.key == key)
    #expect(back.key.origin.app == processIdentity("Safari"))
    #expect(back.rule == ruleRef(9, rule: "x"))
}

@Test func decisionEventsDifferingInAnyFieldAreNotEqual() {
    let base = decisionEvent()
    #expect(base == decisionEvent())
    #expect(base != decisionEvent(kind: .askBlocked))
    #expect(base != decisionEvent("b.example"))
    #expect(base != decisionEvent(at: ts(1)))
    #expect(base != decisionEvent(rule: ruleRef(2)))
}

@Test func decisionEventWithMissingFieldOrBadKindFailsToDecode() throws {
    let object = try #require(
        JSONSerialization.jsonObject(with: XPCCodec.encode(decisionEvent())) as? [String: Any])
    #expect(Set(object.keys) == ["at", "key", "kind", "rule"])
    for missing in object.keys {
        var copy = object
        copy[missing] = nil
        let data = try JSONSerialization.data(withJSONObject: copy)
        #expect(decodeFailure(DecisionEvent.self, data)?.code == .invalidInput, "without \(missing)")
    }
    var badKind = object
    badKind["kind"] = "allowed"
    #expect(decodeFailure(DecisionEvent.self, try JSONSerialization.data(withJSONObject: badKind))?.code == .invalidInput)
    var badAt = object
    badAt["at"] = "yesterday"
    #expect(decodeFailure(DecisionEvent.self, try JSONSerialization.data(withJSONObject: badAt))?.code == .invalidInput)
}

// MARK: - FilterReport

@Test func filterReportRoundTripsWithAllPartsAndKeepsOrder() throws {
    let original = filterReport(
        at: ts(1_700_000_000.25),
        deltas: [
            FlowDelta(key: flowKey("a"), stats: flowStats(out: 1, blocked: 1)),
            FlowDelta(key: flowKey("b"), stats: flowStats(out: 2)),
        ],
        decisions: [decisionEvent("z", kind: .askBlocked), decisionEvent("a", kind: .blocked)],
        audits: [AuditCount(rule: ruleRef(3), count: 7), AuditCount(rule: ruleRef(1), count: .max)])
    let back = try #require(roundTrip(original))
    #expect(back == original)
    #expect(back.at == ts(1_700_000_000.25))
    #expect(back.deltas.map(\.key.endpoint) == ["a", "b"])
    #expect(back.decisions.map(\.key.endpoint) == ["z", "a"])
    #expect(back.auditCounts.map(\.count) == [7, .max])
}

@Test func emptyFilterReportRoundTripsAndStaysEmpty() throws {
    let original = filterReport(at: ts(42))
    let back = try #require(roundTrip(original))
    #expect(back == original)
    #expect(back.isEmpty)
    #expect(back.at == ts(42))
}

@Test func filterReportIsEmptyOnlyWhenDeltasDecisionsAndAuditCountsAreAllEmpty() {
    let delta = FlowDelta(key: flowKey("a"), stats: flowStats())
    #expect(filterReport().isEmpty)
    #expect(!filterReport(deltas: [delta]).isEmpty)
    #expect(!filterReport(decisions: [decisionEvent()]).isEmpty)
    #expect(!filterReport(audits: [AuditCount(rule: ruleRef(), count: 0)]).isEmpty)
    #expect(!filterReport(deltas: [delta], decisions: [decisionEvent()], audits: [AuditCount(rule: ruleRef(), count: 1)]).isEmpty)
    #expect(filterReport(at: ts(0)).isEmpty)
    #expect(filterReport(at: ts(1_700_000_000)).isEmpty)
}

@Test func filterReportsDifferingInAnyPartAreNotEqual() {
    let delta = FlowDelta(key: flowKey("a"), stats: flowStats())
    let base = filterReport(deltas: [delta], decisions: [decisionEvent()], audits: [AuditCount(rule: ruleRef(), count: 1)])
    #expect(base == filterReport(deltas: [delta], decisions: [decisionEvent()], audits: [AuditCount(rule: ruleRef(), count: 1)]))
    #expect(base != filterReport(at: ts(5), deltas: [delta], decisions: [decisionEvent()], audits: [AuditCount(rule: ruleRef(), count: 1)]))
    #expect(base != filterReport(deltas: [], decisions: [decisionEvent()], audits: [AuditCount(rule: ruleRef(), count: 1)]))
    #expect(base != filterReport(deltas: [delta], decisions: [], audits: [AuditCount(rule: ruleRef(), count: 1)]))
    #expect(base != filterReport(deltas: [delta], decisions: [decisionEvent()], audits: []))
}

@Test func filterReportAsAResponseRoundTrips() throws {
    let original = filterReport(decisions: [decisionEvent()])
    let back = try #require(decoded(XPCResponse<FilterReport>.self, XPCCodec.encode(XPCResponse.ok(original))))
    #expect(okValue(back) == original)
}

@Test func malformedFilterReportFailsToDecode() throws {
    #expect(decodeFailure(FilterReport.self, json("{}"))?.code == .invalidInput)
    #expect(decodeFailure(FilterReport.self, json("[]"))?.code == .invalidInput)
    #expect(decodeFailure(FilterReport.self, json("null"))?.code == .invalidInput)
    #expect(decodeFailure(FilterReport.self, Data())?.code == .invalidInput)
    // A pre-M2A payload was a bare `[FlowDelta]`.
    let legacy = XPCCodec.encode([FlowDelta(key: flowKey("a"), stats: flowStats(out: 1))])
    #expect(decodeFailure(FilterReport.self, legacy)?.code == .invalidInput)

    let object = try #require(
        JSONSerialization.jsonObject(with: XPCCodec.encode(filterReport(decisions: [decisionEvent()]))) as? [String: Any])
    for key in ["deltas", "decisions", "auditCounts"] {
        var copy = object
        copy[key] = "not an array"
        #expect(decodeFailure(FilterReport.self, try JSONSerialization.data(withJSONObject: copy))?.code == .invalidInput, "\(key)")
        copy[key] = [["bogus": 1]]
        #expect(decodeFailure(FilterReport.self, try JSONSerialization.data(withJSONObject: copy))?.code == .invalidInput, "\(key)")
    }
    var badAt = object
    badAt["at"] = "now"
    #expect(decodeFailure(FilterReport.self, try JSONSerialization.data(withJSONObject: badAt))?.code == .invalidInput)
}

@Test func filterReportWithAnUnknownDecisionKindFailsAsAWhole() throws {
    let original = filterReport(decisions: [decisionEvent("a"), decisionEvent("b")])
    let text = try #require(String(data: XPCCodec.encode(original), encoding: .utf8))
    let broken = text.replacingOccurrences(of: #""kind":"blocked""#, with: #""kind":"allowed""#)
    #expect(broken != text)
    #expect(decodeFailure(FilterReport.self, json(broken))?.code == .invalidInput)
}

@Test func randomFilterReportsRoundTripExactly() throws {
    let seed: UInt64 = 0x1BC5_1001
    var rng = SeededGenerator(seed: seed)
    for i in 0..<200 {
        let original = rng.filterReport()
        let back = try #require(roundTrip(original), "seed \(seed) case \(i)")
        #expect(back == original, "seed \(seed) case \(i)")
        #expect(back.isEmpty == original.isEmpty, "seed \(seed) case \(i)")
    }
}

@Test func randomlyCorruptedFilterReportsNeverCrashAndReportInvalidInputWhenTheyFail() {
    let seed: UInt64 = 0x1BC5_1002
    var rng = SeededGenerator(seed: seed)
    for i in 0..<300 {
        var bytes = XPCCodec.encode(rng.filterReport())
        let index = Int.random(in: 0..<bytes.count, using: &rng)
        bytes[bytes.startIndex + index] = UInt8.random(in: 0...255, using: &rng)
        if let error = decodeFailure(FilterReport.self, bytes) {
            #expect(error.code == .invalidInput, "seed \(seed) case \(i)")
        }
    }
}

// MARK: - AskPrompt

@Test func askPromptRoundTripsWithAndWithoutAnApp() throws {
    let withoutApp = askPrompt()
    let withApp = askPrompt(
        id: UUID(uuidString: "FFFFFFFF-0000-4000-8000-000000000001")!, destination: "93.184.216.34", port: 8443,
        rule: ruleRef(4, name: "P · Q", rule: "ask-1"), timeoutSeconds: 5, defaultAnswer: .allow, openedAt: ts(99.5),
        app: processIdentity("Safari"))
    for original in [withoutApp, withApp] {
        let back = try #require(roundTrip(original))
        #expect(back == original)
        #expect(back.id == original.id)
        #expect(back.origin == original.origin)
        #expect(back.destination == original.destination)
        #expect(back.port == original.port)
        #expect(back.rule == original.rule)
        #expect(back.timeoutSeconds == original.timeoutSeconds)
        #expect(back.defaultAnswer == original.defaultAnswer)
        #expect(back.openedAt == original.openedAt)
    }
    #expect(try #require(roundTrip(withoutApp)).origin.app == nil)
    #expect(try #require(roundTrip(withApp)).origin.app == processIdentity("Safari"))
}

@Test func askPromptIdentifiesItselfByItsID() {
    let a = askPrompt(id: UUID(uuidString: "00000000-0000-4000-8000-00000000000A")!)
    #expect(a.id == UUID(uuidString: "00000000-0000-4000-8000-00000000000A"))
    #expect(a != askPrompt(id: UUID(uuidString: "00000000-0000-4000-8000-00000000000B")!))
}

@Test func askPromptsDifferingInAnyFieldAreNotEqual() {
    let base = askPrompt()
    #expect(base == askPrompt())
    #expect(base != askPrompt(destination: "other.example"))
    #expect(base != askPrompt(port: 80))
    #expect(base != askPrompt(rule: ruleRef(2)))
    #expect(base != askPrompt(timeoutSeconds: 31))
    #expect(base != askPrompt(defaultAnswer: .allow))
    #expect(base != askPrompt(openedAt: ts(1)))
    #expect(base != askPrompt(process: processIdentity("wget")))
    #expect(base != askPrompt(app: processIdentity("Safari")))
}

@Test func malformedAskPromptFailsToDecode() throws {
    let object = try #require(JSONSerialization.jsonObject(with: XPCCodec.encode(askPrompt())) as? [String: Any])
    for missing in ["id", "origin", "destination", "port", "rule", "timeoutSeconds", "defaultAnswer", "openedAt"] {
        var copy = object
        #expect(copy.removeValue(forKey: missing) != nil, "encoded prompt has no key \(missing)")
        #expect(decodeFailure(AskPrompt.self, try JSONSerialization.data(withJSONObject: copy))?.code == .invalidInput, "without \(missing)")
    }
    let corruptions: [(String, Any)] = [
        ("id", "not-a-uuid"), ("port", "443"), ("timeoutSeconds", "30"), ("timeoutSeconds", 1.5),
        ("defaultAnswer", "maybe"), ("defaultAnswer", "Allow"), ("openedAt", "now"), ("destination", 5),
    ]
    for (key, value) in corruptions {
        var copy = object
        copy[key] = value
        #expect(decodeFailure(AskPrompt.self, try JSONSerialization.data(withJSONObject: copy))?.code == .invalidInput, "\(key) = \(String(describing: value))")
    }
    #expect(decodeFailure(AskPrompt.self, json("{}"))?.code == .invalidInput)
}

@Test func randomAskPromptsRoundTripExactly() throws {
    let seed: UInt64 = 0x1BC5_1003
    var rng = SeededGenerator(seed: seed)
    for i in 0..<200 {
        let original = rng.askPrompt()
        #expect(try #require(roundTrip(original), "seed \(seed) case \(i)") == original, "seed \(seed) case \(i)")
    }
}

@Test func askPromptListRoundTripsInOrderAndEmpty() throws {
    let prompts = [askPrompt(id: UUID()), askPrompt(id: UUID(), destination: "b.example"), askPrompt(id: UUID(), port: 1)]
    #expect(try #require(roundTrip(prompts)) == prompts)
    #expect(try #require(roundTrip([AskPrompt]())).isEmpty)
}

// MARK: - AskReply

@Test func askReplyRoundTripsForBothAnswers() throws {
    for answer in [AskAnswer.allow, .block] {
        let original = AskReply(promptID: samplePromptID, answer: answer)
        let back = try #require(roundTrip(original))
        #expect(back == original)
        #expect(back.promptID == samplePromptID)
        #expect(back.answer == answer)
    }
    #expect(AskReply(promptID: samplePromptID, answer: .allow) != AskReply(promptID: samplePromptID, answer: .block))
    #expect(AskReply(promptID: samplePromptID, answer: .allow) != AskReply(promptID: UUID(), answer: .allow))
}

@Test func malformedAskReplyFailsToDecode() throws {
    let object = try #require(
        JSONSerialization.jsonObject(with: XPCCodec.encode(AskReply(promptID: samplePromptID, answer: .allow))) as? [String: Any])
    #expect(Set(object.keys) == ["promptID", "answer"])
    for missing in object.keys {
        var copy = object
        copy[missing] = nil
        #expect(decodeFailure(AskReply.self, try JSONSerialization.data(withJSONObject: copy))?.code == .invalidInput, "without \(missing)")
    }
    for (key, value) in [("promptID", "nope"), ("promptID", 7), ("answer", "ask"), ("answer", "ALLOW"), ("answer", "")] as [(String, Any)] {
        var copy = object
        copy[key] = value
        #expect(decodeFailure(AskReply.self, try JSONSerialization.data(withJSONObject: copy))?.code == .invalidInput, "\(key) = \(String(describing: value))")
    }
    #expect(decodeFailure(AskReply.self, json("{}"))?.code == .invalidInput)
    #expect(decodeFailure(AskReply.self, json("[]"))?.code == .invalidInput)
}

// MARK: - HistoryRange

@Test func historyRangeRawValuesAreTheWireNames() {
    #expect(HistoryRange.fiveMinutes.rawValue == "5m")
    #expect(HistoryRange.oneHour.rawValue == "1h")
    #expect(HistoryRange.day.rawValue == "24h")
    #expect(HistoryRange.allCases == [.fiveMinutes, .oneHour, .day])
}

@Test func historyRangeSecondsMatchTheirNames() {
    #expect(HistoryRange.fiveMinutes.seconds == 300)
    #expect(HistoryRange.oneHour.seconds == 3_600)
    #expect(HistoryRange.day.seconds == 86_400)
}

@Test func historyRangeRoundTripsAndInitialisesFromItsRawValue() throws {
    for range in HistoryRange.allCases {
        #expect(try #require(roundTrip([range])) == [range])
        #expect(HistoryRange(rawValue: range.rawValue) == range)
    }
}

@Test func unknownHistoryRangeFailsToDecodeAndToInitialise() {
    for raw in ["7d", "", "24H", "5M", "1d", "60m", "300", "live", " 1h", "1h "] {
        #expect(HistoryRange(rawValue: raw) == nil, "raw \(raw)")
        #expect(decodeFailure([HistoryRange].self, json(#"["\#(raw)"]"#))?.code == .invalidInput, "raw \(raw)")
    }
    #expect(decodeFailure([HistoryRange].self, json("[300]"))?.code == .invalidInput)
}

// MARK: - PolicyEdit

private let editPolicyID = UUID(uuidString: "6f1c2e0a-5b3d-4e7a-9c11-2a8b7d4f0e33") ?? UUID()

private func editRule(id: String = "n1", audit: Bool = false) -> NetworkRule {
    NetworkRule(
        id: id, dest: Destination(hosts: ["*.tracker.example"], cidrs: ["10.0.0.0/8"], ports: [80, 443], transport: .tcp),
        except: DestinationException(hosts: ["ok.tracker.example"], ports: [8080]), direction: .any, action: .ask,
        ask: AskSettings(timeoutSeconds: 30, defaultAnswer: .allow), audit: audit)
}

private func everyPolicyEdit() throws -> [PolicyEdit] {
    var edits: [PolicyEdit] = []
    for flag in [true, false] {
        edits.append(.setEnabled(policy: editPolicyID, enabled: flag))
        edits.append(.setRuleAudit(policy: editPolicyID, rule: "r2", audit: flag))
        edits.append(.addNetworkRule(policy: editPolicyID, rule: editRule(audit: flag)))
    }
    edits.append(.deleteRule(policy: editPolicyID, rule: "r1"))
    edits.append(.deleteRule(policy: editPolicyID, rule: "Ünïcödé \"rule\" 😀"))
    edits.append(.createPolicy(try makePolicy()))
    return edits
}

@Test func policyEditRoundTripsEveryCase() throws {
    for edit in try everyPolicyEdit() {
        #expect(try #require(roundTrip(edit)) == edit, "\(edit)")
    }
}

@Test func policyEditCasesDifferingInAnyFieldAreNotEqual() throws {
    let other = UUID(uuidString: "11111111-1111-4111-8111-111111111111") ?? UUID()
    #expect(PolicyEdit.setEnabled(policy: editPolicyID, enabled: true) != .setEnabled(policy: editPolicyID, enabled: false))
    #expect(PolicyEdit.setEnabled(policy: editPolicyID, enabled: true) != .setEnabled(policy: other, enabled: true))
    #expect(
        PolicyEdit.setRuleAudit(policy: editPolicyID, rule: "r2", audit: true)
            != .setRuleAudit(policy: editPolicyID, rule: "r3", audit: true))
    #expect(PolicyEdit.deleteRule(policy: editPolicyID, rule: "r2") != .deleteRule(policy: editPolicyID, rule: "r3"))
    #expect(
        PolicyEdit.addNetworkRule(policy: editPolicyID, rule: editRule(id: "a"))
            != .addNetworkRule(policy: editPolicyID, rule: editRule(id: "b")))
    #expect(PolicyEdit.createPolicy(try makePolicy(revision: 1)) != .createPolicy(try makePolicy(revision: 2)))
}

@Test func policyEditKeepsTheRuleCompletelyThroughARoundTrip() throws {
    let rule = editRule()
    guard case .addNetworkRule(let id, let back)? = roundTrip(PolicyEdit.addNetworkRule(policy: editPolicyID, rule: rule)) else {
        Issue.record("expected addNetworkRule")
        return
    }
    #expect(id == editPolicyID)
    #expect(back == rule)
    #expect(back.ask == AskSettings(timeoutSeconds: 30, defaultAnswer: .allow))
    #expect(back.except == DestinationException(hosts: ["ok.tracker.example"], ports: [8080]))
    #expect(back.direction == .any)
}

@Test func policyEditAddFileRuleRoundTrip() throws {
    let rule = FileRule(
        id: "sel-file", paths: ["~/Library/Keychains/**", "/etc/hosts"], except: ["~/Library/Keychains/tmp"],
        ops: [.read, .write, .exec], action: .block, audit: true)
    let edit = PolicyEdit.addFileRule(policy: editPolicyID, rule: rule)
    let back = try #require(roundTrip(edit))
    #expect(back == edit)
    guard case .addFileRule(let id, let decoded) = back else {
        Issue.record("expected addFileRule, got \(back)")
        return
    }
    #expect(id == editPolicyID)
    #expect(decoded == rule)
    #expect(decoded.paths == ["~/Library/Keychains/**", "/etc/hosts"])
    #expect(decoded.except == ["~/Library/Keychains/tmp"])
    #expect(decoded.ops == [.read, .write, .exec])
    #expect(decoded.audit)
    #expect(back.policyID == editPolicyID)
}

@Test func policyEditAddFileRuleDiffersFromAddNetworkRuleAndByField() {
    let rule = FileRule(id: "a", paths: ["/a"], ops: [.read], action: .block, audit: true)
    let other = UUID(uuidString: "11111111-1111-4111-8111-111111111111") ?? UUID()
    let edit = PolicyEdit.addFileRule(policy: editPolicyID, rule: rule)
    #expect(edit != .addFileRule(policy: other, rule: rule))
    #expect(edit != .addFileRule(policy: editPolicyID, rule: FileRule(id: "b", paths: ["/a"], ops: [.read], action: .block, audit: true)))
    #expect(edit != .addFileRule(policy: editPolicyID, rule: FileRule(id: "a", paths: ["/a"], ops: [.write], action: .block, audit: true)))
    #expect(edit != .addNetworkRule(policy: editPolicyID, rule: editRule(id: "a")))
}

@Test func policyEditPolicyIDNamesTheTargetedPolicyForEveryCase() throws {
    for edit in try everyPolicyEdit() {
        if case .createPolicy(let policy) = edit {
            #expect(edit.policyID == policy.id)
        } else {
            #expect(edit.policyID == editPolicyID, "\(edit)")
        }
    }
    let created = try makePolicy(id: "22222222-2222-4222-8222-222222222222")
    #expect(PolicyEdit.createPolicy(created).policyID == UUID(uuidString: "22222222-2222-4222-8222-222222222222"))
}

@Test func policyEditThatIsNotAnEditFailsToDecode() {
    for text in ["", "null", "[]", "{}", "\"setEnabled\"", "42", #"{"setEnabled":{}}"#, #"{"noSuchCase":{}}"#, "not json"] {
        #expect(decodeFailure(PolicyEdit.self, json(text))?.code == .invalidInput, "\(text)")
    }
}

@Test func policyEditWithAMalformedPolicyIdFailsToDecode() throws {
    let data = XPCCodec.encode(PolicyEdit.setEnabled(policy: editPolicyID, enabled: true))
    let text = String(decoding: data, as: UTF8.self).replacingOccurrences(of: editPolicyID.uuidString, with: "not-a-uuid")
    #expect(text != String(decoding: data, as: UTF8.self), "the id is present in the encoding")
    #expect(decodeFailure(PolicyEdit.self, json(text))?.code == .invalidInput)
}

// MARK: - AuditResult, AuditEntry

@Test func auditResultRoundTrip() throws {
    #expect(AuditResult.allCases == [.ok, .denied, .failed])
    for result in AuditResult.allCases {
        #expect(roundTrip(result) == result, "\(result)")
    }
    #expect(AuditResult.allCases.map(\.rawValue) == ["ok", "denied", "failed"], "stored as these names in the log")
}

@Test func auditResultDecodesFromItsRawNameAndRejectsOthers() throws {
    #expect(try JSONDecoder().decode(AuditResult.self, from: json(#""denied""#)) == .denied)
    for text in [#""bogus""#, #""OK""#, #""""#, "null", "1"] {
        #expect(decodeFailure(AuditResult.self, json(text)) != nil, "\(text)")
    }
}

private func fullAuditEntry() -> AuditEntry {
    AuditEntry(
        seq: 42, at: Date(timeIntervalSince1970: 1_700_000_000.25), actorUID: 501, actorName: "alice",
        authenticatedAs: "root-admin", action: "editPolicy", target: "policy:ABC", revBefore: 3, revAfter: 4,
        result: .denied, detail: #"{"after":4,"before":3}"#)
}

@Test func auditEntryRoundTrip() throws {
    let entry = fullAuditEntry()
    #expect(roundTrip(entry) == entry)
}

@Test func auditEntryWithEveryOptionalNilRoundTripsAsNil() throws {
    let entry = AuditEntry(
        seq: 1, at: Date(timeIntervalSince1970: 0), actorUID: nil, actorName: nil, authenticatedAs: nil, action: "daemonStart",
        target: nil, revBefore: nil, revAfter: nil, result: .ok, detail: "{}")
    let back = try #require(roundTrip(entry))
    #expect(back == entry)
    #expect(back.actorUID == nil && back.actorName == nil && back.authenticatedAs == nil)
    #expect(back.target == nil && back.revBefore == nil && back.revAfter == nil)
}

@Test func auditEntryRoundTripsExtremeValues() throws {
    let entry = AuditEntry(
        seq: .max, at: Date(timeIntervalSince1970: -86_400.5), actorUID: .max, actorName: "", authenticatedAs: "",
        action: "", target: "", revBefore: .min, revAfter: .max, result: .failed,
        detail: "ünïcödé 日本語 🙂 \n\t\"quoted\" " + String(repeating: "x", count: 10_000))
    #expect(roundTrip(entry) == entry)
}

@Test func auditEntryRoundTripKeepsEveryFieldDistinct() throws {
    let base = fullAuditEntry()
    var variants: [AuditEntry] = []
    var changed = base; changed.seq += 1; variants.append(changed)
    changed = base; changed.at = changed.at.addingTimeInterval(0.5); variants.append(changed)
    changed = base; changed.actorUID = 502; variants.append(changed)
    changed = base; changed.actorName = "bob"; variants.append(changed)
    changed = base; changed.authenticatedAs = "other"; variants.append(changed)
    changed = base; changed.action = "edit"; variants.append(changed)
    changed = base; changed.target = "policy:XYZ"; variants.append(changed)
    changed = base; changed.revBefore = 9; variants.append(changed)
    changed = base; changed.revAfter = 9; variants.append(changed)
    changed = base; changed.result = .ok; variants.append(changed)
    changed = base; changed.detail = "{}"; variants.append(changed)
    for (index, variant) in variants.enumerated() {
        #expect(variant != base, "variant \(index) compares equal")
        #expect(roundTrip(variant) == variant, "variant \(index)")
    }
}

@Test func auditEntryArrayRoundTripKeepsOrder() throws {
    let first = fullAuditEntry()
    var second = fullAuditEntry()
    second.seq = 41
    second.action = "edit"
    #expect(roundTrip([first, second]) == [first, second])
    #expect(roundTrip([AuditEntry]()) == [])
}

@Test func auditEntryMissingARequiredFieldOrWithAnUnknownResultFailsToDecode() throws {
    let valid = String(decoding: XPCCodec.encode(fullAuditEntry()), as: UTF8.self)
    #expect(decodeFailure(AuditEntry.self, json(valid)) == nil, "the fixture decodes")
    #expect(decodeFailure(AuditEntry.self, json(valid.replacingOccurrences(of: "\"denied\"", with: "\"bogus\"")))?.code == .invalidInput)
    for text in ["", "{}", "[]", "null", #"{"seq":1}"#] {
        #expect(decodeFailure(AuditEntry.self, json(text))?.code == .invalidInput, "\(text)")
    }
}

// MARK: - AuditKind

private let policyActions = [
    "import", "create", "edit", "delete", "enable", "disable", "enforce", "audit", "importPolicy", "deletePolicy", "editPolicy",
]
private let settingsActions = ["setHistoryRetention"]
private let protectionActions = [
    "daemonStart", "daemonStop", "daemonUncleanStop", "filterStopped", "filterStarted", "auditLogReset", "uninstall",
    "uninstallCancelled", "fullDiskAccessLost", "fullDiskAccessRestored",
]

@Test(arguments: policyActions)
func auditKindOfPolicyActionIsPolicy(action: String) {
    #expect(AuditKind.of(action: action) == .policy)
}

@Test(arguments: settingsActions)
func auditKindOfSettingsActionIsSettings(action: String) {
    #expect(AuditKind.of(action: action) == .settings)
}

@Test(arguments: protectionActions)
func auditKindOfProtectionActionIsProtection(action: String) {
    #expect(AuditKind.of(action: action) == .protection)
}

@Test func auditKindOfFullDiskAccessActions() {
    #expect(AuditKind.of(action: "fullDiskAccessLost") == .protection)
    #expect(AuditKind.of(action: "fullDiskAccessRestored") == .protection)
    #expect(AuditKind.of(action: "fullDiskAccess") == .other)
    #expect(AuditKind.of(action: "FullDiskAccessLost") == .other)
    #expect(AuditKind.of(action: "fullDiskAccessLost ") == .other)
}

@Test func auditKindOfEveryKnownAction() {
    let known = policyActions + settingsActions + protectionActions
    #expect(Set(known).count == known.count, "an action is listed under one kind only")
    #expect(known.count == 22)
    #expect(AuditKind.of(action: "readAllActivity") == .other)
}

@Test(arguments: [
    "", " ", "unknown", "Import", "IMPORT", " import", "import ", "import\n", "daemonstart", "DaemonStart", "daemonStart ",
    "policy.update", "policy", "settings", "protection", "other", "setHistoryRetention2", "uninstalled", "readAllActivity",
    "readallactivity", "ünïcödé", "日本語", "import\u{0}", "importPolicyX", "edit.policy",
])
func auditKindOfAnUnknownActionIsOther(action: String) {
    #expect(AuditKind.of(action: action) == .other, "\(action.debugDescription)")
}

@Test func auditKindHasTheFourGroupsTheViewFiltersBy() throws {
    #expect(Set(AuditKind.allCases) == [.policy, .settings, .protection, .other])
    for kind in AuditKind.allCases { #expect(roundTrip(kind) == kind) }
}

@Test func auditKindOfEditMuteList() {
    #expect(AuditKind.of(action: "editMuteList") == .settings)
    #expect(AuditKind.of(action: "editmutelist") == .other)
    #expect(AuditKind.of(action: "editMuteList ") == .other)
    #expect(AuditKind.of(action: "setHistoryRetention") == .settings, "the other setting is unchanged")
}

// MARK: - MuteEntry

/// `MuteEntry ==` ignores an app's name, so round trips compare these.
private func shape(_ entries: [MuteEntry]) -> [String] {
    entries.map { entry in
        switch entry {
        case .path(let pattern): "path \(pattern.debugDescription)"
        case .app(let target, let name): "app \(target) \(name.debugDescription)"
        }
    }
}

private let muteEntryVariants: [MuteEntry] = [
    .path("/Users/admin/Library/Caches/**"), .path("~/Documents/**"), .path("**/node_modules/**"),
    .app(.signed(signingID: "com.example.foo", teamID: "ABCDE12345"), name: "Foo"),
    .app(.platform(signingID: "com.apple.Safari"), name: "Safari"),
    .app(.path("/Applications/Foo.app", cdhash: nil), name: ""),
    .app(.signed(signingID: "com.example.ünï", teamID: "ABCDE12345"), name: "日本語 \u{1F600} \"quoted\"\n"),
]

@Test func muteEntryRoundTrip() throws {
    for entry in muteEntryVariants {
        let back = try #require(roundTrip(entry))
        #expect(shape([back]) == shape([entry]), "\(entry)")
    }
    let back = try #require(roundTrip(muteEntryVariants))
    #expect(shape(back) == shape(muteEntryVariants), "the array keeps its order")
}

@Test func muteEntryRoundTripKeepsTheNameThatEqualityIgnores() throws {
    let one = MuteEntry.app(.platform(signingID: "x"), name: "One")
    let two = MuteEntry.app(.platform(signingID: "x"), name: "Two")
    #expect(one == two)
    let backOne: MuteEntry = try #require(roundTrip(one))
    let backTwo: MuteEntry = try #require(roundTrip(two))
    #expect(shape([backOne]) == shape([one]))
    #expect(shape([backTwo]) != shape([one]))
}

@Test func muteListEditRoundTrips() throws {
    let edit = MuteListEdit(add: [muteEntryVariants[3], muteEntryVariants[0]], remove: [muteEntryVariants[4]])
    let back = try #require(roundTrip(edit))
    #expect(shape(back.add) == shape(edit.add))
    #expect(shape(back.remove) == shape(edit.remove))
    let empty = try #require(roundTrip(MuteListEdit()))
    #expect(empty.add.isEmpty && empty.remove.isEmpty)
    #expect(MuteListEdit(remove: [muteEntryVariants[0]]).add.isEmpty)
}

@Test func muteEntryRejectsAnUnknownShape() {
    #expect(throws: XPCError.self) { try XPCCodec.decode(MuteEntry.self, from: json(#"{"bogus":{}}"#)) }
    #expect(throws: XPCError.self) { try XPCCodec.decode(MuteListEdit.self, from: json(#"{"add":[{"bogus":{}}],"remove":[]}"#)) }
}

@Test func daemonStatusDecodesWithoutMuteList() throws {
    let legacy = try XPCCodec.decode(
        DaemonStatus.self,
        from: json(
            #"{"version":"1.2.3","snapshotRevision":4,"extensionConnected":true,"historyRetentionHours":6,"activity":{"state":"running","restarts":0,"decodeFailures":0}}"#
        ))
    #expect(legacy.muteList == nil, "a daemon without the setting")
    #expect(legacy.historyRetentionHours == 6 && legacy.activity?.state == .running && legacy.version == "1.2.3")
    #expect(status().muteList == nil, "a new status has none until it is set")
}

@Test func daemonStatusRoundTripsMuteListAndItsAbsence() throws {
    var with = status()
    with.muteList = [muteEntryVariants[3], muteEntryVariants[1]]
    #expect(shape(try #require(roundTrip(with)).muteList ?? []) == shape(with.muteList ?? []))
    #expect(try #require(roundTrip(status())).muteList == nil)
    var empty = status()
    empty.muteList = []
    let back = try #require(roundTrip(empty))
    #expect(back.muteList != nil && back.muteList?.isEmpty == true, "an empty list stays set: the app gates on it")
}

// MARK: - AuditEntry export

private func exportedText(_ entries: [AuditEntry]) throws -> String {
    String(decoding: try AuditEntry.exportJSON(entries), as: UTF8.self)
}

private func decodeExport(_ data: Data) throws -> [AuditEntry] {
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    return try decoder.decode([AuditEntry].self, from: data)
}

private let fullEntry = AuditEntry(
    seq: 7, at: Date(timeIntervalSince1970: 1_700_000_000), actorUID: 501, actorName: "alice", authenticatedAs: "admin",
    action: "setHistoryRetention", target: "history_retention", revBefore: 1, revAfter: 2, result: .ok,
    detail: #"{"after":6,"before":24}"#)

private let sparseEntry = AuditEntry(
    seq: 8, at: Date(timeIntervalSince1970: 1_700_086_399), actorUID: nil, actorName: nil, authenticatedAs: nil,
    action: "daemonStart", target: nil, revBefore: nil, revAfter: nil, result: .denied, detail: "{}")

@Test func exportJSONSortedKeysAndISODates() throws {
    let text = try exportedText([fullEntry])
    let expected = """
        [
          {
            "action" : "setHistoryRetention",
            "actorName" : "alice",
            "actorUID" : 501,
            "at" : "2023-11-14T22:13:20Z",
            "authenticatedAs" : "admin",
            "detail" : "{\\"after\\":6,\\"before\\":24}",
            "result" : "ok",
            "revAfter" : 2,
            "revBefore" : 1,
            "seq" : 7,
            "target" : "history_retention"
          }
        ]
        """
    #expect(text == expected)
}

@Test func exportJSONIsPrettyPrintedAndKeepsEntryOrder() throws {
    let text = try exportedText([sparseEntry, fullEntry])
    #expect(text.contains("\n  {\n    \"action\""))
    let first = try #require(text.range(of: "\"seq\" : 8"))
    let second = try #require(text.range(of: "\"seq\" : 7"))
    #expect(first.lowerBound < second.lowerBound, "entries stay in the given order")
}

@Test func exportJSONOmitsNilFieldsAndWritesTheUTCDay() throws {
    let text = try exportedText([sparseEntry])
    #expect(text.contains("\"at\" : \"2023-11-15T22:13:19Z\""))
    #expect(text.contains("\"result\" : \"denied\""))
    for key in ["actorUID", "actorName", "authenticatedAs", "target", "revBefore", "revAfter"] {
        #expect(!text.contains("\"\(key)\""), "\(key)")
    }
}

@Test func exportJSONRoundTripsThroughAnISO8601Decoder() throws {
    let unicode = AuditEntry(
        seq: 9, at: Date(timeIntervalSince1970: 1_800_000_000), actorUID: 0, actorName: "ünïcödé 日本語", authenticatedAs: nil,
        action: "import", target: "a/b \"c\"", revBefore: nil, revAfter: 0, result: .failed, detail: "{\"k\":\"v\\n\"}")
    let entries = [fullEntry, sparseEntry, unicode]
    #expect(try decodeExport(try AuditEntry.exportJSON(entries)) == entries)
}

@Test func exportJSONOfNoEntriesDecodesToNoEntries() throws {
    let data = try AuditEntry.exportJSON([])
    #expect(try decodeExport(data).isEmpty)
    #expect(String(decoding: data, as: UTF8.self).hasPrefix("["))
}

@Test func exportJSONIsDeterministic() throws {
    let entries = [fullEntry, sparseEntry]
    #expect(try AuditEntry.exportJSON(entries) == AuditEntry.exportJSON(entries))
}

@Test func exportJSONRoundTripsEveryResult() throws {
    let entries = AuditResult.allCases.enumerated().map { index, result in
        AuditEntry(
            seq: Int64(index), at: Date(timeIntervalSince1970: 1_700_000_000 + Double(index)), actorUID: 1, actorName: "u",
            authenticatedAs: nil, action: "x", target: nil, revBefore: nil, revAfter: nil, result: result, detail: "{}")
    }
    #expect(entries.count == 3)
    #expect(try decodeExport(try AuditEntry.exportJSON(entries)) == entries)
}
