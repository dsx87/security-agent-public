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

@Test func emptyRoundTrips() throws {
    #expect(roundTrip(Empty()) != nil)
}
