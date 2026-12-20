import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing

private let k1 = key("a.example.com")

private func opened(
    _ agg: inout FlowAggregator, _ n: Int, _ k: FlowKey = k1, _ outcome: FlowOutcome = .allowed, at seconds: Int = 0
) {
    agg.flowOpened(id: flowID(n), key: k, outcome: outcome, at: ts(seconds))
}

// MARK: - Bytes

@Test func countsBytesAsDifferenceOfCumulativeTotals() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(1), totalIn: 100, totalOut: 50, at: ts(1))
    agg.statistics(id: flowID(1), totalIn: 300, totalOut: 80, at: ts(2))
    let s = index(agg.drain())[k1]
    #expect(s?.bytesIn == 300)
    #expect(s?.bytesOut == 80)
}

@Test func bytesAcrossDrainsAreIncrementsNotTotals() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(1), totalIn: 100, totalOut: 50, at: ts(1))
    let first = index(agg.drain())[k1]
    agg.statistics(id: flowID(1), totalIn: 300, totalOut: 80, at: ts(2))
    let second = index(agg.drain())[k1]
    #expect(first?.bytesIn == 100)
    #expect(first?.bytesOut == 50)
    #expect(second?.bytesIn == 200)
    #expect(second?.bytesOut == 30)
}

@Test func closeAddsTheRemainingBytes() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(1), totalIn: 100, totalOut: 50, at: ts(1))
    agg.flowClosed(id: flowID(1), totalIn: 250, totalOut: 90, at: ts(2))
    let s = index(agg.drain())[k1]
    #expect(s?.bytesIn == 250)
    #expect(s?.bytesOut == 90)
}

@Test func closeWithoutEarlierStatisticsCountsTheFullTotals() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.flowClosed(id: flowID(1), totalIn: 40, totalOut: 10, at: ts(1))
    let s = index(agg.drain())[k1]
    #expect(s?.bytesIn == 40)
    #expect(s?.bytesOut == 10)
}

@Test func repeatedIdenticalTotalsAddNothing() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    for i in 1...5 { agg.statistics(id: flowID(1), totalIn: 70, totalOut: 20, at: ts(i)) }
    agg.flowClosed(id: flowID(1), totalIn: 70, totalOut: 20, at: ts(6))
    let s = index(agg.drain())[k1]
    #expect(s?.bytesIn == 70)
    #expect(s?.bytesOut == 20)
}

@Test func twoFlowsOnOneKeyAddUpInOneDelta() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    opened(&agg, 2)
    agg.statistics(id: flowID(1), totalIn: 100, totalOut: 1, at: ts(1))
    agg.statistics(id: flowID(2), totalIn: 30, totalOut: 2, at: ts(1))
    let deltas = agg.drain()
    #expect(deltas.count == 1)
    #expect(deltas.first?.stats.bytesIn == 130)
    #expect(deltas.first?.stats.bytesOut == 3)
    #expect(deltas.first?.stats.allowedFlows == 2)
}

// MARK: - Counters that go backwards (Review Focus 5)

@Test func cumulativeCountersNeverGoNegative() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(1), totalIn: 300, totalOut: 300, at: ts(1))
    agg.statistics(id: flowID(1), totalIn: 100, totalOut: 100, at: ts(2))
    let s = index(agg.drain())[k1]
    #expect(s?.bytesIn == 300)
    #expect(s?.bytesOut == 300)
}

@Test func counterResetKeepsTheHigherBaselineAndAddsOnlyTheExcess() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(1), totalIn: 300, totalOut: 0, at: ts(1))
    agg.statistics(id: flowID(1), totalIn: 100, totalOut: 0, at: ts(2))
    agg.statistics(id: flowID(1), totalIn: 350, totalOut: 0, at: ts(3))
    #expect(index(agg.drain())[k1]?.bytesIn == 350)
}

@Test func counterResetAcrossDrainsAddsNothingThenOnlyTheExcess() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(1), totalIn: 300, totalOut: 0, at: ts(1))
    let first = totalBytes(agg.drain())
    agg.statistics(id: flowID(1), totalIn: 100, totalOut: 0, at: ts(2))
    let reset = totalBytes(agg.drain())
    agg.statistics(id: flowID(1), totalIn: 350, totalOut: 0, at: ts(3))
    let after = totalBytes(agg.drain())
    #expect(first.in == 300)
    #expect(reset.in == 0)
    #expect(after.in == 50)
}

@Test func inboundAndOutboundBaselinesAreIndependent() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(1), totalIn: 500, totalOut: 100, at: ts(1))
    agg.statistics(id: flowID(1), totalIn: 200, totalOut: 400, at: ts(2))
    let s = index(agg.drain())[k1]
    #expect(s?.bytesIn == 500)
    #expect(s?.bytesOut == 400)
}

@Test func closeWithLowerTotalsAddsNothing() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(1), totalIn: 300, totalOut: 200, at: ts(1))
    agg.flowClosed(id: flowID(1), totalIn: 10, totalOut: 5, at: ts(2))
    let s = index(agg.drain())[k1]
    #expect(s?.bytesIn == 300)
    #expect(s?.bytesOut == 200)
}

@Test func totalsAtUInt64MaxDoNotTrapAndSaturateAcrossFlows() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    opened(&agg, 2)
    agg.statistics(id: flowID(1), totalIn: .max, totalOut: .max, at: ts(1))
    agg.statistics(id: flowID(2), totalIn: .max, totalOut: .max, at: ts(1))
    agg.flowClosed(id: flowID(1), totalIn: .max, totalOut: .max, at: ts(2))
    let s = index(agg.drain())[k1]
    #expect(s?.bytesIn == .max)
    #expect(s?.bytesOut == .max)
}

// MARK: - Reports after close, unknown ids (Review Focus 5)

@Test func reportAfterCloseIsIgnored() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.flowClosed(id: flowID(1), totalIn: 100, totalOut: 100, at: ts(1))
    _ = agg.drain()
    agg.statistics(id: flowID(1), totalIn: 900, totalOut: 900, at: ts(2))
    agg.flowClosed(id: flowID(1), totalIn: 900, totalOut: 900, at: ts(3))
    #expect(agg.drain().isEmpty)
}

@Test func reportAfterCloseInTheSameDrainWindowAddsNothing() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.flowClosed(id: flowID(1), totalIn: 100, totalOut: 100, at: ts(1))
    agg.statistics(id: flowID(1), totalIn: 900, totalOut: 900, at: ts(2))
    let deltas = agg.drain()
    #expect(deltas.count == 1)
    #expect(deltas.first?.stats.bytesIn == 100)
    #expect(deltas.first?.stats.bytesOut == 100)
    #expect(deltas.first?.stats.lastSeen == ts(1))
}

@Test func reportAfterCloseDoesNotReopenTheFlowInTheDaemonView() {
    var ext = FlowAggregator()
    var daemon = FlowAggregator()
    opened(&ext, 1)
    ext.flowClosed(id: flowID(1), totalIn: 100, totalOut: 0, at: ts(1))
    daemon.merge(ext.drain())
    ext.statistics(id: flowID(1), totalIn: 5000, totalOut: 0, at: ts(2))
    daemon.merge(ext.drain())
    #expect(daemon.entries[k1]?.bytesIn == 100)
}

@Test func statisticsForAnUnknownIdCreateNothing() {
    var agg = FlowAggregator()
    agg.statistics(id: flowID(9), totalIn: 10, totalOut: 10, at: ts(1))
    #expect(agg.drain().isEmpty)
}

@Test func closeForAnUnknownIdCreatesNothing() {
    var agg = FlowAggregator()
    agg.flowClosed(id: flowID(9), totalIn: 10, totalOut: 10, at: ts(1))
    #expect(agg.drain().isEmpty)
    #expect(agg.entries.isEmpty)
}

@Test func unknownIdDoesNotChangeExistingFlows() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(9), totalIn: 10, totalOut: 10, at: ts(5))
    agg.flowClosed(id: flowID(9), totalIn: 10, totalOut: 10, at: ts(6))
    let deltas = agg.drain()
    #expect(deltas.count == 1)
    #expect(deltas.first?.stats.bytesIn == 0)
    #expect(deltas.first?.stats.lastSeen == ts(0))
}

@Test func closingTwiceCountsTheSecondCloseNowhere() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.flowClosed(id: flowID(1), totalIn: 100, totalOut: 0, at: ts(1))
    agg.flowClosed(id: flowID(1), totalIn: 400, totalOut: 0, at: ts(2))
    #expect(index(agg.drain())[k1]?.bytesIn == 100)
}

// MARK: - Outcomes

@Test func outcomesCountedSeparately() {
    var agg = FlowAggregator()
    opened(&agg, 1, k1, .allowed)
    opened(&agg, 2, k1, .blocked)
    opened(&agg, 3, k1, .wouldBlock)
    opened(&agg, 4, k1, .wouldBlock)
    let s = index(agg.drain())[k1]
    #expect(s?.allowedFlows == 1)
    #expect(s?.blockedFlows == 1)
    #expect(s?.wouldBlockFlows == 2)
}

@Test func outcomeIsCountedOnceAtOpenNotAtStatisticsOrClose() {
    var agg = FlowAggregator()
    opened(&agg, 1, k1, .blocked)
    agg.statistics(id: flowID(1), totalIn: 1, totalOut: 1, at: ts(1))
    agg.statistics(id: flowID(1), totalIn: 2, totalOut: 2, at: ts(2))
    agg.flowClosed(id: flowID(1), totalIn: 3, totalOut: 3, at: ts(3))
    let s = index(agg.drain())[k1]
    #expect(s?.blockedFlows == 1)
    #expect(s?.allowedFlows == 0)
    #expect(s?.wouldBlockFlows == 0)
}

@Test func outcomesOnDifferentKeysStayOnTheirKeys() {
    var agg = FlowAggregator()
    let other = key("b.example.com")
    opened(&agg, 1, k1, .allowed)
    opened(&agg, 2, other, .blocked)
    let byKey = index(agg.drain())
    #expect(byKey[k1]?.allowedFlows == 1)
    #expect(byKey[k1]?.blockedFlows == 0)
    #expect(byKey[other]?.blockedFlows == 1)
    #expect(byKey[other]?.allowedFlows == 0)
}

@Test func keysDifferingOnlyInPortTransportOrDirectionStaySeparate() {
    var agg = FlowAggregator()
    let variants = [
        k1, key("a.example.com", port: 80), key("a.example.com", transport: .udp),
        key("a.example.com", direction: .inbound), key("a.example.com", origin: origin("wget")),
    ]
    for (i, k) in variants.enumerated() { opened(&agg, i, k) }
    let byKey = index(agg.drain())
    #expect(byKey.count == variants.count)
    for k in variants { #expect(byKey[k]?.allowedFlows == 1) }
}

// MARK: - Drain

@Test func drainReturnsDeltasOnceThenEmpty() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    agg.statistics(id: flowID(1), totalIn: 10, totalOut: 5, at: ts(1))
    let first = agg.drain()
    #expect(first.count == 1)
    #expect(agg.drain().isEmpty)
}

@Test func drainOnAFreshAggregatorIsEmpty() {
    var agg = FlowAggregator()
    #expect(agg.drain().isEmpty)
}

@Test func drainReturnsOneDeltaPerKey() {
    var agg = FlowAggregator()
    let k2 = key("b.example.com")
    opened(&agg, 1, k1)
    opened(&agg, 2, k2)
    opened(&agg, 3, k1)
    let deltas = agg.drain()
    #expect(deltas.count == 2)
    #expect(Set(deltas.map(\.key)) == [k1, k2])
}

@Test func deltaAfterDrainHoldsOnlyWhatAccumulatedSince() {
    var agg = FlowAggregator()
    opened(&agg, 1, k1, .blocked)
    agg.statistics(id: flowID(1), totalIn: 100, totalOut: 40, at: ts(1))
    _ = agg.drain()
    agg.statistics(id: flowID(1), totalIn: 130, totalOut: 45, at: ts(2))
    let s = index(agg.drain())[k1]
    #expect(s?.bytesIn == 30)
    #expect(s?.bytesOut == 5)
    #expect(s?.blockedFlows == 0)
}

@Test func flowStaysTrackedAcrossDrains() {
    var agg = FlowAggregator()
    opened(&agg, 1)
    _ = agg.drain()
    agg.flowClosed(id: flowID(1), totalIn: 77, totalOut: 0, at: ts(1))
    #expect(index(agg.drain())[k1]?.bytesIn == 77)
}

@Test func deltaSeenRangeCoversOpenStatisticsAndClose() {
    var agg = FlowAggregator()
    opened(&agg, 1, k1, .allowed, at: 10)
    agg.statistics(id: flowID(1), totalIn: 5, totalOut: 0, at: ts(20))
    agg.flowClosed(id: flowID(1), totalIn: 9, totalOut: 0, at: ts(30))
    let s = index(agg.drain())[k1]
    #expect(s?.firstSeen == ts(10))
    #expect(s?.lastSeen == ts(30))
}

@Test func deltaSeenRangeCoversOnlyTheEventsInThatDelta() {
    var agg = FlowAggregator()
    opened(&agg, 1, k1, .allowed, at: 10)
    agg.statistics(id: flowID(1), totalIn: 5, totalOut: 0, at: ts(20))
    _ = agg.drain()
    agg.statistics(id: flowID(1), totalIn: 8, totalOut: 0, at: ts(50))
    agg.statistics(id: flowID(1), totalIn: 9, totalOut: 0, at: ts(60))
    let s = index(agg.drain())[k1]
    #expect(s?.firstSeen == ts(50))
    #expect(s?.lastSeen == ts(60))
}

@Test func openOnlyDeltaHasZeroBytesAndTheOpenTime() {
    var agg = FlowAggregator()
    opened(&agg, 1, k1, .allowed, at: 42)
    let s = index(agg.drain())[k1]
    #expect(s == stats(allowed: 1, first: ts(42), last: ts(42)))
}

// MARK: - Caps, extension side (pending deltas)

@Test func perOriginCapFoldsIntoOther() {
    var agg = FlowAggregator(perOriginLimit: 2)
    let e1 = key("one.example.com"), e2 = key("two.example.com"), e3 = key("three.example.com")
    opened(&agg, 1, e1)
    opened(&agg, 2, e2)
    opened(&agg, 3, e3)
    let byKey = index(agg.drain())
    #expect(Set(byKey.keys) == [e1, e2, foldedKey(of: e3)])
    #expect(byKey[foldedKey(of: e3)]?.allowedFlows == 1)
    #expect(byKey[e3] == nil)
}

@Test func foldedKeysKeepTheOriginAndTheOriginalOne() {
    var agg = FlowAggregator(perOriginLimit: 1)
    let o = origin("curl", app: "Safari")
    opened(&agg, 1, key("one.example.com", origin: o))
    opened(&agg, 2, key("two.example.com", origin: o))
    let folded = agg.drain().map(\.key).filter { $0.endpoint == otherEndpoint }
    #expect(folded.count == 1)
    #expect(folded.first?.origin == o)
}

@Test func foldedKeyUsesPortZeroAndKeepsTransportAndDirection() {
    var agg = FlowAggregator(perOriginLimit: 1)
    opened(&agg, 1, key("one.example.com"))
    opened(&agg, 2, key("two.example.com", port: 5353, transport: .udp, direction: .inbound))
    let folded = agg.drain().map(\.key).filter { $0.endpoint == otherEndpoint }
    #expect(folded.count == 1)
    #expect(folded.first?.port == 0)
    #expect(folded.first?.transport == .udp)
    #expect(folded.first?.direction == .inbound)
}

@Test func foldedFlowsAccumulateUnderOneOtherKey() {
    var agg = FlowAggregator(perOriginLimit: 1)
    opened(&agg, 1, key("one.example.com"))
    opened(&agg, 2, key("two.example.com"))
    opened(&agg, 3, key("three.example.com"), .blocked)
    let byKey = index(agg.drain())
    #expect(byKey.count == 2)
    let other = byKey[foldedKey(of: key("x"))]
    #expect(other?.allowedFlows == 1)
    #expect(other?.blockedFlows == 1)
}

@Test func bytesOfAFoldedFlowLandUnderTheOtherKey() {
    var agg = FlowAggregator(perOriginLimit: 1)
    let kept = key("one.example.com"), extra = key("two.example.com")
    opened(&agg, 1, kept)
    opened(&agg, 2, extra)
    agg.statistics(id: flowID(2), totalIn: 70, totalOut: 7, at: ts(1))
    agg.flowClosed(id: flowID(2), totalIn: 90, totalOut: 9, at: ts(2))
    let byKey = index(agg.drain())
    #expect(byKey[foldedKey(of: extra)]?.bytesIn == 90)
    #expect(byKey[foldedKey(of: extra)]?.bytesOut == 9)
    #expect(byKey[kept]?.bytesIn == 0)
}

@Test func existingKeyKeepsAccumulatingWhenTheOriginIsAtItsCap() {
    var agg = FlowAggregator(perOriginLimit: 2)
    let e1 = key("one.example.com"), e2 = key("two.example.com")
    opened(&agg, 1, e1)
    opened(&agg, 2, e2)
    opened(&agg, 3, key("three.example.com"))
    opened(&agg, 4, e1)
    let byKey = index(agg.drain())
    #expect(byKey[e1]?.allowedFlows == 2)
    #expect(byKey[e2]?.allowedFlows == 1)
}

@Test func perOriginCapCountsEachOriginSeparately() {
    var agg = FlowAggregator(perOriginLimit: 1)
    let a = origin("curl"), b = origin("wget")
    let keys = [
        key("one.example.com", origin: a), key("one.example.com", origin: b),
        key("two.example.com", origin: a), key("two.example.com", origin: b),
    ]
    for (i, k) in keys.enumerated() { opened(&agg, i, k) }
    let got = Set(agg.drain().map(\.key))
    #expect(got == [keys[0], keys[1], foldedKey(of: keys[2]), foldedKey(of: keys[3])])
}

@Test func perOriginCapResetsAfterDrainBecausePendingIsEmpty() {
    var agg = FlowAggregator(perOriginLimit: 1)
    opened(&agg, 1, key("one.example.com"))
    opened(&agg, 2, key("two.example.com"))
    _ = agg.drain()
    let fresh = key("three.example.com")
    opened(&agg, 3, fresh)
    #expect(agg.drain().map(\.key) == [fresh])
}

@Test func perOriginCapNeverExceededOverManyEndpoints() {
    var agg = FlowAggregator(perOriginLimit: 5)
    for i in 0..<100 { opened(&agg, i, key("host\(i).example.com")) }
    let keys = agg.drain().map(\.key)
    #expect(keys.filter { $0.endpoint != otherEndpoint }.count == 5)
    #expect(keys.count == 6)
    #expect(index(agg.drain()).isEmpty)
}

@Test func globalCapEvictsLeastRecentlySeen() {
    var agg = FlowAggregator(globalLimit: 3)
    let a = key("a", origin: origin("a")), b = key("b", origin: origin("b"))
    let c = key("c", origin: origin("c")), d = key("d", origin: origin("d"))
    opened(&agg, 1, a, .allowed, at: 1)
    opened(&agg, 2, b, .allowed, at: 2)
    opened(&agg, 3, c, .allowed, at: 3)
    agg.statistics(id: flowID(1), totalIn: 10, totalOut: 0, at: ts(4))
    opened(&agg, 4, d, .allowed, at: 5)
    let got = index(agg.drain())
    #expect(Set(got.keys) == [a, c, d])
}

@Test func globalCapKeepsTheMostRecentKeysWhenFlowsOnlyOpen() {
    var agg = FlowAggregator(globalLimit: 3)
    var keys: [FlowKey] = []
    for i in 0..<10 {
        let k = key("h", origin: origin("proc\(i)"))
        keys.append(k)
        opened(&agg, i, k, .allowed, at: i)
    }
    #expect(Set(agg.drain().map(\.key)) == Set(keys.suffix(3)))
}

@Test func globalCapNeverExceededUnderManyKeys() {
    var agg = FlowAggregator(perOriginLimit: 4, globalLimit: 7)
    for i in 0..<200 {
        opened(&agg, i, key("host\(i % 13).example.com", origin: origin("proc\(i % 5)")), .allowed, at: i)
        agg.statistics(id: flowID(i), totalIn: UInt64(i), totalOut: 0, at: ts(i))
    }
    #expect(agg.drain().count <= 7)
}

@Test func openFlowLimitEvictsTheOldestOpenFlowAndIgnoresItsLaterReports() {
    var agg = FlowAggregator(openFlowLimit: 2)
    let ka = key("a", origin: origin("a")), kb = key("b", origin: origin("b")), kc = key("c", origin: origin("c"))
    opened(&agg, 1, ka)
    opened(&agg, 2, kb)
    opened(&agg, 3, kc)
    agg.statistics(id: flowID(1), totalIn: 999, totalOut: 999, at: ts(1))
    agg.flowClosed(id: flowID(1), totalIn: 999, totalOut: 999, at: ts(2))
    agg.statistics(id: flowID(2), totalIn: 20, totalOut: 0, at: ts(1))
    agg.statistics(id: flowID(3), totalIn: 30, totalOut: 0, at: ts(1))
    let byKey = index(agg.drain())
    #expect(byKey[ka]?.bytesIn == 0)
    #expect(byKey[ka]?.bytesOut == 0)
    #expect(byKey[kb]?.bytesIn == 20)
    #expect(byKey[kc]?.bytesIn == 30)
}

@Test func evictedFlowReportingAfterADrainStillCreatesNothing() {
    var agg = FlowAggregator(openFlowLimit: 1)
    opened(&agg, 1, key("a", origin: origin("a")))
    opened(&agg, 2, key("b", origin: origin("b")))
    _ = agg.drain()
    agg.statistics(id: flowID(1), totalIn: 500, totalOut: 500, at: ts(5))
    #expect(agg.drain().isEmpty)
}

@Test func closedFlowsFreeTheirOpenFlowSlot() {
    var agg = FlowAggregator(openFlowLimit: 2)
    let kb = key("b", origin: origin("b")), kc = key("c", origin: origin("c"))
    opened(&agg, 1, key("a", origin: origin("a")))
    agg.flowClosed(id: flowID(1), totalIn: 0, totalOut: 0, at: ts(1))
    opened(&agg, 2, kb)
    opened(&agg, 3, kc)
    agg.statistics(id: flowID(2), totalIn: 20, totalOut: 0, at: ts(2))
    agg.statistics(id: flowID(3), totalIn: 30, totalOut: 0, at: ts(2))
    let byKey = index(agg.drain())
    #expect(byKey[kb]?.bytesIn == 20)
    #expect(byKey[kc]?.bytesIn == 30)
}

@Test func openFlowLimitOfOneKeepsOnlyTheNewestFlow() {
    var agg = FlowAggregator(openFlowLimit: 1)
    let ka = key("a", origin: origin("a")), kb = key("b", origin: origin("b"))
    opened(&agg, 1, ka)
    opened(&agg, 2, kb)
    agg.statistics(id: flowID(1), totalIn: 5, totalOut: 0, at: ts(1))
    agg.statistics(id: flowID(2), totalIn: 6, totalOut: 0, at: ts(1))
    let byKey = index(agg.drain())
    #expect(byKey[ka]?.bytesIn == 0)
    #expect(byKey[kb]?.bytesIn == 6)
}

// MARK: - Daemon side (merge, entries)

@Test func entriesAreEmptyBeforeAnyMerge() {
    #expect(FlowAggregator().entries.isEmpty)
}

@Test func mergeAddsDeltasIntoEntries() {
    var daemon = FlowAggregator()
    daemon.merge([delta(k1, stats(out: 5, in: 10, allowed: 1, first: ts(1), last: ts(2)))])
    daemon.merge([delta(k1, stats(out: 1, in: 2, blocked: 3, wouldBlock: 4, first: ts(5), last: ts(9)))])
    #expect(daemon.entries[k1] == stats(out: 6, in: 12, allowed: 1, blocked: 3, wouldBlock: 4, first: ts(1), last: ts(9)))
}

@Test func mergeKeepsEarliestFirstSeenAndLatestLastSeenWhenDeltasArriveOutOfOrder() {
    var daemon = FlowAggregator()
    daemon.merge([delta(k1, stats(first: ts(50), last: ts(60)))])
    daemon.merge([delta(k1, stats(first: ts(10), last: ts(20)))])
    #expect(daemon.entries[k1]?.firstSeen == ts(10))
    #expect(daemon.entries[k1]?.lastSeen == ts(60))
}

@Test func mergeOfSeveralDeltasForOneKeyInOneCallSumsThem() {
    var daemon = FlowAggregator()
    daemon.merge([delta(k1, stats(in: 3)), delta(k1, stats(in: 4))])
    #expect(daemon.entries[k1]?.bytesIn == 7)
}

@Test func mergingTheSameDeltaTwiceAddsItTwice() {
    var daemon = FlowAggregator()
    let d = delta(k1, stats(in: 10, allowed: 1))
    daemon.merge([d])
    daemon.merge([d])
    #expect(daemon.entries[k1]?.bytesIn == 20)
    #expect(daemon.entries[k1]?.allowedFlows == 2)
}

@Test func mergeReturnsTheDeltaKeysInOrderWhenNothingFolds() {
    var daemon = FlowAggregator()
    let k1 = key("a.example"), k2 = key("b.example")
    #expect(daemon.merge([delta(k2, stats(in: 1)), delta(k1, stats(in: 1)), delta(k2, stats(in: 1))]) == [k2, k1, k2])
}

@Test func mergeReturnsTheFoldKeyForADeltaFoldedByThePerOriginCap() {
    var daemon = FlowAggregator(perOriginLimit: 1)
    let named = key("a.example"), over = key("b.example", port: 8080)
    let returned = daemon.merge([delta(named, stats(in: 1)), delta(over, stats(in: 2))])
    #expect(returned == [named, foldedKey(of: over)])
    #expect(daemon.entries[foldedKey(of: over)]?.bytesIn == 2)
    #expect(daemon.entries[over] == nil)
}

@Test func mergeReturnsTheFoldKeyForADeltaThatArrivesAlreadyFolded() {
    var daemon = FlowAggregator()
    let folded = foldedKey(of: key("a.example"))
    #expect(daemon.merge([delta(folded, stats(in: 1))]) == [folded])
}

@Test func mergeReturnsTheDeltaKeyForAnExistingKeyEvenWhenItsOriginIsAtTheCap() {
    var daemon = FlowAggregator(perOriginLimit: 1)
    let named = key("a.example")
    daemon.merge([delta(named, stats(in: 1))])
    #expect(daemon.merge([delta(named, stats(in: 1))]) == [named])
}

@Test func mergeOfAnEmptyListReturnsNoKeys() {
    var daemon = FlowAggregator()
    #expect(daemon.merge([]).isEmpty)
}

@Test func mergeOfAnEmptyListChangesNothing() {
    var daemon = FlowAggregator()
    daemon.merge([delta(k1, stats(in: 10))])
    daemon.merge([])
    #expect(daemon.entries == [k1: stats(in: 10)])
}

@Test func mergeSaturatesAtUInt64Max() {
    var daemon = FlowAggregator()
    let big = stats(out: .max, in: .max, allowed: .max, blocked: .max, wouldBlock: .max)
    daemon.merge([delta(k1, big)])
    daemon.merge([delta(k1, stats(out: 1, in: 1, allowed: 1, blocked: 1, wouldBlock: 1))])
    daemon.merge([delta(k1, big)])
    #expect(daemon.entries[k1] == stats(out: .max, in: .max, allowed: .max, blocked: .max, wouldBlock: .max))
}

@Test func mergingDrainedDeltasReproducesTheExtensionTotals() {
    var ext = FlowAggregator()
    var daemon = FlowAggregator()
    opened(&ext, 1, k1, .allowed, at: 1)
    ext.statistics(id: flowID(1), totalIn: 100, totalOut: 10, at: ts(2))
    daemon.merge(ext.drain())
    ext.statistics(id: flowID(1), totalIn: 400, totalOut: 40, at: ts(3))
    opened(&ext, 2, k1, .blocked, at: 4)
    daemon.merge(ext.drain())
    ext.flowClosed(id: flowID(1), totalIn: 450, totalOut: 45, at: ts(5))
    daemon.merge(ext.drain())
    #expect(daemon.entries == [k1: stats(out: 45, in: 450, allowed: 1, blocked: 1, first: ts(1), last: ts(5))])
}

@Test func daemonPerOriginCapFoldsIntoOther() {
    var daemon = FlowAggregator(perOriginLimit: 2)
    let e1 = key("one.example.com"), e2 = key("two.example.com"), e3 = key("three.example.com")
    daemon.merge([delta(e1, stats(in: 1)), delta(e2, stats(in: 2)), delta(e3, stats(in: 3))])
    #expect(Set(daemon.entries.keys) == [e1, e2, foldedKey(of: e3)])
    #expect(daemon.entries[foldedKey(of: e3)]?.bytesIn == 3)
}

@Test func daemonFoldsLaterEndpointsIntoTheSameOtherEntryAndStillUpdatesExistingKeys() {
    var daemon = FlowAggregator(perOriginLimit: 2)
    let e1 = key("one.example.com")
    daemon.merge([delta(e1, stats(in: 1)), delta(key("two.example.com"), stats(in: 2))])
    daemon.merge([delta(key("three.example.com"), stats(in: 3))])
    daemon.merge([delta(key("four.example.com"), stats(in: 4)), delta(e1, stats(in: 10))])
    #expect(daemon.entries.count == 3)
    #expect(daemon.entries[foldedKey(of: e1)]?.bytesIn == 7)
    #expect(daemon.entries[e1]?.bytesIn == 11)
}

@Test func daemonDeltaAlreadyUnderOtherMergesIntoTheFoldKey() {
    var daemon = FlowAggregator(perOriginLimit: 1)
    let e1 = key("one.example.com")
    daemon.merge([delta(e1, stats(in: 1))])
    daemon.merge([delta(key("two.example.com"), stats(in: 2))])
    daemon.merge([delta(foldedKey(of: e1), stats(in: 5))])
    #expect(daemon.entries.count == 2)
    #expect(daemon.entries[foldedKey(of: e1)]?.bytesIn == 7)
}

@Test func daemonPerOriginCapCountsEachOriginSeparately() {
    var daemon = FlowAggregator(perOriginLimit: 1)
    let a = origin("curl"), b = origin("wget")
    let keys = [
        key("one.example.com", origin: a), key("one.example.com", origin: b),
        key("two.example.com", origin: a), key("two.example.com", origin: b),
    ]
    daemon.merge(keys.map { delta($0, stats(in: 1)) })
    #expect(Set(daemon.entries.keys) == [keys[0], keys[1], foldedKey(of: keys[2]), foldedKey(of: keys[3])])
}

@Test func daemonGlobalCapEvictsLeastRecentlySeen() {
    var daemon = FlowAggregator(globalLimit: 3)
    let a = key("a", origin: origin("a")), b = key("b", origin: origin("b"))
    let c = key("c", origin: origin("c")), d = key("d", origin: origin("d"))
    daemon.merge([delta(a, stats(first: ts(1), last: ts(1))), delta(b, stats(first: ts(2), last: ts(2)))])
    daemon.merge([delta(c, stats(first: ts(3), last: ts(3)))])
    daemon.merge([delta(a, stats(in: 1, first: ts(4), last: ts(4)))])
    daemon.merge([delta(d, stats(first: ts(5), last: ts(5)))])
    #expect(Set(daemon.entries.keys) == [a, c, d])
    #expect(daemon.entries[a]?.bytesIn == 1)
}

@Test func daemonMergeIntoAnExistingKeyAtTheGlobalCapEvictsNothing() {
    var daemon = FlowAggregator(globalLimit: 2)
    let a = key("a", origin: origin("a")), b = key("b", origin: origin("b"))
    daemon.merge([delta(a, stats(in: 1, first: ts(1), last: ts(1))), delta(b, stats(in: 1, first: ts(2), last: ts(2)))])
    daemon.merge([delta(a, stats(in: 1, first: ts(3), last: ts(3)))])
    #expect(Set(daemon.entries.keys) == [a, b])
    #expect(daemon.entries[a]?.bytesIn == 2)
}

@Test func daemonGlobalCapNeverExceededUnderManyKeys() {
    var daemon = FlowAggregator(perOriginLimit: 3, globalLimit: 6)
    for i in 0..<300 {
        daemon.merge([delta(key("h\(i % 11)", origin: origin("p\(i % 7)")), stats(in: 1, first: ts(i), last: ts(i)))])
        #expect(daemon.entries.count <= 6)
    }
}

// MARK: - Wire format

@Test func deltaRoundTripsThroughJSON() throws {
    let o = origin("curl", app: "Safari")
    let original = [
        delta(key("a.example.com", port: 8443, transport: .udp, direction: .inbound, origin: o),
              stats(out: .max, in: 7, allowed: 1, blocked: 2, wouldBlock: 3, first: ts(100), last: ts(200))),
        delta(key("(other)", port: 0), stats()),
    ]
    let data = try JSONEncoder().encode(original)
    let decoded = try JSONDecoder().decode([FlowDelta].self, from: data)
    #expect(decoded.map(\.key) == original.map(\.key))
    #expect(decoded.map(\.stats) == original.map(\.stats))
}

@Test func outcomeRawValuesAreStable() {
    #expect(FlowOutcome.allowed.rawValue == "allowed")
    #expect(FlowOutcome.blocked.rawValue == "blocked")
    #expect(FlowOutcome.wouldBlock.rawValue == "wouldBlock")
}

// MARK: - Generic key table over file keys

private func fileOrigin(_ name: String) -> FlowOrigin { FlowOrigin(process: process(name), app: nil) }

private func fileKey(_ path: String, _ op: FileOp = .read, origin: FlowOrigin = fileOrigin("cat")) -> FileKey {
    FileKey(origin: origin, path: path, op: op)
}

private func fileStats(
    _ count: UInt64, _ wouldBlock: UInt64 = 0, sensitive: UInt64 = 0, first: Int = 0, last: Int? = nil
) -> FileStats {
    FileStats(count: count, wouldBlock: wouldBlock, sensitive: sensitive, firstSeen: ts(first), lastSeen: ts(last ?? first))
}

@Test func foldKeepsSensitiveCount() {
    var table = KeyTable<FileKey, FileStats>(perOriginLimit: 2, globalLimit: 100)
    table.add(fileStats(1, sensitive: 1, first: 10), to: fileKey("/a"))
    table.add(fileStats(2, first: 11), to: fileKey("/b"))
    table.add(fileStats(4, sensitive: 4, first: 12), to: fileKey("/c"))
    table.add(fileStats(8, sensitive: 3, first: 9, last: 20), to: fileKey("/d"))
    table.add(fileStats(16, sensitive: 16, first: 13), to: fileKey("/e", .write))
    table.add(fileStats(32, sensitive: 5, first: 14), to: fileKey("(other)"))
    table.add(fileStats(64, sensitive: 2, first: 15), to: fileKey("/a"))
    #expect(table.stats == [
        fileKey("/a"): fileStats(65, sensitive: 3, first: 10, last: 15),
        fileKey("/b"): fileStats(2, first: 11),
        fileKey("(other)"): fileStats(44, sensitive: 12, first: 9, last: 20),
        fileKey("(other)", .write): fileStats(16, sensitive: 16, first: 13),
    ])
}

@Test func foldedSensitiveCountSurvivesADrain() {
    var table = KeyTable<FileKey, FileStats>(perOriginLimit: 1, globalLimit: 100)
    table.add(fileStats(1, first: 1), to: fileKey("/a"))
    table.add(fileStats(1, sensitive: 1, first: 2), to: fileKey("/b"))
    table.add(fileStats(1, sensitive: 1, first: 3), to: fileKey("/c"))
    let drained = Dictionary(uniqueKeysWithValues: table.drain().map { ($0.key, $0.stats) })
    #expect(drained[fileKey("(other)")]?.sensitive == 2)
    #expect(drained[fileKey("/a")]?.sensitive == 0)
}

@Test func fileStatsMergeSaturatesSensitive() {
    var stats = fileStats(1, sensitive: .max - 1)
    stats.merge(fileStats(1, sensitive: 5))
    #expect(stats.sensitive == .max)
    stats.merge(fileStats(1, sensitive: 1))
    #expect(stats.sensitive == .max)
}

@Test func fileStatsSensitiveDefaultsToZero() {
    #expect(FileStats(count: 1, wouldBlock: 0, firstSeen: ts(0), lastSeen: ts(0)).sensitive == 0)
}

@Test func foldKeepsWouldBlock() {
    var table = KeyTable<FileKey, FileStats>(perOriginLimit: 2, globalLimit: 100)
    table.add(fileStats(1, 1, first: 10), to: fileKey("/a"))
    table.add(fileStats(2, 0, first: 11), to: fileKey("/b"))
    table.add(fileStats(4, 1, first: 12), to: fileKey("/c"))
    table.add(fileStats(8, 1, first: 9, last: 20), to: fileKey("/d"))
    table.add(fileStats(16, 0, first: 13), to: fileKey("/e", .write))
    table.add(fileStats(32, 4, first: 14), to: fileKey("(other)"))
    table.add(fileStats(64, 0, first: 15), to: fileKey("/a"))
    #expect(table.stats == [
        fileKey("/a"): fileStats(65, 1, first: 10, last: 15),
        fileKey("/b"): fileStats(2, 0, first: 11),
        fileKey("(other)"): fileStats(44, 6, first: 9, last: 20),
        fileKey("(other)", .write): fileStats(16, 0, first: 13),
    ], "past the per-origin cap rows fold into (origin, (other), op) and keep their summed count and would-block")
}

@Test func fileFoldReturnsTheSlotTheStatsLandedIn() {
    var table = KeyTable<FileKey, FileStats>(perOriginLimit: 1, globalLimit: 100)
    #expect(table.add(fileStats(1), to: fileKey("/a")) == fileKey("/a"))
    #expect(table.add(fileStats(1), to: fileKey("/b", .delete)) == fileKey("(other)", .delete))
    #expect(table.add(fileStats(1), to: fileKey("/a")) == fileKey("/a"))
}

@Test func fileFoldQuotaIsPerOriginAndSpansOps() {
    var table = KeyTable<FileKey, FileStats>(perOriginLimit: 1, globalLimit: 100)
    let other = fileOrigin("ssh")
    table.add(fileStats(1), to: fileKey("/a", .read))
    table.add(fileStats(1), to: fileKey("/a", .write))
    table.add(fileStats(1), to: fileKey("/x", origin: other))
    #expect(Set(table.stats.keys) == [fileKey("/a"), fileKey("(other)", .write), fileKey("/x", origin: other)])
}

@Test func fileTableEvictsLeastRecentlySeenPastTheGlobalCap() {
    var table = KeyTable<FileKey, FileStats>(perOriginLimit: 100, globalLimit: 2)
    table.add(fileStats(1, first: 5), to: fileKey("/old"))
    table.add(fileStats(1, first: 9), to: fileKey("/newer"))
    table.add(fileStats(1, first: 7), to: fileKey("/middle"))
    #expect(Set(table.stats.keys) == [fileKey("/newer"), fileKey("/middle")])
}

@Test func fileTableDrainReturnsRowsOnceAndKeepsItsLimits() {
    var table = KeyTable<FileKey, FileStats>(perOriginLimit: 1, globalLimit: 7)
    table.add(fileStats(1, 1, first: 3), to: fileKey("/a"))
    table.add(fileStats(2, 0, first: 4), to: fileKey("/b"))
    let rows = table.drain()
    #expect(Dictionary(uniqueKeysWithValues: rows.map { ($0.key, $0.stats) }) == [
        fileKey("/a"): fileStats(1, 1, first: 3), fileKey("(other)"): fileStats(2, 0, first: 4),
    ])
    #expect(table.drain().isEmpty)
    #expect(table.perOriginLimit == 1 && table.globalLimit == 7)
    table.add(fileStats(1, first: 5), to: fileKey("/z"))
    #expect(Set(table.stats.keys) == [fileKey("/z")], "the per-origin count starts again after a drain")
}

@Test func fileStatsMergeSaturatesAndKeepsTheSeenRange() {
    var stats = fileStats(.max - 1, .max, first: 10, last: 20)
    stats.merge(fileStats(5, 5, first: 4, last: 15))
    #expect(stats == FileStats(count: .max, wouldBlock: .max, firstSeen: ts(4), lastSeen: ts(20)))
}

// MARK: - Row wire shape

@Test func flowDeltaWireShapeIsUnchanged() throws {
    let json = """
        {"key":{"origin":{"process":{"isPlatform":false,"path":"/usr/bin/curl","uid":501}},"endpoint":"e.example",
        "port":443,"transport":"tcp","direction":"outbound"},
        "stats":{"bytesOut":1,"bytesIn":2,"allowedFlows":3,"blockedFlows":4,"wouldBlockFlows":5,"firstSeen":100,"lastSeen":200}}
        """
    let decoded = try JSONDecoder().decode(FlowDelta.self, from: Data(json.utf8))
    var curl = ProcessIdentity.unknown(uid: 501)
    curl.path = "/usr/bin/curl"
    #expect(decoded == FlowDelta(
        key: FlowKey(origin: FlowOrigin(process: curl, app: nil), endpoint: "e.example", port: 443, transport: .tcp, direction: .outbound),
        stats: FlowStats(
            bytesOut: 1, bytesIn: 2, allowedFlows: 3, blockedFlows: 4, wouldBlockFlows: 5,
            firstSeen: Date(timeIntervalSinceReferenceDate: 100), lastSeen: Date(timeIntervalSinceReferenceDate: 200))))
    let encoded = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(decoded)) as? [String: Any])
    #expect(Set(encoded.keys) == ["key", "stats"])
    let stats = try #require(encoded["stats"] as? [String: Any])
    #expect(Set(stats.keys) == ["bytesOut", "bytesIn", "allowedFlows", "blockedFlows", "wouldBlockFlows", "firstSeen", "lastSeen"])
    let key = try #require(encoded["key"] as? [String: Any])
    #expect(Set(key.keys) == ["origin", "endpoint", "port", "transport", "direction"])
}

@Test func fileRowRoundTripsAsKeyAndStats() throws {
    let row = FileRow(key: fileKey("/Users/alice/a", .rename), stats: fileStats(3, 2, sensitive: 1, first: 5, last: 9))
    let data = try JSONEncoder().encode(row)
    #expect(try JSONDecoder().decode(FileRow.self, from: data) == row)
    let object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    #expect(Set(object.keys) == ["key", "stats"])
    let key = try #require(object["key"] as? [String: Any])
    #expect(Set(key.keys) == ["origin", "path", "op"])
    #expect(key["op"] as? String == "rename")
    let stats = try #require(object["stats"] as? [String: Any])
    #expect(Set(stats.keys) == ["count", "wouldBlock", "sensitive", "firstSeen", "lastSeen"])
    #expect(stats["sensitive"] as? Int == 1)
}

@Test func launchedByIsPartOfAFileKeysIdentity() {
    var origin = fileOrigin("rm")
    let plain = FileKey(origin: origin, path: "/a", op: .delete)
    origin.launchedBy = process("claude")
    let launched = FileKey(origin: origin, path: "/a", op: .delete)
    var table = KeyTable<FileKey, FileStats>(perOriginLimit: 10, globalLimit: 10)
    table.add(fileStats(1), to: plain)
    table.add(fileStats(1), to: launched)
    #expect(table.stats.count == 2)
}
