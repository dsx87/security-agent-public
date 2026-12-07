import AgentIPC
import Foundation
import FlowAggregation
import PolicyEngine
import Testing
import FilterCore

// Wall-clock minutes are floor(Unix seconds / 60). `minute0` is the first second of a minute, so `minute0 + 59` is its
// last second and `minute0 + 60` opens the next one.
private let minute0: TimeInterval = 28_333_334 * 60

private func minuteTime(_ minute: Int, _ second: TimeInterval = 0) -> Date {
    Date(timeIntervalSince1970: minute0 + Double(minute) * 60 + second)
}

private func delta(
    _ label: String, out: UInt64 = 1, allowed: UInt64 = 3, first: Date = minuteTime(0), last: Date = minuteTime(0)
) -> FlowDelta {
    FlowDelta(
        key: Fixtures.key(endpoint: label),
        stats: FlowStats(
            bytesOut: out, bytesIn: 2, allowedFlows: allowed, blockedFlows: 0, wouldBlockFlows: 0, firstSeen: first,
            lastSeen: last))
}

private func ruleRef(_ n: UInt8, rule: String = "r1") -> RuleRef {
    RuleRef(
        policyID: UUID(uuid: (n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)), policyName: "Policy \(n)", ruleID: rule)
}

private func decision(_ label: String, kind: DecisionKind = .blocked, at: Date = minuteTime(0)) -> DecisionEvent {
    DecisionEvent(at: at, key: Fixtures.key(endpoint: label), kind: kind, rule: ruleRef(1))
}

private func report(
    at: Date = minuteTime(0), deltas: [FlowDelta] = [], decisions: [DecisionEvent] = [],
    audits: [AuditCount] = []
) -> FilterReport {
    FilterReport(at: at, deltas: deltas, decisions: decisions, auditCounts: audits)
}

/// A report in its own minute, so nothing merges into it.
private func solo(_ minute: Int, _ labels: String...) -> FilterReport {
    report(at: minuteTime(minute), deltas: labels.map { delta($0) })
}

private func labels(_ reports: [FilterReport]) -> [[String]] { reports.map { $0.deltas.map(\.key.endpoint) } }

/// Order-independent form, since the order of merged deltas and audit counts is not part of the contract.
private struct Summary: Equatable, CustomStringConvertible {
    var at: Date
    var deltas: [String: FlowStats]
    var decisions: [String]
    var audits: [RuleRef: UInt64]

    init(_ report: FilterReport) {
        at = report.at
        deltas = Dictionary(report.deltas.map { ($0.key.endpoint, $0.stats) }, uniquingKeysWith: { a, _ in a })
        decisions = report.decisions.map { "\($0.key.endpoint):\($0.kind.rawValue)" }
        audits = Dictionary(report.auditCounts.map { ($0.rule, $0.count) }, uniquingKeysWith: { a, _ in a })
    }

    var description: String {
        "at \(at.timeIntervalSince1970) deltas \(deltas.mapValues(\.bytesOut)) decisions \(decisions) audits \(audits.values.sorted())"
    }
}

// MARK: - Capacity, empty reports, takeAll

@Test func takeAllOnAnEmptyBufferReturnsNothing() {
    var buffer = ReportBuffer(capacity: 3)
    #expect(buffer.takeAll().isEmpty)
}

@Test func takeAllReturnsReportsOldestFirstAndKeepsTheirContents() {
    var buffer = ReportBuffer(capacity: 5)
    buffer.append(solo(0, "a", "b"))
    buffer.append(solo(1, "c"))
    let taken = buffer.takeAll()
    #expect(labels(taken) == [["a", "b"], ["c"]])
    #expect(taken.first?.deltas.first?.stats.bytesIn == 2)
    #expect(taken.first?.deltas.first?.stats.allowedFlows == 3)
    #expect(taken.map(\.at) == [minuteTime(0), minuteTime(1)])
}

@Test func takeAllEmptiesTheBuffer() {
    var buffer = ReportBuffer(capacity: 3)
    buffer.append(solo(0, "a"))
    #expect(buffer.takeAll().count == 1)
    #expect(buffer.takeAll().isEmpty)
    buffer.append(solo(1, "b"))
    #expect(labels(buffer.takeAll()) == [["b"]])
}

@Test func appendingToAFullBufferDropsTheOldestReport() {
    var buffer = ReportBuffer(capacity: 3)
    for (minute, label) in ["1", "2", "3", "4"].enumerated() { buffer.append(solo(minute, label)) }
    #expect(labels(buffer.takeAll()) == [["2"], ["3"], ["4"]])
}

@Test func filledToExactlyCapacityDropsNothing() {
    var buffer = ReportBuffer(capacity: 3)
    for (minute, label) in ["1", "2", "3"].enumerated() { buffer.append(solo(minute, label)) }
    #expect(labels(buffer.takeAll()) == [["1"], ["2"], ["3"]])
}

@Test func capacityIsCountedInReportsNotDeltas() {
    var buffer = ReportBuffer(capacity: 2)
    buffer.append(solo(0, "a", "b", "c", "d"))
    buffer.append(solo(1, "e"))
    #expect(labels(buffer.takeAll()) == [["a", "b", "c", "d"], ["e"]])
}

@Test func capacityOfOneKeepsTheNewestReport() {
    var buffer = ReportBuffer(capacity: 1)
    buffer.append(solo(0, "a"))
    buffer.append(solo(1, "b"))
    #expect(labels(buffer.takeAll()) == [["b"]])
}

@Test func defaultCapacityIs600Reports() {
    var buffer = ReportBuffer()
    for n in 0..<601 { buffer.append(solo(n, "\(n)")) }
    let taken = labels(buffer.takeAll())
    #expect(taken.count == 600)
    #expect(taken.first == ["1"])
    #expect(taken.last == ["600"])
}

@Test func emptyReportIsIgnored() {
    var buffer = ReportBuffer(capacity: 3)
    buffer.append(report())
    #expect(buffer.takeAll().isEmpty)
}

@Test func emptyReportDoesNotUseCapacityOrDisturbTheLastReport() {
    var buffer = ReportBuffer(capacity: 1)
    buffer.append(solo(0, "a"))
    buffer.append(report(at: minuteTime(5)))
    let taken = buffer.takeAll()
    #expect(labels(taken) == [["a"]])
    #expect(taken.first?.at == minuteTime(0))
}

@Test func reportWithOnlyDecisionsOrOnlyAuditCountsIsKept() {
    var buffer = ReportBuffer()
    buffer.append(report(at: minuteTime(0), decisions: [decision("d")]))
    buffer.append(report(at: minuteTime(1), audits: [AuditCount(rule: ruleRef(1), count: 4)]))
    let taken = buffer.takeAll()
    #expect(taken.count == 2)
    #expect(taken.first?.decisions.count == 1)
    #expect(taken.last?.auditCounts == [AuditCount(rule: ruleRef(1), count: 4)])
}

// MARK: - Merging

@Test func immediateReportsMergeIntoLastBatch() {
    var buffer = ReportBuffer()
    let rule1 = ruleRef(1), rule2 = ruleRef(2)
    buffer.append(
        report(
            at: minuteTime(0, 10),
            deltas: [
                delta("same", out: 10, allowed: 1, first: minuteTime(0, 5), last: minuteTime(0, 9)),
                delta("only-first"),
            ],
            decisions: [decision("d1")],
            audits: [AuditCount(rule: rule1, count: 2), AuditCount(rule: rule2, count: 1)]))
    buffer.append(
        report(
            at: minuteTime(0, 40),
            deltas: [
                delta("same", out: 5, allowed: 2, first: minuteTime(0, 20), last: minuteTime(0, 38)),
                delta("only-second"),
            ],
            decisions: [decision("d2", kind: .askBlocked)],
            audits: [AuditCount(rule: rule1, count: 3)]))
    let taken = buffer.takeAll()
    #expect(taken.count == 1)
    let merged = Summary(taken[0])
    #expect(merged.at == minuteTime(0, 40))
    #expect(Set(merged.deltas.keys) == ["same", "only-first", "only-second"])
    #expect(taken[0].deltas.count == 3)
    let same = merged.deltas["same"]
    #expect(same?.bytesOut == 15)
    #expect(same?.bytesIn == 4)
    #expect(same?.allowedFlows == 3)
    #expect(same?.firstSeen == minuteTime(0, 5))
    #expect(same?.lastSeen == minuteTime(0, 38))
    #expect(merged.decisions == ["d1:blocked", "d2:askBlocked"])
    #expect(merged.audits == [rule1: 5, rule2: 1])
    #expect(taken[0].auditCounts.count == 2)
}

@Test func mergedReportTakesTheLaterTimeEvenWhenTheIncomingOneIsEarlier() {
    var buffer = ReportBuffer()
    buffer.append(report(at: minuteTime(0, 50), deltas: [delta("a")]))
    buffer.append(report(at: minuteTime(0, 10), deltas: [delta("b")]))
    let taken = buffer.takeAll()
    #expect(taken.count == 1)
    #expect(taken.first?.at == minuteTime(0, 50))
}

@Test func mergingKeepsKeysThatDifferOnlyInPortOrDirectionApart() {
    var buffer = ReportBuffer()
    let origin = Fixtures.chromeOrigin
    func other(port: Int, direction: FlowDirection) -> FlowDelta {
        FlowDelta(
            key: Fixtures.key(origin, endpoint: "h", port: port, direction: direction),
            stats: delta("h").stats)
    }
    buffer.append(report(deltas: [other(port: 443, direction: .outbound)]))
    buffer.append(report(deltas: [other(port: 80, direction: .outbound), other(port: 443, direction: .inbound)]))
    #expect(buffer.takeAll().first?.deltas.count == 3)
}

@Test func mergingSaturatesCountersInsteadOfWrapping() {
    var buffer = ReportBuffer()
    let rule = ruleRef(1)
    buffer.append(
        report(
            deltas: [delta("a", out: .max - 1, allowed: .max)],
            audits: [AuditCount(rule: rule, count: .max - 1)]))
    buffer.append(report(deltas: [delta("a", out: 5, allowed: 1)], audits: [AuditCount(rule: rule, count: 5)]))
    let taken = buffer.takeAll()
    #expect(taken.count == 1)
    #expect(taken.first?.deltas.first?.stats.bytesOut == .max)
    #expect(taken.first?.deltas.first?.stats.allowedFlows == .max)
    #expect(taken.first?.auditCounts.first?.count == .max)
}

@Test func fullReportStartsANewOne() {
    var buffer = ReportBuffer(deltaLimit: 2)
    buffer.append(report(deltas: [delta("a")]))
    buffer.append(report(deltas: [delta("b")]))
    buffer.append(report(deltas: [delta("c")]))
    let taken = buffer.takeAll()
    #expect(taken.count == 2)
    #expect(Set(taken[0].deltas.map(\.key.endpoint)) == ["a", "b"])
    #expect(labels(Array(taken.dropFirst())) == [["c"]])
}

@Test func aReportBelowTheDeltaLimitAbsorbsALargerIncomingReport() {
    var buffer = ReportBuffer(deltaLimit: 2)
    buffer.append(report(deltas: [delta("a")]))
    buffer.append(report(deltas: [delta("b"), delta("c"), delta("d")]))
    let taken = buffer.takeAll()
    #expect(taken.count == 1)
    #expect(Set(taken[0].deltas.map(\.key.endpoint)) == ["a", "b", "c", "d"])
}

@Test func aFullReportDoesNotBlockAuditOnlyOrDecisionOnlyReportsFromStartingANewOneEitherWay() {
    var buffer = ReportBuffer(deltaLimit: 1)
    buffer.append(report(deltas: [delta("a")]))
    buffer.append(report(decisions: [decision("d")]))
    let taken = buffer.takeAll()
    #expect(taken.count == 2)
    #expect(taken[0].decisions.isEmpty)
    #expect(taken[1].decisions.count == 1)
}

@Test func mergeStopsAtMinuteBoundary() {
    var buffer = ReportBuffer()
    buffer.append(report(at: minuteTime(0, 0), deltas: [delta("a")]))
    buffer.append(report(at: minuteTime(0, 59), deltas: [delta("b")]))
    buffer.append(report(at: minuteTime(1, 0), deltas: [delta("c")]))
    let taken = buffer.takeAll()
    #expect(taken.count == 2)
    #expect(Set(taken[0].deltas.map(\.key.endpoint)) == ["a", "b"])
    #expect(taken[0].at == minuteTime(0, 59))
    #expect(labels(Array(taken.dropFirst())) == [["c"]])
    #expect(taken[1].at == minuteTime(1, 0))
}

@Test func anEarlierMinuteReportStartsANewOneAndLaterReportsMergeOnlyIntoTheLastReport() {
    var buffer = ReportBuffer()
    buffer.append(report(at: minuteTime(1, 30), deltas: [delta("late")]))
    buffer.append(report(at: minuteTime(0, 30), deltas: [delta("early")]))
    buffer.append(report(at: minuteTime(1, 40), deltas: [delta("late-again")]))
    let taken = buffer.takeAll()
    #expect(labels(taken) == [["late"], ["early"], ["late-again"]])
}

@Test func auditOnlyReportMergesByItsTime() {
    var buffer = ReportBuffer()
    let rule = ruleRef(1)
    buffer.append(report(at: minuteTime(0, 10), deltas: [delta("a")], audits: [AuditCount(rule: rule, count: 1)]))
    buffer.append(report(at: minuteTime(0, 20), audits: [AuditCount(rule: rule, count: 2)]))
    buffer.append(report(at: minuteTime(1, 5), audits: [AuditCount(rule: rule, count: 4)]))
    let taken = buffer.takeAll()
    #expect(taken.count == 2)
    #expect(labels(taken) == [["a"], []])
    #expect(taken[0].auditCounts == [AuditCount(rule: rule, count: 3)])
    #expect(taken[0].at == minuteTime(0, 20))
    #expect(taken[1].auditCounts == [AuditCount(rule: rule, count: 4)])
    #expect(taken[1].at == minuteTime(1, 5))
}

@Test func nothingMergesAcrossTakeAll() {
    var buffer = ReportBuffer()
    buffer.append(report(at: minuteTime(0, 10), deltas: [delta("a")], decisions: [decision("d1")]))
    let first = buffer.takeAll()
    buffer.append(report(at: minuteTime(0, 20), deltas: [delta("b")]))
    let second = buffer.takeAll()
    #expect(labels(first) == [["a"]])
    #expect(first.first?.decisions.count == 1)
    #expect(labels(second) == [["b"]])
    #expect(second.first?.decisions.isEmpty == true)
    #expect(second.first?.at == minuteTime(0, 20))
}

// MARK: - Limits

@Test func decisionLimitDropsOldest() {
    var buffer = ReportBuffer(decisionLimit: 3)
    buffer.append(report(at: minuteTime(0), decisions: [decision("d1"), decision("d2")]))
    buffer.append(report(at: minuteTime(1), decisions: [decision("d3"), decision("d4")]))
    var taken = buffer.takeAll()
    #expect(taken.map { $0.decisions.map(\.key.endpoint) } == [["d3", "d4"]])

    buffer.append(report(at: minuteTime(0), decisions: [decision("d1")]))
    buffer.append(report(at: minuteTime(1), decisions: [decision("d2"), decision("d3")]))
    taken = buffer.takeAll()
    #expect(taken.map { $0.decisions.map(\.key.endpoint) } == [["d1"], ["d2", "d3"]])
}

@Test func decisionLimitCountsDecisionsAcrossReportsAndDropsWholeOldReportsFirst() {
    var buffer = ReportBuffer(decisionLimit: 4)
    buffer.append(report(at: minuteTime(0), deltas: [delta("old")], decisions: [decision("d1"), decision("d2")]))
    buffer.append(report(at: minuteTime(1), deltas: [delta("mid")], decisions: [decision("d3")]))
    buffer.append(report(at: minuteTime(2), deltas: [delta("new")], decisions: [decision("d4"), decision("d5")]))
    let taken = buffer.takeAll()
    #expect(taken.map { $0.decisions.map(\.key.endpoint) } == [["d3"], ["d4", "d5"]])
    #expect(labels(taken) == [["mid"], ["new"]])
}

@Test func aSingleReportOverTheDecisionLimitKeepsItsMostRecentDecisions() {
    var buffer = ReportBuffer(decisionLimit: 3)
    buffer.append(
        report(
            at: minuteTime(0), deltas: [delta("a")],
            decisions: ["d1", "d2", "d3", "d4", "d5"].map { decision($0) }))
    let taken = buffer.takeAll()
    #expect(taken.count == 1)
    #expect(taken.first?.decisions.map(\.key.endpoint) == ["d3", "d4", "d5"])
    #expect(labels(taken) == [["a"]])
}

@Test func aSingleOversizedReportAlsoDropsOlderReportsFirst() {
    var buffer = ReportBuffer(decisionLimit: 3)
    buffer.append(report(at: minuteTime(0), decisions: [decision("old")]))
    buffer.append(report(at: minuteTime(1), decisions: ["d1", "d2", "d3", "d4"].map { decision($0) }))
    let taken = buffer.takeAll()
    #expect(taken.map { $0.decisions.map(\.key.endpoint) } == [["d2", "d3", "d4"]])
}

@Test func mergingPastTheDecisionLimitKeepsTheMostRecentDecisions() {
    var buffer = ReportBuffer(decisionLimit: 3)
    buffer.append(report(at: minuteTime(0, 1), decisions: [decision("d1"), decision("d2")]))
    buffer.append(report(at: minuteTime(0, 2), decisions: [decision("d3"), decision("d4")]))
    let taken = buffer.takeAll()
    #expect(taken.count == 1)
    #expect(taken.first?.decisions.map(\.key.endpoint) == ["d2", "d3", "d4"])
}

@Test func decisionsExactlyAtTheLimitAreAllKept() {
    var buffer = ReportBuffer(decisionLimit: 3)
    buffer.append(report(at: minuteTime(0), decisions: [decision("d1"), decision("d2")]))
    buffer.append(report(at: minuteTime(1), decisions: [decision("d3")]))
    #expect(buffer.takeAll().map { $0.decisions.map(\.key.endpoint) } == [["d1", "d2"], ["d3"]])
}

@Test func deltaTotalLimitDropsOldestReports() {
    var buffer = ReportBuffer(deltaTotalLimit: 5)
    buffer.append(solo(0, "a1", "a2", "a3"))
    buffer.append(solo(1, "b1", "b2"))
    #expect(labels(buffer.takeAll()) == [["a1", "a2", "a3"], ["b1", "b2"]])

    buffer.append(solo(0, "a1", "a2", "a3"))
    buffer.append(solo(1, "b1", "b2"))
    buffer.append(solo(2, "c1", "c2"))
    #expect(labels(buffer.takeAll()) == [["b1", "b2"], ["c1", "c2"]])

    buffer.append(solo(0, "a1", "a2", "a3"))
    buffer.append(solo(1, "b1", "b2"))
    buffer.append(solo(2, "c1", "c2", "c3", "c4"))
    #expect(labels(buffer.takeAll()) == [["c1", "c2", "c3", "c4"]])
}

@Test func deltaTotalLimitKeepsDecisionsOfTheReportsItKeeps() {
    var buffer = ReportBuffer(deltaTotalLimit: 2)
    buffer.append(report(at: minuteTime(0), deltas: [delta("a"), delta("b")], decisions: [decision("old")]))
    buffer.append(report(at: minuteTime(1), deltas: [delta("c")], decisions: [decision("new")]))
    let taken = buffer.takeAll()
    #expect(labels(taken) == [["c"]])
    #expect(taken.first?.decisions.map(\.key.endpoint) == ["new"])
}

// MARK: - Sequence test against a model

/// Spec model: merge into the last report when it holds fewer than `deltaLimit` deltas and shares the minute, else
/// start a new one; then drop oldest reports (whole) for capacity, delta total and decision total; a lone report
/// over `decisionLimit` keeps its most recent decisions.
private struct ModelReport: Equatable {
    var at: Date
    var out: [String: UInt64]
    var decisions: [String]

    init(at: Date, out: [String: UInt64], decisions: [String]) {
        self.at = at
        self.out = out
        self.decisions = decisions
    }

    init(_ report: FilterReport) {
        at = report.at
        out = Dictionary(report.deltas.map { ($0.key.endpoint, $0.stats.bytesOut) }, uniquingKeysWith: { a, _ in a })
        decisions = report.decisions.map(\.key.endpoint)
    }
}

struct ReportBufferLimits: Sendable {
    var capacity: Int
    var deltaLimit: Int
    var deltaTotalLimit: Int
    var decisionLimit: Int
}

private func minuteIndex(_ date: Date) -> Int { Int((date.timeIntervalSince1970 / 60).rounded(.down)) }

private func modelAppend(_ incoming: ModelReport, to model: inout [ModelReport], limits: ReportBufferLimits) {
    if incoming.out.isEmpty && incoming.decisions.isEmpty { return }
    if var last = model.last, last.out.count < limits.deltaLimit, minuteIndex(last.at) == minuteIndex(incoming.at) {
        last.at = max(last.at, incoming.at)
        for (key, value) in incoming.out { last.out[key, default: 0] += value }
        last.decisions += incoming.decisions
        model[model.count - 1] = last
    } else {
        model.append(incoming)
    }
    func totalDeltas() -> Int { model.reduce(0) { $0 + $1.out.count } }
    func totalDecisions() -> Int { model.reduce(0) { $0 + $1.decisions.count } }
    while model.count > 1,
        model.count > limits.capacity || totalDeltas() > limits.deltaTotalLimit
            || totalDecisions() > limits.decisionLimit
    {
        model.removeFirst()
    }
    if model.count == 1, model[0].decisions.count > limits.decisionLimit {
        model[0].decisions = Array(model[0].decisions.suffix(limits.decisionLimit))
    }
}

@Test(arguments: [
    ReportBufferLimits(capacity: 1, deltaLimit: 3, deltaTotalLimit: 8, decisionLimit: 5),
    ReportBufferLimits(capacity: 3, deltaLimit: 3, deltaTotalLimit: 8, decisionLimit: 5),
    ReportBufferLimits(capacity: 4, deltaLimit: 2, deltaTotalLimit: 4, decisionLimit: 3),
    ReportBufferLimits(capacity: 7, deltaLimit: 1, deltaTotalLimit: 6, decisionLimit: 4),
])
func randomAppendsMatchTheModelAndRespectEveryLimit(limits: ReportBufferLimits) {
    let seed = UInt64(0x2E90 + limits.capacity * 100 + limits.deltaLimit)
    var rng = SeededGenerator(seed: seed)
    var buffer = ReportBuffer(
        capacity: limits.capacity, deltaLimit: limits.deltaLimit, deltaTotalLimit: limits.deltaTotalLimit,
        decisionLimit: limits.decisionLimit)
    var model: [ModelReport] = []
    var serial = 0
    let keys = ["a", "b", "c", "d"]
    for step in 0..<500 {
        if rng.chance(20) {
            let taken = buffer.takeAll()
            #expect(taken.map(ModelReport.init) == model, "seed \(seed) step \(step): takeAll")
            #expect(taken.reduce(0) { $0 + $1.deltas.count } <= limits.deltaTotalLimit, "seed \(seed) step \(step)")
            #expect(taken.reduce(0) { $0 + $1.decisions.count } <= limits.decisionLimit, "seed \(seed) step \(step)")
            #expect(taken.count <= limits.capacity, "seed \(seed) step \(step)")
            model = []
        } else {
            let at = minuteTime(Int.random(in: 0...2, using: &rng), TimeInterval(Int.random(in: 0...59, using: &rng)))
            var out: [String: UInt64] = [:]
            for key in keys where rng.chance(35) && out.count < 2 { out[key] = UInt64(Int.random(in: 1...9, using: &rng)) }
            let names = (0..<Int.random(in: 0...3, using: &rng)).map { _ -> String in
                serial += 1
                return "d\(serial)"
            }
            buffer.append(
                report(
                    at: at, deltas: out.sorted { $0.key < $1.key }.map { delta($0.key, out: $0.value) },
                    decisions: names.map { decision($0) }))
            modelAppend(ModelReport(at: at, out: out, decisions: names), to: &model, limits: limits)
        }
    }
    #expect(buffer.takeAll().map(ModelReport.init) == model, "seed \(seed) final")
}
