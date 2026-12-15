import Foundation
import FlowAggregation
import PolicyEngine
import Testing

private let t0 = ContinuousClock.now

private func at(_ seconds: Double) -> ContinuousClock.Instant { t0 + .milliseconds(Int((seconds * 1000).rounded())) }

private func rule(_ n: UInt8 = 1, name: String = "Policy One", id: String = "r1") -> RuleRef {
    RuleRef(policyID: UUID(uuid: (n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)), policyName: name, ruleID: id)
}

/// A flow of the app `app` (itself the process when `helper` is nil).
private func flow(_ app: String, helper: String? = nil, endpoint: String = "example.com", port: Int = 443) -> FlowKey {
    let appIdentity = process(app)
    let helperIdentity = helper.map { process($0) }
    return FlowKey(
        origin: FlowOrigin(process: helperIdentity ?? appIdentity, app: helperIdentity == nil ? nil : appIdentity),
        endpoint: endpoint, port: port, transport: .tcp, direction: .outbound)
}

// MARK: - Leading edge

@Test func firstBlockPostsAtOnce() {
    var notifier = BlockNotifier()
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(0)) == 0)
}

@Test func blocksWithin60sOnlyCount() {
    var notifier = BlockNotifier()
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(0)) == 0)
    for second in [1.0, 2.0, 30.0, 59.0, 59.999] {
        #expect(notifier.record(flow("curl"), rule: rule(), at: at(second)) == nil, "at \(second)")
    }
}

@Test func blockAfter60sPostsWithSuppressedCount() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("curl"), rule: rule(), at: at(0))
    _ = notifier.record(flow("curl"), rule: rule(), at: at(10))
    _ = notifier.record(flow("curl"), rule: rule(), at: at(20))
    _ = notifier.record(flow("curl"), rule: rule(), at: at(30))
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(60)) == 3)
}

@Test func blockExactly60sAfterTheLastNoticePosts() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("curl"), rule: rule(), at: at(0))
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(59.999)) == nil)
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(60)) == 1)
}

@Test func suppressedCountRestartsAfterANotice() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("curl"), rule: rule(), at: at(0))
    _ = notifier.record(flow("curl"), rule: rule(), at: at(1))
    _ = notifier.record(flow("curl"), rule: rule(), at: at(2))
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(70)) == 2)
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(71)) == nil)
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(130)) == 1)
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(200)) == 0)
}

@Test func theIntervalRunsFromTheLastNoticeNotTheLastSuppressedBlock() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("curl"), rule: rule(), at: at(0))
    _ = notifier.record(flow("curl"), rule: rule(), at: at(59))
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(60)) == 1)
}

@Test func aLongQuietGapPostsWithNothingSuppressed() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("curl"), rule: rule(), at: at(0))
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(100_000)) == 0)
}

@Test func customIntervalIsHonoured() {
    var notifier = BlockNotifier(interval: .seconds(5))
    _ = notifier.record(flow("curl"), rule: rule(), at: at(0))
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(4.9)) == nil)
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(5)) == 1)
}

// MARK: - Keys

@Test func keysByAppAndRule() {
    var notifier = BlockNotifier()
    #expect(notifier.record(flow("curl"), rule: rule(1, id: "r1"), at: at(0)) == 0)
    #expect(notifier.record(flow("curl"), rule: rule(1, id: "r2"), at: at(1)) == 0)
    #expect(notifier.record(flow("curl"), rule: rule(2, id: "r1"), at: at(2)) == 0)
    #expect(notifier.record(flow("wget"), rule: rule(1, id: "r1"), at: at(3)) == 0)
    #expect(notifier.record(flow("curl"), rule: rule(1, id: "r1"), at: at(4)) == nil)
    #expect(notifier.record(flow("curl"), rule: rule(1, id: "r2"), at: at(5)) == nil)
    #expect(notifier.record(flow("curl"), rule: rule(2, id: "r1"), at: at(6)) == nil)
    #expect(notifier.record(flow("wget"), rule: rule(1, id: "r1"), at: at(7)) == nil)
}

@Test func ruleWithTheSameIDsButAnotherPolicyNameIsAnotherKey() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("curl"), rule: rule(1, name: "Old"), at: at(0))
    #expect(notifier.record(flow("curl"), rule: rule(1, name: "New"), at: at(1)) == 0)
}

@Test func otherKeysCountsAreNotMixed() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("curl"), rule: rule(1), at: at(0))
    _ = notifier.record(flow("wget"), rule: rule(1), at: at(0))
    _ = notifier.record(flow("curl"), rule: rule(1), at: at(1))
    _ = notifier.record(flow("curl"), rule: rule(1), at: at(2))
    _ = notifier.record(flow("wget"), rule: rule(1), at: at(3))
    #expect(notifier.record(flow("curl"), rule: rule(1), at: at(60)) == 2)
    #expect(notifier.record(flow("wget"), rule: rule(1), at: at(60)) == 1)
}

@Test func otherDestinationsOfTheSameAppAndRuleShareAKey() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("curl", endpoint: "a.example", port: 443), rule: rule(), at: at(0))
    #expect(notifier.record(flow("curl", endpoint: "b.example", port: 80), rule: rule(), at: at(1)) == nil)
    #expect(notifier.record(flow("curl", endpoint: "c.example", port: 25), rule: rule(), at: at(61)) == 1)
}

@Test func helperBlocksGroupUnderApp() {
    var notifier = BlockNotifier()
    #expect(notifier.record(flow("Browser", helper: "Browser Helper"), rule: rule(), at: at(0)) == 0)
    #expect(notifier.record(flow("Browser", helper: "Browser Helper (GPU)"), rule: rule(), at: at(1)) == nil)
    #expect(notifier.record(flow("Browser", helper: "Browser Helper (Renderer)"), rule: rule(), at: at(2)) == nil)
    #expect(notifier.record(flow("Browser", helper: "Browser Helper"), rule: rule(), at: at(60)) == 2)
}

@Test func helpersOfDifferentAppsDoNotShareAKey() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("Browser", helper: "Helper"), rule: rule(), at: at(0))
    #expect(notifier.record(flow("Editor", helper: "Helper"), rule: rule(), at: at(1)) == 0)
}

@Test func withoutAnAppTheProcessIsTheIdentity() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("curl"), rule: rule(), at: at(0))
    #expect(notifier.record(flow("wget"), rule: rule(), at: at(1)) == 0)
    #expect(notifier.record(flow("curl"), rule: rule(), at: at(2)) == nil)
}

@Test func anAppsOwnBlocksAndItsHelpersBlocksShareAKey() {
    var notifier = BlockNotifier()
    _ = notifier.record(flow("Browser"), rule: rule(), at: at(0))
    #expect(notifier.record(flow("Browser", helper: "Browser Helper"), rule: rule(), at: at(1)) == nil)
}

// MARK: - Key limit

private func fill(_ notifier: inout BlockNotifier, count: Int) {
    for n in 0..<count {
        // Millisecond steps keep every key inside one interval and strictly ordered by age.
        _ = notifier.record(flow("app\(n)"), rule: rule(), at: at(Double(n) / 1000))
    }
}

@Test func oldestKeyEvictedPast256() {
    var notifier = BlockNotifier()
    fill(&notifier, count: 256)
    #expect(notifier.record(flow("app0"), rule: rule(), at: at(1)) == nil)
    #expect(notifier.record(flow("app256"), rule: rule(), at: at(2)) == 0)
    // app0 lost its entry and its count: it posts afresh instead of being throttled, with nothing suppressed.
    #expect(notifier.record(flow("app0"), rule: rule(), at: at(3)) == 0)
}

@Test func evictionKeepsTheOtherKeysThrottled() {
    var notifier = BlockNotifier()
    fill(&notifier, count: 256)
    _ = notifier.record(flow("app256"), rule: rule(), at: at(2))
    #expect(notifier.record(flow("app2"), rule: rule(), at: at(3)) == nil)
    #expect(notifier.record(flow("app255"), rule: rule(), at: at(4)) == nil)
    #expect(notifier.record(flow("app256"), rule: rule(), at: at(5)) == nil)
}

@Test func exactly256KeysEvictNothing() {
    var notifier = BlockNotifier()
    fill(&notifier, count: 256)
    #expect(notifier.record(flow("app0"), rule: rule(), at: at(1)) == nil)
    #expect(notifier.record(flow("app255"), rule: rule(), at: at(1)) == nil)
}

@Test func theOldestKeyIsTheOneWithTheOldestNoticeNotTheFirstSeen() {
    var notifier = BlockNotifier(keyLimit: 3)
    _ = notifier.record(flow("a"), rule: rule(), at: at(0))
    _ = notifier.record(flow("b"), rule: rule(), at: at(1))
    _ = notifier.record(flow("c"), rule: rule(), at: at(2))
    _ = notifier.record(flow("c"), rule: rule(), at: at(30))
    _ = notifier.record(flow("b"), rule: rule(), at: at(31))
    // a posts again, so b holds the oldest notice now.
    #expect(notifier.record(flow("a"), rule: rule(), at: at(60)) == 0)
    #expect(notifier.record(flow("d"), rule: rule(), at: at(61)) == 0)
    #expect(notifier.record(flow("a"), rule: rule(), at: at(62)) == nil)
    #expect(notifier.record(flow("c"), rule: rule(), at: at(62)) == 1)
    #expect(notifier.record(flow("b"), rule: rule(), at: at(62)) == 0)
}

@Test func evictionDropsTheEvictedKeysSuppressedCount() {
    var notifier = BlockNotifier(keyLimit: 2)
    _ = notifier.record(flow("a"), rule: rule(), at: at(0))
    _ = notifier.record(flow("a"), rule: rule(), at: at(1))
    _ = notifier.record(flow("a"), rule: rule(), at: at(2))
    _ = notifier.record(flow("b"), rule: rule(), at: at(3))
    _ = notifier.record(flow("c"), rule: rule(), at: at(4))
    #expect(notifier.record(flow("a"), rule: rule(), at: at(5)) == 0)
}

@Test func repostingAnExistingKeyAtTheLimitEvictsNothing() {
    var notifier = BlockNotifier()
    fill(&notifier, count: 256)
    #expect(notifier.record(flow("app1"), rule: rule(), at: at(30)) == nil)
    #expect(notifier.record(flow("app0"), rule: rule(), at: at(61)) == 0)
    #expect(notifier.record(flow("app1"), rule: rule(), at: at(62)) == 1)
}

@Test func aKeyLimitOfOneKeepsOnlyTheLatestKey() {
    var notifier = BlockNotifier(keyLimit: 1)
    _ = notifier.record(flow("a"), rule: rule(), at: at(0))
    #expect(notifier.record(flow("a"), rule: rule(), at: at(1)) == nil)
    #expect(notifier.record(flow("b"), rule: rule(), at: at(2)) == 0)
    #expect(notifier.record(flow("a"), rule: rule(), at: at(3)) == 0)
}

// MARK: - Sequences against a model

private struct NotifierModel {
    let interval: Double
    let limit: Int
    var entries: [String: (last: Double, suppressed: Int)] = [:]

    mutating func record(_ id: String, _ time: Double) -> Int? {
        if let entry = entries[id], time - entry.last < interval {
            entries[id] = (entry.last, entry.suppressed + 1)
            return nil
        }
        let carried = entries[id]?.suppressed ?? 0
        if entries[id] == nil, entries.count >= limit, let victim = entries.min(by: { $0.value.last < $1.value.last }) {
            entries[victim.key] = nil
        }
        entries[id] = (time, 0)
        return carried
    }
}

@Test func randomBlockSequencesMatchAModel() {
    let seed: UInt64 = 0xB10C_C0DE
    for run in 0..<60 {
        var rng = SeededGenerator(seed: seed &+ UInt64(run))
        let limit = Int.random(in: 1...5, using: &rng)
        var notifier = BlockNotifier(interval: .seconds(60), keyLimit: limit)
        var model = NotifierModel(interval: 60, limit: limit)
        var now = 0.0
        var trace: [String] = []
        for step in 0..<150 {
            // Strictly increasing times, sometimes a short step, sometimes a jump over the interval.
            now += rng.chance(20) ? Double(Int.random(in: 30...120, using: &rng)) : Double(Int.random(in: 1...9, using: &rng))
            let app = Int.random(in: 0..<7, using: &rng)
            let helper = rng.chance(50) ? Int.random(in: 0..<3, using: &rng) : nil
            let ruleNumber = UInt8.random(in: 1...2, using: &rng)
            let id = "\(app)/\(ruleNumber)"
            trace.append("\(id)@\(now)")
            let got = notifier.record(
                flow("app\(app)", helper: helper.map { "helper\($0)" }), rule: rule(ruleNumber), at: at(now))
            let want = model.record(id, now)
            #expect(got == want, "seed \(seed &+ UInt64(run)) limit \(limit) step \(step) trace \(trace.suffix(8))")
        }
    }
}
