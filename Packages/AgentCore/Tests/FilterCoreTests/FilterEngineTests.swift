import AgentIPC
import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing
import FilterCore

private func request(_ id: UUID, _ tokens: FlowTokens, _ facts: FlowFacts, hostnameFinal: Bool = true) -> FlowRequest {
    FlowRequest(id: id, tokens: tokens, facts: facts, hostnameFinal: hostnameFinal)
}

private func request(_ id: UUID, _ facts: FlowFacts) -> FlowRequest { request(id, Fixtures.tokens(1), facts) }

// MARK: - Startup without a snapshot (Review Focus 2)

@Test func startsWithoutSnapshotAndAllowsFlows() async throws {
    let rig = EngineRig()
    #expect(rig.engine.appliedRevision == nil)
    #expect(try await rig.settle() == .allow)
    #expect(try await rig.settle() == .allow)
    try await rig.barrier()
    #expect(rig.blockedDeltas.isEmpty)
}

@Test func noSnapshotAllowsEvenWhenResolutionFails() async throws {
    let rig = EngineRig(origin: nil)
    #expect(try await rig.settle() == .allow)
    #expect(try await rig.settle(Fixtures.tokens(2)) == .allow)
}

@Test func noSnapshotAllowsAfterResolutionOfGatedFlow() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate)
    let id = UUID()
    let result = rig.engine.newFlow(request(id, try Fixtures.facts()))
    gate.open()
    switch result {
    case .decided(let verdict):
        #expect(verdict == .allow)
    case .pending:
        #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
        #expect(rig.resumes.events.first { $0.id == id }?.verdict == .allow)
    }
}

@Test func appliedRevisionFollowsApply() throws {
    let rig = EngineRig()
    rig.apply([], revision: 7)
    #expect(rig.engine.appliedRevision == 7)
}

// MARK: - Inline versus pending

@Test func cacheMissReturnsPendingThenResumesOnce() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate)
    rig.apply([try Fixtures.blockAll()])
    let id = UUID()
    #expect(rig.engine.newFlow(request(id, try Fixtures.facts())) == .pending)
    gate.open()
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]) == [Resume(id: id, verdict: .drop)])
}

@Test func cachedIdentityDecidesInlineWithoutResolvingAgain() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.blockAll()])
    let tokens = Fixtures.tokens(1)
    #expect(try await rig.settle(tokens) == .drop)
    let second = rig.engine.newFlow(request(UUID(), tokens, try Fixtures.facts()))
    #expect(second == .decided(.drop))
    #expect(rig.resolver.callCount(for: tokens) == 1)
}

@Test func cachedIdentityDecidesAllowInline() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.policy(rules: [Fixtures.rule(id: "r1", hosts: ["blocked.example"])])])
    let tokens = Fixtures.tokens(1)
    #expect(try await rig.settle(tokens, facts: try Fixtures.facts(host: "blocked.example")) == .drop)
    let allowed = rig.engine.newFlow(request(UUID(), tokens, try Fixtures.facts(host: "fine.example")))
    #expect(allowed == .decided(.allow))
}

@Test func resolutionReceivesTheFullTokens() async throws {
    let rig = EngineRig()
    rig.apply([])
    let tokens = Fixtures.tokens(1, app: 2)
    try await rig.settle(tokens)
    #expect(rig.resolver.calls.events.filter { $0 == tokens }.count == 1)
}

// MARK: - Burst from an unresolved process (Review Focus 3)

@Test func pendingFlowsResumedOnceEachAndResolvedOnce() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate)
    rig.apply([try Fixtures.blockAll()])
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    var ids: [UUID] = []
    for _ in 0..<20 {
        let id = UUID()
        ids.append(id)
        #expect(rig.engine.newFlow(request(id, tokens, facts)) == .pending)
    }
    gate.open()
    let expected = Set(ids)
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: expected) })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel])
    #expect(resumed.count == 20)
    #expect(Set(resumed.map(\.id)) == expected)
    #expect(resumed.allSatisfy { $0.verdict == .drop })
    #expect(rig.resolver.callCount(for: tokens) == 1)
    #expect(await rig.blocks.wait { total($0.flatMap { $0 }, \.blockedFlows) >= 20 })
    #expect(total(rig.blockedDeltas, \.blockedFlows) == 20)
}

@Test func resolutionFailureAllowsPendingFlows() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(origin: nil, gate: gate)
    rig.apply([try Fixtures.blockAll()])
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    var ids: [UUID] = []
    for _ in 0..<20 {
        let id = UUID()
        ids.append(id)
        #expect(rig.engine.newFlow(request(id, tokens, facts)) == .pending)
    }
    gate.open()
    let expected = Set(ids)
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: expected) })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel])
    #expect(resumed.count == 20)
    #expect(Set(resumed.map(\.id)) == expected)
    #expect(resumed.allSatisfy { $0.verdict == .allow })
    #expect(rig.resolver.callCount(for: tokens) == 1)
    #expect(rig.blockedDeltas.isEmpty)
    let unknown = FlowOrigin(process: .unknown(uid: 0), app: nil)
    let drained = rig.drain()
    #expect(drained.allSatisfy { $0.key.origin == unknown })
    #expect(total(drained, \.allowedFlows) == 20)
}

@Test func failedResolutionIsNotCachedAndTheNextFlowRetries() async throws {
    let rig = EngineRig(origin: nil)
    rig.apply([try Fixtures.blockAll()])
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    #expect(try await rig.settle(tokens) == .allow)
    let retry = UUID()
    #expect(rig.engine.newFlow(request(retry, tokens, facts)) == .pending)
    #expect(await rig.resumes.wait { $0.contains { $0.id == retry } })
    #expect(rig.resolver.callCount(for: tokens) == 2)

    rig.resolver.set(tokens, Fixtures.chromeOrigin)
    #expect(try await rig.settle(tokens) == .drop)
    #expect(rig.resolver.callCount(for: tokens) == 3)
    #expect(rig.engine.newFlow(request(UUID(), tokens, facts)) == .decided(.drop))
    #expect(rig.resolver.callCount(for: tokens) == 3)
}

@Test func tokenValuesThatDifferInAppTokenResolveSeparately() async throws {
    let rig = EngineRig()
    rig.apply([])
    let variants = [Fixtures.tokens(1), Fixtures.tokens(1, app: 2), Fixtures.tokens(1, app: 3), Fixtures.tokens(4)]
    for tokens in variants { try await rig.settle(tokens) }
    for tokens in variants { try await rig.settle(tokens) }
    for tokens in variants { #expect(rig.resolver.callCount(for: tokens) == 1) }
}

@Test func burstsFromSeveralTasksResolveOnceAndResumeEveryPausedFlowOnce() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.blockAll()])
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    let results = await withTaskGroup(of: [(UUID, NewFlowResult)].self) { group in
        for _ in 0..<8 {
            group.addTask {
                (0..<25).map { _ in
                    let id = UUID()
                    return (id, rig.engine.newFlow(FlowRequest(id: id, tokens: tokens, facts: facts)))
                }
            }
        }
        return await group.reduce(into: []) { $0 += $1 }
    }
    #expect(results.count == 200)
    for (_, result) in results { #expect(result == .pending || result == .decided(.drop)) }
    let pendingIDs = Set(results.filter { $0.1 == .pending }.map(\.0))
    #expect(!pendingIDs.isEmpty)
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: pendingIDs) })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel])
    #expect(resumed.count == pendingIDs.count)
    #expect(Set(resumed.map(\.id)) == pendingIDs)
    #expect(resumed.allSatisfy { $0.verdict == .drop })
    #expect(rig.resolver.callCount(for: tokens) == 1)
    #expect(await rig.blocks.wait { total($0.flatMap { $0 }, \.blockedFlows) >= 200 })
    #expect(total(rig.blockedDeltas, \.blockedFlows) == 200)
}

// MARK: - Failed resolution identity

@Test func failedResolutionTakesTheUIDFromTheAuditTokenEUID() async throws {
    let rig = EngineRig(origin: nil)
    rig.apply([])
    // audit_token_t.val[1] is the effective uid; every slot has a distinct value so a wrong slot shows.
    let token = Fixtures.distinctAuditToken
    try await rig.settle(FlowTokens(processToken: token, appToken: nil))
    let keys = rig.drain().map(\.key.origin)
    #expect(keys == [FlowOrigin(process: .unknown(uid: 1001), app: nil)])
}

@Test(arguments: [0, 1, 4, 8, 31, 33, 64])
func failedResolutionUsesUIDZeroWhenTheTokenIsNotExactlyAnAuditToken(length: Int) async throws {
    let rig = EngineRig(origin: nil)
    rig.apply([])
    var bytes = Fixtures.distinctAuditToken
    bytes = bytes.count >= length ? bytes.prefix(length) : bytes + Data(repeating: 0xEE, count: length - bytes.count)
    try await rig.settle(FlowTokens(processToken: Data(bytes), appToken: nil))
    #expect(rig.drain().map(\.key.origin) == [FlowOrigin(process: .unknown(uid: 0), app: nil)])
}

@Test func failedResolutionReadsTheProcessTokenNotTheAppToken() async throws {
    let rig = EngineRig(origin: nil)
    rig.apply([])
    let valid = Fixtures.distinctAuditToken
    try await rig.settle(FlowTokens(processToken: Data([1]), appToken: valid))
    #expect(rig.drain().map(\.key.origin) == [FlowOrigin(process: .unknown(uid: 0), app: nil)])
}

@Test func unknownIdentityMatchesNoTarget() async throws {
    let rig = EngineRig(origin: FlowOrigin(process: .unknown(uid: 501), app: nil))
    rig.apply([try Fixtures.blockAll()])
    #expect(try await rig.settle() == .allow)
}

// MARK: - Ask defaults (the answer nobody gave)

@Test(arguments: [("block", EngineVerdict.drop), ("allow", EngineVerdict.allow)])
func askRuleIsAppliedAsItsDefaultAnswer(answer: String, expected: EngineVerdict) async throws {
    let rig = EngineRig()
    let policy = try Fixtures.policy(rules: [Fixtures.rule(id: "ask1", hosts: ["*"], action: "ask", askDefault: answer)])
    rig.apply([policy])
    #expect(try await rig.settleAsk() == expected)
    #expect(try await rig.settleAsk() == expected)
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 2 })
    try await rig.barrier()
    let blocked = total(rig.blockedDeltas, \.blockedFlows)
    let allowed = total(rig.drain(), \.allowedFlows)
    #expect(blocked == (expected == .drop ? 2 : 0))
    #expect(allowed == (expected == .allow ? 2 : 0))
    // A default nobody answered is never cached: each TCP flow raised its own prompt, and both are recorded as such.
    #expect(rig.prompts.events.count == 2)
    let kind: DecisionKind = expected == .drop ? .askTimedOutBlocked : .askTimedOutAllowed
    #expect(rig.decisions.map(\.kind) == [kind, kind])
    #expect(rig.decisions.allSatisfy { $0.rule == Fixtures.ref(policy, "ask1") })
}

// MARK: - Block, audit and delta routing

@Test func blockedFlowSendsItsDeltaImmediatelyAndNeverDrains() async throws {
    let start = Date(timeIntervalSince1970: 1_700_000_000)
    let rig = EngineRig(resolver: FakeResolver(origin: Fixtures.chromeOrigin), clock: TestClock(start))
    rig.apply([try Fixtures.blockAll()])
    #expect(try await rig.settle() == .drop)
    #expect(await rig.blocks.waitForCount(1))
    try await rig.barrier()
    let calls = rig.blocks.events
    #expect(calls.count == 1)
    let delta = try #require(calls.first?.first)
    #expect(calls.first?.count == 1)
    #expect(delta.key == Fixtures.key())
    #expect(delta.stats.blockedFlows == 1)
    #expect(delta.stats.allowedFlows == 0)
    #expect(delta.stats.wouldBlockFlows == 0)
    #expect(delta.stats.bytesIn == 0)
    #expect(delta.stats.bytesOut == 0)
    #expect(delta.stats.firstSeen == start)
    #expect(delta.stats.lastSeen == start)
    #expect(rig.drain().isEmpty)
}

@Test func deltaKeyUsesTheHostnameElseTheIPAddress() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.blockAll()])
    try await rig.settle(facts: try Fixtures.facts(host: nil, ip: "93.184.215.14", port: 8443, transport: .udp))
    #expect(await rig.blocks.waitForCount(1))
    let key = try #require(rig.blockedDeltas.first?.key)
    #expect(key == Fixtures.key(endpoint: "93.184.215.14", port: 8443, transport: .udp))
}

@Test func allowedFlowIsCountedInTheNextDrainOnly() async throws {
    let start = Date(timeIntervalSince1970: 1_700_000_000)
    let rig = EngineRig(resolver: FakeResolver(origin: Fixtures.chromeOrigin), clock: TestClock(start))
    rig.apply([])
    try await rig.settle()
    try await rig.settle()
    let first = rig.drain()
    #expect(first.count == 1)
    let delta = try #require(first.first)
    #expect(delta.key == Fixtures.key())
    #expect(delta.stats.allowedFlows == 2)
    #expect(delta.stats.blockedFlows == 0)
    #expect(delta.stats.wouldBlockFlows == 0)
    #expect(delta.stats.firstSeen == start)
    #expect(rig.drain().isEmpty)
    try await rig.barrier()
    #expect(rig.blockedDeltas.isEmpty)
}

@Test func auditHitWithAllowedVerdictCountsAsWouldBlock() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.policy(rules: [Fixtures.rule(id: "audit1", hosts: ["example.com"], audit: true)])])
    #expect(try await rig.settle() == .allow)
    try await rig.barrier()
    let drained = rig.drain()
    #expect(drained.map(\.key) == [Fixtures.key()])
    #expect(drained.first?.stats.wouldBlockFlows == 1)
    #expect(drained.first?.stats.allowedFlows == 0)
    #expect(drained.first?.stats.blockedFlows == 0)
    #expect(rig.blockedDeltas.isEmpty)
}

@Test func auditHitOnAskWithAllowDefaultCountsAsWouldBlock() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.policy(rules: [
        Fixtures.rule(id: "ask1", hosts: ["*"], action: "ask", askDefault: "allow"),
        Fixtures.rule(id: "audit1", hosts: ["example.com"], audit: true),
    ])])
    #expect(try await rig.settleAsk() == .allow)
    let drained = rig.drain()
    #expect(total(drained, \.wouldBlockFlows) == 1)
    #expect(total(drained, \.allowedFlows) == 0)
}

@Test func auditHitWithABlockingVerdictCountsAsBlockedOnly() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.policy(rules: [
        Fixtures.rule(id: "block1", hosts: ["example.com"]),
        Fixtures.rule(id: "audit1", hosts: ["example.com"], audit: true),
    ])])
    #expect(try await rig.settle() == .drop)
    #expect(await rig.blocks.waitForCount(1))
    #expect(total(rig.blockedDeltas, \.blockedFlows) == 1)
    #expect(total(rig.blockedDeltas, \.wouldBlockFlows) == 0)
    #expect(rig.drain().isEmpty)
}

@Test func flowWithoutAnyHitIsAllowedAndCountedAllowed() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.policy(rules: [Fixtures.rule(id: "r1", hosts: ["other.example"])])])
    #expect(try await rig.settle() == .allow)
    #expect(total(rig.drain(), \.allowedFlows) == 1)
}

@Test func responsibleAppTargetingBlocksAHelperOfTheTargetedApp() async throws {
    let origin = FlowOrigin(process: Fixtures.chromeHelper, app: Fixtures.chrome)
    let rig = EngineRig(origin: origin)
    rig.apply([try Fixtures.blockAll()])
    #expect(try await rig.settle() == .drop)
    #expect(await rig.blocks.waitForCount(1))
    #expect(rig.blockedDeltas.first?.key.origin == origin)

    let lone = EngineRig(origin: FlowOrigin(process: Fixtures.chromeHelper, app: nil))
    lone.apply([try Fixtures.blockAll()])
    #expect(try await lone.settle() == .allow)
}

// MARK: - Dropped flows

@Test func droppedFlowIgnoresLaterStatisticsAndClose() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.blockAll()])
    let id = UUID()
    #expect(try await rig.settle(id: id) == .drop)
    #expect(await rig.blocks.waitForCount(1))
    rig.engine.statistics(id: id, totalIn: 100, totalOut: 200)
    rig.engine.flowClosed(id: id, totalIn: 300, totalOut: 400)
    rig.engine.statistics(id: id, totalIn: 500, totalOut: 600)
    try await rig.barrier()
    #expect(rig.drain().isEmpty)
    #expect(rig.drain().isEmpty)
    #expect(rig.blocks.events.count == 1)
}

@Test func droppedFlowOfAPendingBurstAlsoStaysOutOfDrain() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate)
    rig.apply([try Fixtures.blockAll()])
    let id = UUID()
    #expect(rig.engine.newFlow(request(id, try Fixtures.facts())) == .pending)
    gate.open()
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    rig.engine.flowClosed(id: id, totalIn: 10, totalOut: 10)
    try await rig.barrier()
    #expect(rig.drain().isEmpty)
}

@Test func statisticsAndCloseForAnUnknownFlowCreateNothing() async throws {
    let rig = EngineRig()
    rig.apply([])
    rig.engine.statistics(id: UUID(), totalIn: 5, totalOut: 5)
    rig.engine.flowClosed(id: UUID(), totalIn: 5, totalOut: 5)
    #expect(rig.drain().isEmpty)
}

// MARK: - Statistics (Review Focus 5, saturating counters)

@Test func cumulativeTotalsBecomeByteDeltasAndNeverGoBackwards() async throws {
    let start = Date(timeIntervalSince1970: 1_700_000_000)
    let clock = TestClock(start)
    let rig = EngineRig(resolver: FakeResolver(origin: Fixtures.chromeOrigin), clock: clock)
    rig.apply([])
    let id = UUID()
    try await rig.settle(id: id)
    _ = rig.drain()

    let later = start.addingTimeInterval(5)
    clock.set(later)
    rig.engine.statistics(id: id, totalIn: 100, totalOut: 40)
    let first = rig.drain()
    #expect(first.map(\.key) == [Fixtures.key()])
    #expect(first.first?.stats.bytesIn == 100)
    #expect(first.first?.stats.bytesOut == 40)
    #expect(first.first?.stats.allowedFlows == 0)
    #expect(first.first?.stats.lastSeen == later)

    rig.engine.statistics(id: id, totalIn: 10, totalOut: 5)
    #expect(total(rig.drain(), \.bytesIn) == 0)

    rig.engine.flowClosed(id: id, totalIn: 300, totalOut: 60)
    let closing = rig.drain()
    #expect(total(closing, \.bytesIn) == 200)
    #expect(total(closing, \.bytesOut) == 20)

    rig.engine.statistics(id: id, totalIn: 5_000, totalOut: 5_000)
    rig.engine.flowClosed(id: id, totalIn: 9_000, totalOut: 9_000)
    #expect(rig.drain().isEmpty)
}

@Test func drainEmptiesThePendingDeltas() async throws {
    let rig = EngineRig()
    rig.apply([])
    let id = UUID()
    try await rig.settle(id: id)
    rig.engine.statistics(id: id, totalIn: 7, totalOut: 9)
    #expect(!rig.drain().isEmpty)
    #expect(rig.drain().isEmpty)
    rig.engine.statistics(id: id, totalIn: 17, totalOut: 9)
    #expect(total(rig.drain(), \.bytesIn) == 10)
}

@Test func byteCountersSaturateAtUInt64MaxInsteadOfWrapping() async throws {
    let rig = EngineRig()
    rig.apply([])
    let a = UUID()
    let b = UUID()
    try await rig.settle(id: a)
    try await rig.settle(id: b)
    _ = rig.drain()
    rig.engine.statistics(id: a, totalIn: .max - 5, totalOut: .max)
    rig.engine.statistics(id: b, totalIn: 10, totalOut: .max)
    let drained = rig.drain()
    #expect(drained.map(\.key) == [Fixtures.key()])
    #expect(drained.first?.stats.bytesIn == .max)
    #expect(drained.first?.stats.bytesOut == .max)
    rig.engine.flowClosed(id: a, totalIn: .max, totalOut: .max)
    rig.engine.flowClosed(id: b, totalIn: .max, totalOut: .max)
    #expect(total(rig.drain(), \.bytesIn) > 0)
}

// MARK: - Snapshots

@Test func applyReplacesRulesForNewFlowsAndAcceptsAnyRevision() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.blockAll()], revision: 5)
    #expect(rig.engine.appliedRevision == 5)
    let tokens = Fixtures.tokens(1)
    #expect(try await rig.settle(tokens) == .drop)

    rig.apply([], revision: 2)
    #expect(rig.engine.appliedRevision == 2)
    #expect(rig.engine.newFlow(request(UUID(), tokens, try Fixtures.facts())) == .decided(.allow))

    rig.apply([try Fixtures.blockAll()], revision: 9)
    #expect(rig.engine.appliedRevision == 9)
    #expect(rig.engine.newFlow(request(UUID(), tokens, try Fixtures.facts())) == .decided(.drop))
}

@Test func applyingASnapshotDoesNotTouchFlowsAlreadyDecided() async throws {
    let rig = EngineRig()
    rig.apply([], revision: 1)
    let id = UUID()
    try await rig.settle(id: id)
    _ = rig.drain()
    rig.apply([try Fixtures.blockAll()], revision: 2)
    rig.engine.statistics(id: id, totalIn: 30, totalOut: 20)
    let drained = rig.drain()
    #expect(total(drained, \.bytesIn) == 30)
    #expect(total(drained, \.bytesOut) == 20)
    #expect(total(drained, \.blockedFlows) == 0)
    #expect(rig.blockedDeltas.isEmpty)
}

@Test func pendingFlowUsesThePolicyCurrentWhenResolutionCompletes() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate)
    rig.apply([], revision: 1)
    let id = UUID()
    #expect(rig.engine.newFlow(request(id, try Fixtures.facts())) == .pending)
    rig.apply([try Fixtures.blockAll()], revision: 2)
    gate.open()
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    #expect(rig.resumes.events.first { $0.id == id }?.verdict == .drop)
    #expect(await rig.blocks.waitForCount(1))
}

@Test func pendingFlowIsAllowedWhenThePolicyIsRemovedBeforeResolutionCompletes() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate)
    rig.apply([try Fixtures.blockAll()], revision: 1)
    let id = UUID()
    #expect(rig.engine.newFlow(request(id, try Fixtures.facts())) == .pending)
    rig.apply([], revision: 2)
    gate.open()
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]) == [Resume(id: id, verdict: .allow)])
    #expect(rig.blockedDeltas.isEmpty)
}

// MARK: - Comparison against the evaluator

@Test func engineVerdictsAndOutcomesMatchTheEvaluatorOnRandomFlows() async throws {
    let seed: UInt64 = 0x5EC_A6E4
    var rng = SeededGenerator(seed: seed)
    let policy = try Fixtures.policy(rules: [
        Fixtures.rule(id: "r1", hosts: ["*.evil.com"]),
        Fixtures.rule(id: "r2", ports: [22], action: "ask", askDefault: "block"),
        Fixtures.rule(id: "r3", ports: [53], proto: "udp", action: "ask", askDefault: "allow"),
        Fixtures.rule(id: "r4", hosts: ["audit.com"], audit: true),
        Fixtures.rule(id: "r5", cidrs: ["10.0.0.0/8"], ports: [8080], audit: true),
    ])
    let reference = CompiledPolicySet(policies: [policy])
    let rig = EngineRig()
    rig.apply([policy])
    let hosts: [String?] = [nil, "evil.com", "a.evil.com", "audit.com", "example.com"]
    let ips = ["10.1.2.3", "93.184.215.14"]
    let ports = [22, 53, 80, 443, 8080]
    var expectedBlocked: UInt64 = 0
    var expectedWould: UInt64 = 0
    var expectedAllowed: UInt64 = 0
    var expectedKinds: [DecisionKind: Int] = [:]
    var expectedAudit: [RuleRef: UInt64] = [:]
    for step in 0..<300 {
        let facts = try Fixtures.facts(
            host: rng.pick(hosts), ip: rng.pick(ips), port: rng.pick(ports),
            transport: rng.chance(50) ? .tcp : .udp, direction: rng.chance(50) ? .outbound : .inbound)
        let decision = reference.evaluate(origin: Fixtures.chromeOrigin, flow: facts)
        let dropped: Bool
        switch decision.verdict {
        case .allow:
            dropped = false
        case .block:
            dropped = true
            expectedKinds[.blocked, default: 0] += 1
        case .ask(_, let settings):
            dropped = settings.defaultAnswer == .block
            expectedKinds[dropped ? .askTimedOutBlocked : .askTimedOutAllowed, default: 0] += 1
        }
        if dropped {
            expectedBlocked += 1
        } else if decision.auditHits.isEmpty {
            expectedAllowed += 1
        } else {
            expectedWould += 1
        }
        for hit in decision.auditHits { expectedAudit[hit, default: 0] += 1 }
        let actual = try await rig.settleAsk(facts: facts)
        let expected: EngineVerdict = dropped ? .drop : .allow
        #expect(actual == expected, "seed \(seed) step \(step): \(facts) engine \(actual) reference \(expected)")
    }
    let blockedTarget = expectedBlocked
    let decisionTarget = expectedKinds.values.reduce(0, +)
    #expect(await rig.blocks.wait { total($0.flatMap { $0 }, \.blockedFlows) >= blockedTarget })
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= decisionTarget })
    #expect(total(rig.blockedDeltas, \.blockedFlows) == expectedBlocked, "seed \(seed)")
    let report = rig.engine.drainReport()
    #expect(total(report.deltas, \.wouldBlockFlows) == expectedWould, "seed \(seed)")
    #expect(total(report.deltas, \.allowedFlows) == expectedAllowed, "seed \(seed)")
    #expect(total(report.deltas, \.blockedFlows) == 0, "seed \(seed)")
    #expect(report.decisions.isEmpty, "seed \(seed)")
    #expect(auditTotals(report) == expectedAudit, "seed \(seed)")
    var actualKinds: [DecisionKind: Int] = [:]
    for decision in rig.decisions { actualKinds[decision.kind, default: 0] += 1 }
    #expect(actualKinds == expectedKinds, "seed \(seed)")
}

// MARK: - Peek (hostname not final)

private func hostRulePolicy() throws -> Policy {
    try Fixtures.policy(rules: [Fixtures.rule(id: "host1", hosts: ["example.com"])])
}

@Test func hostnameMattersReturnsPeek() async throws {
    let rig = EngineRig()
    rig.apply([try hostRulePolicy()])
    #expect(try await rig.settle(facts: try Fixtures.facts(host: nil), hostnameFinal: false) == .peek)
    // Once the identity is cached the same answer comes inline.
    #expect(try rig.send(facts: try Fixtures.facts(host: nil), hostnameFinal: false) == .decided(.peek))
}

@Test func flowRequestsAreNotFinalUnlessTheAdapterSaysSo() async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    rig.apply([try hostRulePolicy()])
    let unmarked = FlowRequest(id: UUID(), tokens: Fixtures.tokens(1), facts: try Fixtures.facts(host: nil))
    #expect(rig.engine.newFlow(unmarked) == .decided(.peek))
}

@Test func hostnameFinalNeverPeeks() async throws {
    let rig = EngineRig()
    rig.apply([try hostRulePolicy()])
    // Unknown hostname, host rule on this app: the verdict is the evaluator's, with the host treated as unknown.
    #expect(try await rig.settle(facts: try Fixtures.facts(host: nil), hostnameFinal: true) == .allow)
    #expect(try rig.send(facts: try Fixtures.facts(host: nil), hostnameFinal: true) == .decided(.allow))
    #expect(try rig.send(facts: try Fixtures.facts(host: "example.com"), hostnameFinal: true) == .decided(.drop))
}

@Test func aKnownHostnameNeverPeeksEvenWhenNotMarkedFinal() async throws {
    let rig = EngineRig()
    rig.apply([try hostRulePolicy()])
    #expect(try await rig.settle(facts: try Fixtures.facts(host: "example.com"), hostnameFinal: false) == .drop)
}

@Test func peekedFlowIsNotRecordedUntilDecided() async throws {
    let rig = EngineRig()
    let policy = try Fixtures.policy(rules: [Fixtures.rule(id: "audit1", hosts: ["example.com"], audit: true)])
    rig.apply([policy])
    let id = UUID()
    #expect(try await rig.settle(facts: try Fixtures.facts(host: nil), id: id, hostnameFinal: false) == .peek)
    rig.engine.statistics(id: id, totalIn: 10, totalOut: 10)
    let early = rig.engine.drainReport()
    #expect(early.deltas.isEmpty)
    #expect(early.auditCounts.isEmpty)
    #expect(rig.reports.events.isEmpty)

    // The adapter decides again with the SNI; only now is the flow counted, once.
    #expect(try rig.send(facts: try Fixtures.facts(host: "example.com"), id: id) == .decided(.allow))
    let late = rig.engine.drainReport()
    #expect(total(late.deltas, \.wouldBlockFlows) == 1)
    #expect(total(late.deltas, \.allowedFlows) == 0)
    #expect(auditTotals(late) == [Fixtures.ref(policy, "audit1"): 1])
}

@Test func peekedFlowWithABlockRuleRecordsNothingBeforeTheFinalVerdict() async throws {
    let rig = EngineRig()
    rig.apply([try hostRulePolicy()])
    #expect(try await rig.settle(facts: try Fixtures.facts(host: nil), hostnameFinal: false) == .peek)
    try await rig.barrier()
    #expect(rig.reports.events.isEmpty)
    #expect(rig.decisions.isEmpty)
    #expect(rig.drain().isEmpty)
}

@Test func peekTakesPrecedenceOverAnAskPromptWhileTheHostnameMatters() async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.policy(rules: [
        Fixtures.rule(id: "ask1", hosts: ["*"], action: "ask", askDefault: "block"),
        Fixtures.rule(id: "host1", hosts: ["other.example"], audit: true),
    ])])
    #expect(try await rig.settle(facts: try Fixtures.facts(host: nil), hostnameFinal: false) == .peek)
    try await rig.barrier()
    #expect(rig.prompts.events.isEmpty)
    #expect(rig.schedule.count == 0)
    // With the hostname final the same flow asks.
    #expect(try rig.send(facts: try Fixtures.facts(host: nil), hostnameFinal: true) == .pending)
    try await rig.waitForPrompts(1)
}

@Test func udpNeverPeeksEvenWithHostRulesAndNoHostname() async throws {
    let rig = EngineRig()
    rig.apply([try hostRulePolicy()])
    #expect(try await rig.settle(facts: try Fixtures.facts(host: nil, transport: .udp), hostnameFinal: false) == .allow)
}

// MARK: - Audit counts and enforced records

@Test func auditHitsAreDrainedAsCounts() async throws {
    let rig = EngineRig()
    let policy = try Fixtures.policy(rules: [
        Fixtures.rule(id: "audit-host", hosts: ["example.com"], audit: true),
        Fixtures.rule(id: "audit-port", ports: [443], audit: true),
    ])
    rig.apply([policy])
    for _ in 0..<3 { #expect(try await rig.settle() == .allow) }
    try await rig.barrier()
    let report = rig.engine.drainReport()
    #expect(auditTotals(report) == [
        Fixtures.ref(policy, "audit-host"): 3,
        Fixtures.ref(policy, "audit-port"): 3,
    ])
    #expect(report.decisions.isEmpty)
    #expect(rig.reports.events.isEmpty)
    #expect(rig.decisions.isEmpty)
    // Counts are drained, not kept.
    #expect(rig.engine.drainReport().auditCounts.isEmpty)
}

@Test func auditHitOnABlockedFlowIsCountedAndSentOnlyWithTheDrain() async throws {
    let rig = EngineRig()
    let policy = try Fixtures.policy(rules: [
        Fixtures.rule(id: "block1", hosts: ["example.com"]),
        Fixtures.rule(id: "audit1", hosts: ["example.com"], audit: true),
    ])
    rig.apply([policy])
    #expect(try await rig.settle() == .drop)
    #expect(await rig.reports.waitForCount(1))
    #expect(rig.reports.events.allSatisfy { $0.auditCounts.isEmpty })
    #expect(auditTotals(rig.engine.drainReport()) == [Fixtures.ref(policy, "audit1"): 1])
}

@Test func drainReportNeverCarriesDecisionsAndIsStampedWithTheEngineTime() async throws {
    let start = Date(timeIntervalSince1970: 1_700_000_000)
    let rig = EngineRig(resolver: FakeResolver(origin: Fixtures.chromeOrigin), clock: TestClock(start))
    rig.apply([try Fixtures.blockAll()])
    #expect(try await rig.settle() == .drop)
    #expect(await rig.reports.waitForCount(1))
    let later = start.addingTimeInterval(7)
    rig.clock.set(later)
    let report = rig.engine.drainReport()
    #expect(report.decisions.isEmpty)
    #expect(report.at == later)
}

@Test func blockRecordSentImmediately() async throws {
    let start = Date(timeIntervalSince1970: 1_700_000_000)
    let rig = EngineRig(resolver: FakeResolver(origin: Fixtures.chromeOrigin), clock: TestClock(start))
    let policy = try Fixtures.policy(rules: [Fixtures.rule(id: "block1", hosts: ["example.com"])])
    rig.apply([policy])
    #expect(try await rig.settle() == .drop)
    #expect(await rig.reports.waitForCount(1))
    try await rig.barrier()
    let reports = rig.reports.events
    #expect(reports.count == 1)
    let report = try #require(reports.first)
    #expect(report.at == start)
    #expect(report.deltas.map(\.key) == [Fixtures.key()])
    #expect(report.deltas.first?.stats.blockedFlows == 1)
    #expect(report.decisions == [
        DecisionEvent(at: start, key: Fixtures.key(), kind: .blocked, rule: Fixtures.ref(policy, "block1")),
    ])
    #expect(report.auditCounts.isEmpty)
}

@Test func blockRecordNamesTheWinningRuleWhenSeveralRulesMatch() async throws {
    let rig = EngineRig()
    let policy = try Fixtures.policy(rules: [
        Fixtures.rule(id: "b-second", hosts: ["*"]),
        Fixtures.rule(id: "a-first", hosts: ["example.com"]),
        Fixtures.rule(id: "ask1", hosts: ["*"], action: "ask", askDefault: "allow"),
    ])
    rig.apply([policy])
    #expect(try await rig.settle() == .drop)
    #expect(await rig.reports.waitForCount(1))
    #expect(rig.decisions.map(\.rule) == [Fixtures.ref(policy, "a-first")])
}
