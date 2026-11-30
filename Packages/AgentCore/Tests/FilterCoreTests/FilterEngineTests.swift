import AgentIPC
import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing
import FilterCore

private func request(_ id: UUID, _ tokens: FlowTokens, _ facts: FlowFacts) -> FlowRequest {
    FlowRequest(id: id, tokens: tokens, facts: facts)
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

// MARK: - Ask in M1

@Test(arguments: [("block", EngineVerdict.drop), ("allow", EngineVerdict.allow)])
func askRuleIsAppliedAsItsDefaultAnswer(answer: String, expected: EngineVerdict) async throws {
    let rig = EngineRig()
    rig.apply([try Fixtures.policy(rules: [Fixtures.rule(id: "ask1", hosts: ["*"], action: "ask", askDefault: answer)])])
    #expect(try await rig.settle() == expected)
    #expect(try await rig.settle() == expected)
    try await rig.barrier()
    let blocked = total(rig.blockedDeltas, \.blockedFlows)
    let allowed = total(rig.drain(), \.allowedFlows)
    #expect(blocked == (expected == .drop ? 2 : 0))
    #expect(allowed == (expected == .allow ? 2 : 0))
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
    #expect(try await rig.settle() == .allow)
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
    for step in 0..<300 {
        let facts = try Fixtures.facts(
            host: rng.pick(hosts), ip: rng.pick(ips), port: rng.pick(ports),
            transport: rng.chance(50) ? .tcp : .udp, direction: rng.chance(50) ? .outbound : .inbound)
        let decision = reference.evaluate(origin: Fixtures.chromeOrigin, flow: facts)
        let expected: EngineVerdict
        switch decision.verdict {
        case .allow: expected = .allow
        case .block: expected = .drop
        case .ask(_, let settings): expected = settings.defaultAnswer == .block ? .drop : .allow
        }
        switch (expected, decision.auditHits.isEmpty) {
        case (.drop, _): expectedBlocked += 1
        case (.allow, false): expectedWould += 1
        case (.allow, true): expectedAllowed += 1
        }
        let actual = try await rig.settle(facts: facts)
        #expect(actual == expected, "seed \(seed) step \(step): \(facts) engine \(actual) reference \(expected)")
    }
    let blockedTarget = expectedBlocked
    #expect(await rig.blocks.wait { total($0.flatMap { $0 }, \.blockedFlows) >= blockedTarget })
    #expect(total(rig.blockedDeltas, \.blockedFlows) == expectedBlocked, "seed \(seed)")
    let drained = rig.drain()
    #expect(total(drained, \.wouldBlockFlows) == expectedWould, "seed \(seed)")
    #expect(total(drained, \.allowedFlows) == expectedAllowed, "seed \(seed)")
    #expect(total(drained, \.blockedFlows) == 0, "seed \(seed)")
}
