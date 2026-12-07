import AgentIPC
import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing
import FilterCore

// Written before Task 6 exists, against the plan's FilterEngine interface. Choices the plan leaves open, all taken in
// the direction that is safer for a security product:
// - a TCP ask on a flow that is paused for its identity ends in a prompt, never in the default, once the identity
//   resolves;
// - a UDP ask takes the rule's default at once and never consults the answer cache;
// - a `DecisionEvent` is stamped with the wall time of the decision (the answer, the timeout, the re-decision);
// - an audit hit is counted for every flow that gets a final verdict, whatever the enforced outcome, and never for a
//   waiting or peeked flow.

private let timeout: TimeInterval = 5

private func askRule(
    _ id: String = "ask1", hosts: [String] = ["*"], ports: [Int] = [], answer: String = "block", timeout: Int = 30
) -> String {
    Fixtures.rule(id: id, hosts: hosts, ports: ports, action: "ask", askDefault: answer, askTimeout: timeout)
}

private func askPolicy(
    answer: String = "block", hosts: [String] = ["*"], timeout: Int = 30, extra: [String] = []
) throws -> Policy {
    try Fixtures.policy(rules: [askRule("ask1", hosts: hosts, answer: answer, timeout: timeout)] + extra)
}

private func oppositeDefault(of answer: AskAnswer) -> String { answer == .allow ? "block" : "allow" }

private func verdict(of answer: AskAnswer) -> EngineVerdict { answer == .allow ? .allow : .drop }

private func answeredKind(_ answer: AskAnswer) -> DecisionKind { answer == .allow ? .askAllowed : .askBlocked }

private func timedOutKind(_ answer: AskAnswer) -> DecisionKind {
    answer == .allow ? .askTimedOutAllowed : .askTimedOutBlocked
}

private func flowFacts(
    _ host: String? = "example.com", ip: String = "93.184.215.14", port: Int = 443, transport: FlowTransport = .tcp
) throws -> FlowFacts {
    try Fixtures.facts(host: host, ip: ip, port: port, transport: transport)
}

private func reply(_ prompt: AskPrompt, _ answer: AskAnswer) -> AskReply {
    AskReply(promptID: prompt.id, answer: answer)
}

private let otherMatch = #"{"signing_id":"com.test.other","team_id":"TEAMX"}"#
private var otherOrigin: FlowOrigin {
    FlowOrigin(process: Fixtures.identity(signingID: "com.test.other", teamID: "TEAMX", path: "/Applications/Other"), app: nil)
}

private func countOf(_ id: UUID, in resumes: [Resume]) -> [EngineVerdict] {
    resumes.filter { $0.id == id }.map(\.verdict)
}

// MARK: - Opening a prompt

@Test(arguments: [5, 45, 60])
func tcpAskPausesAndPromptsWithTheRulesLabelAndTimeout(timeout: Int) async throws {
    let rig = EngineRig()
    let policy = try askPolicy(answer: "allow", timeout: timeout)
    rig.apply([policy])
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(prompt.rule == Fixtures.ref(policy, "ask1"))
    #expect(prompt.rule.policyName == "Alpha")
    #expect(prompt.rule.ruleID == "ask1")
    #expect(prompt.destination == "example.com")
    #expect(prompt.port == 443)
    #expect(prompt.timeoutSeconds == timeout)
    #expect(prompt.defaultAnswer == .allow)
    #expect(prompt.origin == Fixtures.chromeOrigin)
    #expect(prompt.openedAt == rig.clock.now)
    #expect(rig.schedule.delays == [.seconds(timeout)])
    #expect(rig.engine.openPrompts() == [prompt])
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]).isEmpty)
    #expect(rig.reports.events.isEmpty)
    #expect(rig.closedPrompts.events.isEmpty)
    #expect(rig.drain().isEmpty)
}

@Test func anIPOnlyFlowPromptsWithTheIPAsDestination() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy()])
    #expect(try rig.send(facts: try flowFacts(nil, ip: "203.0.113.9")) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(prompt.destination == "203.0.113.9")
}

@Test func fiftyFlowsToOneHostRaiseOnePromptAndOneTimer() async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    rig.apply([try askPolicy()])
    let ids = (0..<50).map { _ in UUID() }
    for id in ids { #expect(try rig.send(id: id) == .pending) }
    try await rig.waitForPrompts(1)
    #expect(rig.prompts.events.count == 1)
    #expect(rig.schedule.count == 1)
    #expect(rig.engine.openPrompts().count == 1)
    #expect(rig.engine.answer(reply(rig.prompts.events[0], .allow)))
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: Set(ids)) })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel]).filter { ids.contains($0.id) }
    #expect(resumed.count == 50)
    #expect(resumed.allSatisfy { $0.verdict == .allow })
}

@Test func aBurstOfPausedFlowsResolvesIntoOnePromptPerDestination() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate)
    rig.apply([try askPolicy()])
    let hostsOfFlows = (0..<10).map { $0.isMultiple(of: 2) ? "a.example" : "b.example" }
    let ids = hostsOfFlows.map { _ in UUID() }
    for (index, host) in hostsOfFlows.enumerated() {
        #expect(try rig.send(facts: try flowFacts(host), id: ids[index]) == .pending)
    }
    gate.open()
    let prompts = try await rig.waitForPrompts(2)
    #expect(Set(prompts.map(\.destination)) == ["a.example", "b.example"])
    #expect(rig.schedule.count == 2)
    for prompt in prompts { #expect(rig.engine.answer(reply(prompt, .block))) }
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: Set(ids)) })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel])
    #expect(resumed.count == 10)
    #expect(resumed.allSatisfy { $0.verdict == .drop })
}

@Test func helperAndItsAppShareOnePrompt() async throws {
    let rig = EngineRig()
    let helperTokens = Fixtures.tokens(2)
    rig.resolver.set(helperTokens, FlowOrigin(process: Fixtures.chromeHelper, app: Fixtures.chrome))
    try await rig.warmIdentity(Fixtures.tokens(1))
    try await rig.warmIdentity(helperTokens)
    rig.apply([try askPolicy()])
    let appFlow = UUID()
    let helperFlow = UUID()
    #expect(try rig.send(Fixtures.tokens(1), id: appFlow) == .pending)
    #expect(try rig.send(helperTokens, id: helperFlow) == .pending)
    try await rig.waitForPrompts(1)
    #expect(rig.prompts.events.count == 1)
    #expect(rig.schedule.count == 1)
    #expect(rig.engine.answer(reply(rig.prompts.events[0], .allow)))
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: [appFlow, helperFlow]) })
}

@Test func differentAppsOrHostsOpenSeparatePrompts() async throws {
    let rig = EngineRig()
    let otherTokens = Fixtures.tokens(2)
    rig.resolver.set(otherTokens, otherOrigin)
    try await rig.warmIdentity(Fixtures.tokens(1))
    try await rig.warmIdentity(otherTokens)
    let policy = try Fixtures.policy(
        match: Fixtures.chromeMatch + "," + otherMatch, rules: [askRule("ask1")])
    rig.apply([policy])
    #expect(try rig.send(Fixtures.tokens(1), facts: try flowFacts("example.com")) == .pending)
    #expect(try rig.send(Fixtures.tokens(1), facts: try flowFacts("other.example")) == .pending)
    #expect(try rig.send(otherTokens, facts: try flowFacts("example.com")) == .pending)
    let prompts = try await rig.waitForPrompts(3)
    #expect(prompts.map(\.destination).sorted() == ["example.com", "example.com", "other.example"])
    #expect(Set(prompts.map(\.id)).count == 3)
    #expect(Set(prompts.map(\.origin)) == [Fixtures.chromeOrigin, otherOrigin])
    #expect(rig.schedule.count == 3)
}

@Test func hostCaseAndAnEmptyHostnameNormaliseTheDestination() async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    rig.apply([try askPolicy()])
    #expect(try rig.send(facts: try flowFacts("Example.COM")) == .pending)
    #expect(try rig.send(facts: try flowFacts("example.com")) == .pending)
    #expect(try rig.send(facts: try flowFacts("")) == .pending)
    #expect(try rig.send(facts: try flowFacts(nil)) == .pending)
    let prompts = try await rig.waitForPrompts(2)
    #expect(rig.prompts.events.count == 2)
    #expect(Set(prompts.map(\.destination)) == ["example.com", "93.184.215.14"])
}

// MARK: - Answers and timeouts

@Test(arguments: [AskAnswer.allow, AskAnswer.block])
func answerAllowResumesAllJoinedFlows(answer: AskAnswer) async throws {
    let rig = EngineRig()
    let policy = try askPolicy(answer: oppositeDefault(of: answer))
    rig.apply([policy])
    let ids = (0..<3).map { _ in UUID() }
    for id in ids { #expect(try rig.send(id: id) == .pending) }
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.prompts.events.count == 1)

    #expect(rig.engine.answer(reply(prompt, answer)))
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: Set(ids)) })
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 3 })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel])
    #expect(resumed.count == 3)
    #expect(Set(resumed.map(\.id)) == Set(ids))
    #expect(resumed.allSatisfy { $0.verdict == verdict(of: answer) })
    let decisions = rig.decisions
    #expect(decisions.map(\.kind) == Array(repeating: answeredKind(answer), count: 3))
    #expect(decisions.allSatisfy { $0.rule == Fixtures.ref(policy, "ask1") && $0.key == Fixtures.key() })
    #expect(rig.closedPrompts.events == [prompt.id])
    #expect(rig.engine.openPrompts().isEmpty)
    #expect(!rig.engine.answer(reply(prompt, answer)))
}

@Test func askAllowedFlowIsOpenedInAggregator() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy()])
    let id = UUID()
    #expect(try rig.send(id: id) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.drain().isEmpty)
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    let first = rig.drain()
    #expect(first.map(\.key) == [Fixtures.key()])
    #expect(first.first?.stats.allowedFlows == 1)
    #expect(first.first?.stats.blockedFlows == 0)
    #expect(first.first?.stats.wouldBlockFlows == 0)
    #expect(rig.blockedDeltas.isEmpty)

    rig.engine.statistics(id: id, totalIn: 100, totalOut: 40)
    rig.engine.flowClosed(id: id, totalIn: 150, totalOut: 50)
    let bytes = rig.drain()
    #expect(total(bytes, \.bytesIn) == 150)
    #expect(total(bytes, \.bytesOut) == 50)
    #expect(total(bytes, \.allowedFlows) == 0)
}

@Test func askBlockedFlowCountsAsBlocked() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy(answer: "allow")])
    let id = UUID()
    #expect(try rig.send(id: id) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, .block)))
    #expect(await rig.blocks.wait { total($0.flatMap { $0 }, \.blockedFlows) >= 1 })
    try await rig.barrier()
    #expect(rig.blockedDeltas.map(\.key) == [Fixtures.key()])
    #expect(total(rig.blockedDeltas, \.blockedFlows) == 1)
    #expect(total(rig.blockedDeltas, \.allowedFlows) == 0)
    rig.engine.statistics(id: id, totalIn: 10, totalOut: 10)
    rig.engine.flowClosed(id: id, totalIn: 20, totalOut: 20)
    #expect(rig.drain().isEmpty)
}

@Test(arguments: [AskAnswer.allow, AskAnswer.block])
func timeoutAppliesDefaultAndIsNotCached(defaultAnswer: AskAnswer) async throws {
    let rig = EngineRig()
    let policy = try askPolicy(answer: defaultAnswer.rawValue)
    rig.apply([policy])
    let id = UUID()
    #expect(try rig.send(id: id) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    rig.schedule.fire(0)
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    #expect(await rig.reports.wait { !$0.flatMap(\.decisions).isEmpty })
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]) == [Resume(id: id, verdict: verdict(of: defaultAnswer))])
    #expect(rig.decisions == [
        DecisionEvent(
            at: rig.clock.now, key: Fixtures.key(), kind: timedOutKind(defaultAnswer),
            rule: Fixtures.ref(policy, "ask1")),
    ])
    #expect(rig.closedPrompts.events == [prompt.id])
    #expect(rig.engine.openPrompts().isEmpty)

    #expect(try rig.send() == .pending)
    let prompts = try await rig.waitForPrompts(2)
    #expect(prompts[1].id != prompt.id)
    #expect(rig.schedule.count == 2)
}

@Test func lateAnswerReturnsFalseAfterATimeoutAndDoesNotResumeAgain() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy()])
    let id = UUID()
    #expect(try rig.send(id: id) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    rig.schedule.fire(0)
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    #expect(!rig.engine.answer(reply(prompt, .allow)))
    #expect(!rig.engine.answer(reply(prompt, .block)))
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]) == [Resume(id: id, verdict: .drop)])
    #expect(rig.closedPrompts.events == [prompt.id])
    // The late answer is not remembered either.
    #expect(try rig.send() == .pending)
    try await rig.waitForPrompts(2)
}

@Test func aStaleTimerAfterAnAnswerDoesNothing() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy()])
    let id = UUID()
    #expect(try rig.send(id: id) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    rig.schedule.fire(0)
    rig.schedule.fire(0)
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 1 })
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]) == [Resume(id: id, verdict: .allow)])
    #expect(rig.decisions.map(\.kind) == [.askAllowed])
    #expect(rig.closedPrompts.events == [prompt.id])
    #expect(!rig.engine.answer(reply(prompt, .block)))
}

@Test func anAnswerForAnUnknownPromptReturnsFalseAndChangesNothing() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy()])
    #expect(!rig.engine.answer(AskReply(promptID: UUID(), answer: .allow)))
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(!rig.engine.answer(AskReply(promptID: UUID(), answer: .allow)))
    #expect(rig.engine.openPrompts() == [prompt])
    #expect(rig.resumes.events.isEmpty)
}

@Test func theAnswerRecordIsStampedWithTheTimeOfTheAnswer() async throws {
    let start = Date(timeIntervalSince1970: 1_700_000_000)
    let rig = EngineRig(resolver: FakeResolver(origin: Fixtures.chromeOrigin), clock: TestClock(start))
    rig.apply([try askPolicy()])
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    let later = start.addingTimeInterval(12)
    rig.clock.set(later)
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(await rig.reports.wait { !$0.flatMap(\.decisions).isEmpty })
    #expect(rig.decisions.map(\.at) == [later])
}

// MARK: - The answer cache

@Test(arguments: [AskAnswer.allow, AskAnswer.block])
func cachedAnswerDecidesImmediatelyForTenMinutes(answer: AskAnswer) async throws {
    let rig = EngineRig()
    let policy = try askPolicy(answer: oppositeDefault(of: answer))
    rig.apply([policy])
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, answer)))
    #expect(await rig.resumes.waitForCount(1))

    rig.monotonic.advance(by: .seconds(599))
    #expect(try rig.send() == .decided(verdict(of: answer)))
    #expect(rig.prompts.events.count == 1)
    #expect(rig.schedule.count == 1)
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 2 })
    #expect(rig.decisions.map(\.kind) == [answeredKind(answer), answeredKind(answer)])
    #expect(rig.decisions.allSatisfy { $0.rule == Fixtures.ref(policy, "ask1") })

    rig.monotonic.advance(by: .seconds(1))
    #expect(try rig.send() == .pending)
    try await rig.waitForPrompts(2)
}

@Test func theCacheIsKeyedByAppAndDestination() async throws {
    let rig = EngineRig()
    let otherTokens = Fixtures.tokens(2)
    rig.resolver.set(otherTokens, otherOrigin)
    try await rig.warmIdentity(Fixtures.tokens(1))
    try await rig.warmIdentity(otherTokens)
    rig.apply([try Fixtures.policy(match: Fixtures.chromeMatch + "," + otherMatch, rules: [askRule("ask1")])])
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(try rig.send() == .decided(.allow))
    #expect(try rig.send(facts: try flowFacts("Example.COM")) == .decided(.allow))
    #expect(try rig.send(facts: try flowFacts("other.example")) == .pending)
    #expect(try rig.send(otherTokens) == .pending)
    try await rig.waitForPrompts(3)
}

@Test func aCachedAnswerAlsoSettlesAFlowOfAnotherRuleToTheSameHost() async throws {
    let rig = EngineRig()
    let policy = try Fixtures.policy(rules: [
        askRule("ask-a", hosts: ["example.com"], ports: [443], answer: "block"),
        askRule("ask-b", hosts: ["example.com"], ports: [8443], answer: "block"),
    ])
    rig.apply([policy])
    #expect(try rig.send(facts: try flowFacts(port: 443)) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(try rig.send(facts: try flowFacts(port: 8443)) == .decided(.allow))
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 2 })
    let cached = try #require(rig.decisions.first { $0.key.port == 8443 })
    #expect(cached.kind == .askAllowed)
    #expect(cached.rule == Fixtures.ref(policy, "ask-b"))
    #expect(cached.key == Fixtures.key(port: 8443))
}

@Test func theCacheNeverSettlesUDPFlows() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy(answer: "block")])
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(try rig.send(facts: try flowFacts(transport: .udp)) == .decided(.drop))
    #expect(rig.prompts.events.count == 1)
}

// MARK: - UDP

@Test(arguments: [
    ("block", EngineVerdict.drop, DecisionKind.askTimedOutBlocked),
    ("allow", EngineVerdict.allow, DecisionKind.askTimedOutAllowed),
])
func udpAskUsesDefaultImmediately(answer: String, expected: EngineVerdict, kind: DecisionKind) async throws {
    let rig = EngineRig()
    let policy = try askPolicy(answer: answer)
    rig.apply([policy])
    let facts = try flowFacts(transport: .udp)
    #expect(try await rig.settle(facts: facts) == expected)
    #expect(try rig.send(facts: facts) == .decided(expected))
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 2 })
    try await rig.barrier()
    #expect(rig.prompts.events.isEmpty)
    #expect(rig.schedule.count == 0)
    #expect(rig.engine.openPrompts().isEmpty)
    #expect(rig.decisions.map(\.kind) == [kind, kind])
    #expect(rig.decisions.allSatisfy { $0.rule == Fixtures.ref(policy, "ask1") })
    #expect(rig.decisions.allSatisfy { $0.key == Fixtures.key(transport: .udp) })
}

// MARK: - Policy changes

@Test func samePoliciesNewRevisionKeepsDecisionCache() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy()], revision: 1)
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, .allow)))
    // A freshly decoded copy: the comparison is by content.
    rig.apply([try askPolicy()], revision: 2)
    #expect(rig.engine.appliedRevision == 2)
    #expect(try rig.send() == .decided(.allow))
    #expect(rig.prompts.events.count == 1)
}

@Test func samePoliciesWithANewRevisionKeepOpenPromptsAndTheirFlows() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy()], revision: 1)
    let id = UUID()
    #expect(try rig.send(id: id) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    rig.apply([try askPolicy()], revision: 2)
    let sentinel = try await rig.barrier()
    #expect(rig.closedPrompts.events.isEmpty)
    #expect(rig.engine.openPrompts() == [prompt])
    #expect(rig.resumed(except: [sentinel]).isEmpty)
    #expect(rig.prompts.events.count == 1)
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
}

@Test func changedPoliciesClearDecisionCache() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy(timeout: 30)], revision: 1)
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(try rig.send() == .decided(.allow))

    rig.apply([try askPolicy(timeout: 31)], revision: 1)
    #expect(try rig.send() == .pending)
    let prompts = try await rig.waitForPrompts(2)
    #expect(prompts[1].timeoutSeconds == 31)
}

@Test func removingAllPoliciesClearsTheCacheToo() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy()], revision: 1)
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, .block)))
    rig.apply([], revision: 2)
    rig.apply([try askPolicy()], revision: 3)
    #expect(try rig.send() == .pending)
    try await rig.waitForPrompts(2)
}

@Test func policyChangeRedecidesWaitingFlows() async throws {
    let rig = EngineRig()
    let before = try Fixtures.policy(rules: [
        askRule("ask-a", hosts: ["a.example"], ports: [443], answer: "allow"),
        askRule("ask-b", hosts: ["b.example"], ports: [443], answer: "block"),
        askRule("ask-c", hosts: ["c.example"], ports: [443], answer: "allow"),
        Fixtures.rule(
            id: "ask-e", cidrs: ["203.0.113.0/24"], ports: [9000], action: "ask", askDefault: "block"),
        Fixtures.rule(id: "audit-all", hosts: ["*"], audit: true),
    ])
    let after = try Fixtures.policy(rules: [
        Fixtures.rule(id: "block-a", hosts: ["a.example"], ports: [443]),
        askRule("ask-c", hosts: ["c.example"], ports: [443], answer: "allow"),
        Fixtures.rule(
            id: "ask-e", cidrs: ["203.0.113.0/24"], ports: [9000], action: "ask", askDefault: "block"),
        Fixtures.rule(id: "host-e", hosts: ["x.example"], ports: [9000]),
        Fixtures.rule(id: "audit-all", hosts: ["*"], audit: true),
    ])
    rig.apply([before], revision: 1)
    let flowA = UUID()
    let flowB = UUID()
    let flowC = UUID()
    let flowE = UUID()
    #expect(try rig.send(facts: try flowFacts("a.example"), id: flowA) == .pending)
    #expect(try rig.send(facts: try flowFacts("b.example"), id: flowB) == .pending)
    #expect(try rig.send(facts: try flowFacts("c.example"), id: flowC) == .pending)
    #expect(try rig.send(
        facts: try flowFacts(nil, ip: "203.0.113.9", port: 9000), id: flowE, hostnameFinal: false) == .pending)
    let oldPrompts = try await rig.waitForPrompts(4)
    #expect(oldPrompts.count == 4)
    #expect(rig.engine.openPrompts().count == 4)
    let waiting = rig.engine.drainReport()
    #expect(waiting.auditCounts.isEmpty)
    #expect(waiting.deltas.isEmpty)

    rig.apply([after], revision: 2)
    #expect(await rig.closedPrompts.waitForCount(4))
    #expect(await rig.resumes.waitForCount(3))
    let newPrompt = try await rig.waitForPrompts(5)[4]
    #expect(await rig.reports.wait { !$0.flatMap(\.decisions).isEmpty })
    let sentinel = try await rig.barrier()

    #expect(rig.closedPrompts.events.count == 4)
    #expect(Set(rig.closedPrompts.events) == Set(oldPrompts.map(\.id)))
    let resumed = rig.resumed(except: [sentinel])
    #expect(resumed.count == 3)
    #expect(countOf(flowA, in: resumed) == [.drop])
    #expect(countOf(flowB, in: resumed) == [.allow])
    #expect(countOf(flowC, in: resumed).isEmpty)
    #expect(countOf(flowE, in: resumed) == [.peek])
    #expect(rig.decisions == [
        DecisionEvent(
            at: rig.clock.now, key: Fixtures.key(endpoint: "a.example"), kind: .blocked,
            rule: Fixtures.ref(after, "block-a")),
    ])
    #expect(!oldPrompts.map(\.id).contains(newPrompt.id))
    #expect(newPrompt.rule == Fixtures.ref(after, "ask-c"))
    #expect(newPrompt.destination == "c.example")
    #expect(rig.engine.openPrompts() == [newPrompt])
    #expect(rig.schedule.count == 5)

    // The flows that reached a final verdict (a blocked, an allowed) are counted once each; the waiting and the
    // peeked flow are not.
    let drained = rig.engine.drainReport()
    #expect(auditTotals(drained) == [Fixtures.ref(after, "audit-all"): 2])
    #expect(total(drained.deltas, \.wouldBlockFlows) == 1)
    #expect(total(rig.blockedDeltas, \.blockedFlows) == 1)

    // Timers of the closed prompts are stale.
    for index in 0..<4 { rig.schedule.fire(index) }
    let second = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel, second]).count == 3)
    #expect(countOf(flowC, in: rig.resumes.events).isEmpty)
    #expect(rig.closedPrompts.events.count == 4)
    #expect(rig.decisions.count == 1)
    #expect(rig.prompts.events.count == 5)

    #expect(rig.engine.answer(reply(newPrompt, .block)))
    #expect(await rig.resumes.wait { $0.contains { $0.id == flowC } })
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 2 })
    #expect(await rig.closedPrompts.waitForCount(5))
    #expect(countOf(flowC, in: rig.resumes.events) == [.drop])
    #expect(rig.decisions.last?.kind == .askBlocked)
    #expect(rig.decisions.last?.rule == Fixtures.ref(after, "ask-c"))
    #expect(rig.closedPrompts.events.last == newPrompt.id)
    #expect(auditTotals(rig.engine.drainReport()) == [Fixtures.ref(after, "audit-all"): 1])
    #expect(rig.engine.drainReport().auditCounts.isEmpty)
}

@Test func policyChangeThatKeepsAnAskRuleGivesTheFlowANewPromptWithTheNewSettings() async throws {
    let rig = EngineRig()
    rig.apply([try askPolicy(answer: "block", timeout: 30)], revision: 1)
    let id = UUID()
    #expect(try rig.send(id: id) == .pending)
    let old = try await rig.waitForPrompts(1)[0]
    rig.apply([try askPolicy(answer: "allow", timeout: 20)], revision: 2)
    let new = try await rig.waitForPrompts(2)[1]
    #expect(new.id != old.id)
    #expect(new.timeoutSeconds == 20)
    #expect(new.defaultAnswer == .allow)
    #expect(rig.schedule.delays == [.seconds(30), .seconds(20)])
    #expect(!rig.engine.answer(reply(old, .allow)))
    // The re-decided flow takes the new rule's default at its new timeout.
    rig.schedule.fire(1)
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    #expect(countOf(id, in: rig.resumes.events) == [.allow])
}

// MARK: - Joined flows keep their own default

@Test func joinedFlowKeepsItsOwnRulesDefaultOnTimeout() async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    let policy = try Fixtures.policy(rules: [
        askRule("ask-a", hosts: ["example.com"], ports: [443], answer: "allow"),
        askRule("ask-b", hosts: ["example.com"], ports: [8443], answer: "block"),
    ])
    rig.apply([policy])
    let first = UUID()
    let second = UUID()
    #expect(try rig.send(facts: try flowFacts(port: 443), id: first) == .pending)
    #expect(try rig.send(facts: try flowFacts(port: 8443), id: second) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(prompt.rule == Fixtures.ref(policy, "ask-a"))
    #expect(prompt.port == 443)
    #expect(rig.schedule.count == 1)

    rig.schedule.fire(0)
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: [first, second]) })
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 2 })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel]).filter { [first, second].contains($0.id) }
    #expect(countOf(first, in: resumed) == [.allow])
    #expect(countOf(second, in: resumed) == [.drop])
    let byKey = Dictionary(uniqueKeysWithValues: rig.decisions.map { ($0.key.port, $0) })
    #expect(byKey[443]?.kind == .askTimedOutAllowed)
    #expect(byKey[443]?.rule == Fixtures.ref(policy, "ask-a"))
    #expect(byKey[8443]?.kind == .askTimedOutBlocked)
    #expect(byKey[8443]?.rule == Fixtures.ref(policy, "ask-b"))
}

@Test(arguments: [AskAnswer.allow, AskAnswer.block])
func aLiveAnswerSettlesJoinedFlowsOfOtherRulesAndRecordsEachOwnRule(answer: AskAnswer) async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    let policy = try Fixtures.policy(rules: [
        askRule("ask-a", hosts: ["example.com"], ports: [443], answer: "allow"),
        askRule("ask-b", hosts: ["example.com"], ports: [8443], answer: "block"),
    ])
    rig.apply([policy])
    #expect(try rig.send(facts: try flowFacts(port: 443)) == .pending)
    #expect(try rig.send(facts: try flowFacts(port: 8443)) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(rig.engine.answer(reply(prompt, answer)))
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 2 })
    let byKey = Dictionary(uniqueKeysWithValues: rig.decisions.map { ($0.key.port, $0) })
    #expect(byKey[443]?.kind == answeredKind(answer))
    #expect(byKey[443]?.rule == Fixtures.ref(policy, "ask-a"))
    #expect(byKey[8443]?.kind == answeredKind(answer))
    #expect(byKey[8443]?.rule == Fixtures.ref(policy, "ask-b"))
}

// MARK: - Limits

@Test(arguments: [AskAnswer.allow, AskAnswer.block])
func overThePromptLimitAFlowGetsItsDefaultAtOnceUncachedAndRecorded(defaultAnswer: AskAnswer) async throws {
    let rig = EngineRig(broker: AskBroker(promptLimit: 1))
    try await rig.warmIdentity()
    let policy = try askPolicy(answer: defaultAnswer.rawValue)
    rig.apply([policy])
    #expect(try rig.send(facts: try flowFacts("a.example")) == .pending)
    let first = try await rig.waitForPrompts(1)[0]

    let overflow = UUID()
    #expect(try await rig.settle(facts: try flowFacts("b.example"), id: overflow) == verdict(of: defaultAnswer))
    #expect(await rig.reports.wait { !$0.flatMap(\.decisions).isEmpty })
    #expect(rig.prompts.events.count == 1)
    #expect(rig.schedule.count == 1)
    #expect(rig.decisions == [
        DecisionEvent(
            at: rig.clock.now, key: Fixtures.key(endpoint: "b.example"), kind: timedOutKind(defaultAnswer),
            rule: Fixtures.ref(policy, "ask1")),
    ])

    #expect(rig.engine.answer(reply(first, .allow)))
    // The refused flow's default was not remembered: its host asks once a slot is free.
    #expect(try rig.send(facts: try flowFacts("b.example")) == .pending)
    let prompts = try await rig.waitForPrompts(2)
    #expect(prompts[1].destination == "b.example")
}

@Test func overTheFlowsPerPromptLimitTheExtraFlowGetsItsDefaultAndTheRestStillWait() async throws {
    let rig = EngineRig(broker: AskBroker(flowsPerPromptLimit: 2))
    try await rig.warmIdentity()
    rig.apply([try askPolicy(answer: "block")])
    let first = UUID()
    let second = UUID()
    let third = UUID()
    #expect(try rig.send(id: first) == .pending)
    #expect(try rig.send(id: second) == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    #expect(try await rig.settle(id: third) == .drop)
    #expect(rig.resumed().filter { $0.id == first || $0.id == second }.isEmpty)
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: [first, second]) })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel])
    #expect(countOf(first, in: resumed) == [.allow])
    #expect(countOf(second, in: resumed) == [.allow])
    #expect(countOf(third, in: resumed).count <= 1)
    #expect(rig.prompts.events.count == 1)
}

@Test func openPromptsListsUnansweredPrompts() async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    rig.apply([try askPolicy()])
    #expect(rig.engine.openPrompts().isEmpty)
    #expect(try rig.send(facts: try flowFacts("a.example")) == .pending)
    #expect(try rig.send(facts: try flowFacts("b.example")) == .pending)
    let prompts = try await rig.waitForPrompts(2)
    #expect(rig.engine.openPrompts() == prompts)
    #expect(rig.engine.answer(reply(prompts[0], .allow)))
    #expect(rig.engine.openPrompts() == [prompts[1]])
    rig.schedule.fire(1)
    #expect(await rig.closedPrompts.waitForCount(2))
    #expect(rig.engine.openPrompts().isEmpty)
}

// MARK: - Identity and peek interplay

@Test func identityPendingFlowResolvesIntoPrompt() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate)
    rig.apply([try askPolicy()])
    let id = UUID()
    #expect(try rig.send(id: id) == .pending)
    #expect(rig.prompts.events.isEmpty)
    #expect(rig.schedule.count == 0)
    gate.open()
    let prompt = try await rig.waitForPrompts(1)[0]
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]).isEmpty)
    #expect(rig.engine.answer(reply(prompt, .allow)))
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    #expect(countOf(id, in: rig.resumes.events) == [.allow])
}

@Test func identityPendingFlowResolvesIntoPeek() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate)
    rig.apply([try Fixtures.policy(rules: [Fixtures.rule(id: "host1", hosts: ["example.com"])])])
    let id = UUID()
    #expect(try rig.send(facts: try flowFacts(nil), id: id, hostnameFinal: false) == .pending)
    gate.open()
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]) == [Resume(id: id, verdict: .peek)])
    #expect(rig.reports.events.isEmpty)
    #expect(rig.drain().isEmpty)
}

// MARK: - Audit hits

@Test(arguments: [AskAnswer.allow, AskAnswer.block])
func auditHitsOnAskFlowsAreCountedAtTheFinalVerdictOnly(answer: AskAnswer) async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    let policy = try askPolicy(
        answer: oppositeDefault(of: answer),
        extra: [Fixtures.rule(id: "audit1", hosts: ["example.com"], audit: true)])
    rig.apply([policy])
    #expect(try rig.send() == .pending)
    #expect(try rig.send() == .pending)
    let prompt = try await rig.waitForPrompts(1)[0]
    let waiting = rig.engine.drainReport()
    #expect(waiting.auditCounts.isEmpty)
    #expect(waiting.deltas.isEmpty)

    #expect(rig.engine.answer(reply(prompt, answer)))
    #expect(await rig.resumes.waitForCount(3))
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= 2 })
    let settled = rig.engine.drainReport()
    #expect(auditTotals(settled) == [Fixtures.ref(policy, "audit1"): 2])
    // An allow outcome with an audit hit is a would-block; a block outcome is only a block.
    #expect(total(settled.deltas, \.wouldBlockFlows) == (answer == .allow ? 2 : 0))
    #expect(total(settled.deltas, \.allowedFlows) == 0)
    #expect(total(rig.blockedDeltas, \.blockedFlows) == (answer == .block ? 2 : 0))

    // A flow decided from the cache is its own final verdict.
    #expect(try rig.send() == .decided(verdict(of: answer)))
    #expect(auditTotals(rig.engine.drainReport()) == [Fixtures.ref(policy, "audit1"): 1])
    #expect(rig.engine.drainReport().auditCounts.isEmpty)
}

@Test func auditHitOnATimedOutAskFlowIsCountedOnce() async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    let policy = try askPolicy(
        answer: "allow", extra: [Fixtures.rule(id: "audit1", hosts: ["example.com"], audit: true)])
    rig.apply([policy])
    let id = UUID()
    #expect(try rig.send(id: id) == .pending)
    try await rig.waitForPrompts(1)
    #expect(rig.engine.drainReport().auditCounts.isEmpty)
    rig.schedule.fire(0)
    rig.schedule.fire(0)
    #expect(await rig.resumes.wait { $0.contains { $0.id == id } })
    let report = rig.engine.drainReport()
    #expect(auditTotals(report) == [Fixtures.ref(policy, "audit1"): 1])
    #expect(total(report.deltas, \.wouldBlockFlows) == 1)
}

// MARK: - Callbacks that fire before newFlow returns (Review Focus 1)

@Test(arguments: [AskAnswer.allow, AskAnswer.block])
func synchronousAnswerResolvesBeforeNewFlowReturns(answer: AskAnswer) async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    let policy = try askPolicy(answer: oppositeDefault(of: answer))
    rig.apply([policy])
    let answered = EventLog<Bool>()
    rig.onPrompt { prompt in answered.record(rig.engine.answer(AskReply(promptID: prompt.id, answer: answer))) }

    let id = UUID()
    let results = EventLog<NewFlowResult>()
    let request = FlowRequest(id: id, tokens: Fixtures.tokens(1), facts: try flowFacts(), hostnameFinal: true)
    DispatchQueue.global().async { results.record(rig.engine.newFlow(request)) }
    #expect(await results.waitForCount(1, timeout: timeout))
    #expect(answered.events == [true])
    #expect(results.events == [.pending])
    #expect(await rig.resumes.wait(timeout: timeout) { $0.contains { $0.id == id } })
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]).filter { $0.id == id } == [Resume(id: id, verdict: verdict(of: answer))])
    #expect(await rig.reports.wait { !$0.flatMap(\.decisions).isEmpty })
    #expect(rig.decisions.map(\.kind) == [answeredKind(answer)])
    #expect(rig.closedPrompts.events.count == 1)
    #expect(rig.engine.openPrompts().isEmpty)
}

@Test func synchronousTimeoutResolvesBeforeNewFlowReturns() async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    rig.apply([try askPolicy(answer: "block")])
    rig.schedule.fireImmediately()
    let id = UUID()
    let results = EventLog<NewFlowResult>()
    let request = FlowRequest(id: id, tokens: Fixtures.tokens(1), facts: try flowFacts(), hostnameFinal: true)
    DispatchQueue.global().async { results.record(rig.engine.newFlow(request)) }
    #expect(await results.waitForCount(1, timeout: timeout))
    #expect(results.events == [.pending])
    #expect(await rig.resumes.wait(timeout: timeout) { $0.contains { $0.id == id } })
    let sentinel = try await rig.barrier()
    #expect(rig.resumed(except: [sentinel]).filter { $0.id == id } == [Resume(id: id, verdict: .drop)])
    #expect(rig.closedPrompts.events.count == 1)
    #expect(rig.engine.openPrompts().isEmpty)
}

// MARK: - Sequence test against a model

private struct AskModelPrompt {
    var id: UUID
    var timer: Int
    var flows: [(id: UUID, defaultAnswer: AskAnswer)]
}

@Test func randomAskSequencesMatchAModel() async throws {
    let seed: UInt64 = 0xA5C_0DE
    var rng = SeededGenerator(seed: seed)
    let rig = EngineRig()
    try await rig.warmIdentity()
    let policy = try Fixtures.policy(rules: [
        askRule("ask-a", ports: [443], answer: "block"),
        askRule("ask-b", ports: [8443], answer: "allow"),
    ])
    rig.apply([policy])
    let hosts = ["a.example", "b.example", "c.example"]
    let baseline = rig.resumes.events.count

    var open: [String: AskModelPrompt] = [:]
    var cache: [String: (answer: AskAnswer, expires: ContinuousClock.Instant)] = [:]
    var closed: [UUID] = []
    var timerPrompt: [Int: UUID] = [:]
    var expectedVerdict: [UUID: EngineVerdict] = [:]
    var expectedKinds: [DecisionKind: Int] = [:]
    var promptsOpened = 0

    func resolve(_ prompt: AskModelPrompt, host: String, answer: AskAnswer?) {
        open[host] = nil
        closed.append(prompt.id)
        for flow in prompt.flows {
            let outcome = answer ?? flow.defaultAnswer
            expectedVerdict[flow.id] = verdict(of: outcome)
            expectedKinds[answer == nil ? timedOutKind(outcome) : answeredKind(outcome), default: 0] += 1
        }
    }

    for step in 0..<250 {
        let context = "seed \(seed) step \(step)"
        switch Int.random(in: 0..<100, using: &rng) {
        case 0..<50:
            let host = rng.pick(hosts)
            let port = rng.pick([443, 8443])
            let flowDefault: AskAnswer = port == 443 ? .block : .allow
            let id = UUID()
            let result = try rig.send(facts: try flowFacts(host, port: port), id: id)
            if let hit = cache[host], rig.monotonic.now < hit.expires {
                #expect(result == .decided(verdict(of: hit.answer)), "\(context)")
                expectedKinds[answeredKind(hit.answer), default: 0] += 1
            } else if var prompt = open[host] {
                #expect(result == .pending, "\(context)")
                prompt.flows.append((id, flowDefault))
                open[host] = prompt
            } else {
                #expect(result == .pending, "\(context)")
                promptsOpened += 1
                let delivered = try await rig.waitForPrompts(promptsOpened)
                let prompt = try #require(delivered.last, "\(context)")
                #expect(delivered.count == promptsOpened, "\(context)")
                #expect(prompt.destination == host, "\(context)")
                #expect(await rig.schedule.scheduled.waitForCount(promptsOpened), "\(context)")
                #expect(rig.schedule.count == promptsOpened, "\(context)")
                open[host] = AskModelPrompt(id: prompt.id, timer: promptsOpened - 1, flows: [(id, flowDefault)])
                timerPrompt[promptsOpened - 1] = prompt.id
            }
        case 50..<65:
            let keys = open.keys.sorted()
            guard !keys.isEmpty else { continue }
            let host = rng.pick(keys)
            guard let prompt = open[host] else { continue }
            let answer: AskAnswer = rng.chance(50) ? .allow : .block
            #expect(rig.engine.answer(AskReply(promptID: prompt.id, answer: answer)), "\(context)")
            cache[host] = (answer, rig.monotonic.now.advanced(by: .seconds(600)))
            resolve(prompt, host: host, answer: answer)
        case 65..<80:
            let keys = open.keys.sorted()
            guard !keys.isEmpty else { continue }
            let host = rng.pick(keys)
            guard let prompt = open[host] else { continue }
            rig.schedule.fire(prompt.timer)
            resolve(prompt, host: host, answer: nil)
        case 80..<85:
            guard !timerPrompt.isEmpty else { continue }
            let stale = timerPrompt.keys.filter { index in !open.values.contains { $0.timer == index } }.sorted()
            guard !stale.isEmpty else { continue }
            rig.schedule.fire(rng.pick(stale))
        case 85..<95:
            rig.monotonic.advance(by: .seconds(Int.random(in: 1...700, using: &rng)))
        default:
            guard let id = closed.last else { continue }
            #expect(!rig.engine.answer(AskReply(promptID: id, answer: .allow)), "\(context)")
        }

        let expectedResumes = expectedVerdict.count
        let arrived = await rig.resumes.waitForCount(baseline + expectedResumes)
        #expect(arrived, "\(context): expected \(expectedResumes) resumes")
        let resumed = rig.resumes.events.dropFirst(baseline)
        #expect(Set(resumed.map(\.id)).count == resumed.count, "\(context): a flow resumed twice")
        let actual = Dictionary(uniqueKeysWithValues: resumed.map { ($0.id, $0.verdict) })
        #expect(actual == expectedVerdict, "\(context)")
        #expect(Set(rig.engine.openPrompts().map(\.id)) == Set(open.values.map(\.id)), "\(context)")
        #expect(rig.closedPrompts.events.count == closed.count, "\(context)")
    }

    let decisionTarget = expectedKinds.values.reduce(0, +)
    #expect(await rig.reports.wait { $0.flatMap(\.decisions).count >= decisionTarget })
    try await rig.barrier()
    var actualKinds: [DecisionKind: Int] = [:]
    for decision in rig.decisions { actualKinds[decision.kind, default: 0] += 1 }
    #expect(actualKinds == expectedKinds, "seed \(seed)")
    #expect(rig.closedPrompts.events == closed, "seed \(seed)")
}

// MARK: - Concurrency

@Test func answersRacingTheirTimeoutsResolveEveryFlowExactlyOnce() async throws {
    let rig = EngineRig()
    try await rig.warmIdentity()
    let policy = try askPolicy(answer: "block")
    rig.apply([policy])
    let hosts = (0..<4).map { "host\($0).example" }
    let flows: [(UUID, String)] = (0..<120).map { (UUID(), hosts[$0 % 4]) }
    var factsByHost: [String: FlowFacts] = [:]
    for host in hosts { factsByHost[host] = try flowFacts(host) }
    let hostFacts = factsByHost
    let sent = EventLog<Int>()
    DispatchQueue.global().async {
        DispatchQueue.concurrentPerform(iterations: flows.count) { index in
            let (id, host) = flows[index]
            guard let facts = hostFacts[host] else { return }
            _ = rig.engine.newFlow(FlowRequest(id: id, tokens: Fixtures.tokens(1), facts: facts, hostnameFinal: true))
        }
        sent.record(flows.count)
    }
    #expect(await sent.waitForCount(1, timeout: timeout))
    let hostsUsed = Set(flows.map(\.1))
    let prompts = try await rig.waitForPrompts(hostsUsed.count)
    #expect(prompts.count == hostsUsed.count)
    #expect(Set(prompts.map(\.destination)) == hostsUsed)
    #expect(await rig.schedule.scheduled.waitForCount(hostsUsed.count, timeout: timeout))

    let answers = EventLog<(String, Bool)>()
    let finished = EventLog<Int>()
    let timerCount = rig.schedule.count
    DispatchQueue.global().async {
        DispatchQueue.concurrentPerform(iterations: prompts.count + timerCount) { index in
            if index < prompts.count {
                let prompt = prompts[index]
                answers.record((prompt.destination, rig.engine.answer(AskReply(promptID: prompt.id, answer: .allow))))
            } else {
                rig.schedule.fire(index - prompts.count)
            }
        }
        finished.record(1)
    }
    #expect(await finished.waitForCount(1, timeout: timeout))
    #expect(await rig.resumes.wait(timeout: timeout) { Set($0.map(\.id)).isSuperset(of: Set(flows.map(\.0))) })
    #expect(await rig.reports.wait(timeout: timeout) { $0.flatMap(\.decisions).count >= flows.count })
    let sentinel = try await rig.barrier()

    let flowIDs = Set(flows.map(\.0))
    let resumed = rig.resumed(except: [sentinel]).filter { flowIDs.contains($0.id) }
    #expect(resumed.count == flows.count)
    #expect(Set(resumed.map(\.id)) == flowIDs)
    #expect(rig.decisions.count == flows.count)
    #expect(rig.closedPrompts.events.count == hostsUsed.count)
    #expect(rig.engine.openPrompts().isEmpty)
    // Each host was settled by exactly one of the answer and the timeout, and all its flows agree.
    let answerWon = Dictionary(uniqueKeysWithValues: answers.events)
    for host in hostsUsed {
        let kinds = Set(rig.decisions.filter { $0.key.endpoint == host }.map(\.kind))
        let expected: Set<DecisionKind> = answerWon[host] == true ? [.askAllowed] : [.askTimedOutBlocked]
        #expect(kinds == expected, "\(host) answer won: \(String(describing: answerWon[host]))")
    }
    for (id, host) in flows {
        let expected: EngineVerdict = answerWon[host] == true ? .allow : .drop
        #expect(countOf(id, in: resumed) == [expected])
    }
}
