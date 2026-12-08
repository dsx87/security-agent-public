import AgentIPC
import Foundation
import PolicyEngine
import PolicyModel
import Testing
import FilterCore

// Written before AskBroker exists, against the plan's Task 5 interface. Choices the plan leaves open, all taken in the
// direction that is safer for a security product:
// - an answer is cached from the instant `answer(now:)` is called (not from when the prompt opened) and is gone at
//   exactly now + cacheLifetime;
// - `answer` and `timeOut` return flows in the order they were admitted;
// - a flow id admitted twice to one prompt is resumed once;
// - a flow joining a prompt that is full gets its own rule's default at once and is never resumed by that prompt;
// - a cached answer wins over every limit, and a flow that joins an open prompt is never refused for the prompt limits.

private let t0 = ContinuousClock.now
private let wall = Date(timeIntervalSince1970: 1_700_000_000)

private func at(_ seconds: Int) -> ContinuousClock.Instant { t0.advanced(by: .seconds(seconds)) }

private func ref(_ n: UInt8 = 1, rule: String = "ask-1") -> RuleRef {
    RuleRef(policyID: UUID(uuid: (n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)), policyName: "Policy \(n)", ruleID: rule)
}

private func settings(_ answer: AskAnswer = .block, timeout: Int = 30) -> AskSettings {
    AskSettings(timeoutSeconds: timeout, defaultAnswer: answer)
}

private func origin(_ name: String = "chrome", uid: UInt32 = 501) -> FlowOrigin {
    FlowOrigin(process: Fixtures.identity(signingID: "com.test.\(name)", teamID: "TEAM", uid: uid), app: nil)
}

private func facts(_ host: String? = "example.com", ip: String = "93.184.215.14", port: Int = 443) throws -> FlowFacts {
    try Fixtures.facts(host: host, ip: ip, port: port)
}

private func key(_ origin: FlowOrigin = origin(), host: String? = "example.com", ip: String = "93.184.215.14") throws -> AskKey {
    AskKey(origin: origin, facts: try facts(host, ip: ip))
}

@discardableResult
private func admit(
    _ broker: inout AskBroker, flow: UUID = UUID(), origin: FlowOrigin = origin(), host: String? = "example.com",
    ip: String = "93.184.215.14", port: Int = 443, rule: RuleRef = ref(), settings: AskSettings = settings(),
    at now: ContinuousClock.Instant = t0
) throws -> AskBroker.Admission {
    broker.admit(
        flowID: flow, key: try key(origin, host: host, ip: ip), rule: rule, settings: settings, origin: origin,
        port: port, now: now, wallNow: wall)
}

private func openedPrompt(_ admission: AskBroker.Admission, sourceLocation: SourceLocation = #_sourceLocation) throws -> AskPrompt {
    guard case .opened(let prompt) = admission else {
        Issue.record("expected .opened, got \(admission)", sourceLocation: sourceLocation)
        throw CancellationError()
    }
    return prompt
}

private func flowAnswers(_ result: [(flow: UUID, answer: AskAnswer)]?) -> [String]? {
    result?.map { "\($0.flow):\($0.answer.rawValue)" }
}

// MARK: - AskKey

@Test func askKeyUsesTheAppWhenPresent() throws {
    let app = Fixtures.identity(signingID: "com.test.app", teamID: "T", uid: 501)
    let helper = Fixtures.identity(signingID: "com.test.helper", teamID: "T", uid: 501)
    let k = try key(FlowOrigin(process: helper, app: app))
    #expect(k.app == app)
}

@Test func askKeyFallsBackToTheProcessWithoutAnApp() throws {
    let process = Fixtures.identity(signingID: "com.test.tool", teamID: "T", uid: 501)
    let k = try key(FlowOrigin(process: process, app: nil))
    #expect(k.app == process)
}

@Test func askKeyDestinationIsTheLowercasedHostname() throws {
    #expect(try key(host: "Example.COM").destination == "example.com")
}

@Test func askKeyDestinationIsTheIPWhenHostnameIsEmptyOrNil() throws {
    #expect(try key(host: "", ip: "93.184.215.14").destination == "93.184.215.14")
    #expect(try key(host: nil, ip: "93.184.215.14").destination == "93.184.215.14")
}

@Test func askKeyDestinationForAnIPv6HostIsItsDescription() throws {
    let address = try #require(IPAddress("2001:db8::1"))
    #expect(try key(host: nil, ip: "2001:db8::1").destination == address.description)
}

@Test func askKeyDropsOneTrailingDotFromTheHostname() throws {
    #expect(try key(host: "Example.COM.").destination == "example.com")
    #expect(try key(host: "Example.COM.") == key(host: "example.com"))
}

@Test func askKeyDropsOnlyOneTrailingDot() throws {
    #expect(try key(host: "example.com..").destination == "example.com.")
    #expect(try key(host: "example.com..") != key(host: "example.com"))
}

@Test func askKeyForAHostnameOfOnlyADotFallsBackToTheIP() throws {
    #expect(try key(host: ".", ip: "93.184.215.14").destination == "93.184.215.14")
}

@Test func askKeyScopesByTheProcessUIDNotTheAppUID() throws {
    let app = Fixtures.identity(signingID: "com.test.app", teamID: "T", uid: 501)
    let userProcess = Fixtures.identity(signingID: "com.test.helper", teamID: "T", uid: 501)
    let rootProcess = Fixtures.identity(signingID: "com.test.helper", teamID: "T", uid: 0)
    let viaRoot = try key(FlowOrigin(process: rootProcess, app: app))
    let viaUser = try key(FlowOrigin(process: userProcess, app: app))
    #expect(viaRoot != viaUser)
}

@Test func askKeyForTheSameAppAndProcessUIDIsEqual() throws {
    let app = Fixtures.identity(signingID: "com.test.app", teamID: "T", uid: 501)
    let helperA = Fixtures.identity(signingID: "com.test.helperA", teamID: "T", uid: 501)
    let helperB = Fixtures.identity(signingID: "com.test.helperB", teamID: "T", uid: 501)
    #expect(try key(FlowOrigin(process: helperA, app: app)) == key(FlowOrigin(process: helperB, app: app)))
}

// MARK: - Opening and joining

@Test func firstFlowOpensPrompt() throws {
    var broker = AskBroker()
    let o = origin()
    let rule = ref(3, rule: "r-9")
    let admission = try admit(
        &broker, origin: o, host: "Example.com", port: 8443, rule: rule, settings: settings(.allow, timeout: 17))
    let prompt = try openedPrompt(admission)
    #expect(prompt.timeoutSeconds == 17)
    #expect(prompt.defaultAnswer == .allow)
    #expect(prompt.destination == "example.com")
    #expect(prompt.port == 8443)
    #expect(prompt.rule == rule)
    #expect(prompt.origin == o)
    #expect(prompt.openedAt == wall)
    #expect(broker.openPrompts == [prompt])
}

@Test func openedPromptForAnIPOnlyFlowShowsTheIP() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker, host: nil, ip: "10.1.2.3"))
    #expect(prompt.destination == "10.1.2.3")
}

@Test func openedPromptsGetDistinctIDs() throws {
    var broker = AskBroker()
    let a = try openedPrompt(try admit(&broker, host: "a.example"))
    let b = try openedPrompt(try admit(&broker, host: "b.example"))
    #expect(a.id != b.id)
}

@Test func duplicateFlowsJoinOnePrompt() throws {
    var broker = AskBroker()
    let ids = (0..<50).map { _ in UUID() }
    let first = try openedPrompt(try admit(&broker, flow: ids[0]))
    for id in ids.dropFirst() {
        #expect(try admit(&broker, flow: id) == .joined(promptID: first.id))
    }
    #expect(broker.openPrompts.count == 1)
    let resultOptional = broker.answer(promptID: first.id, .allow, now: t0)
    let result = try #require(resultOptional)
    #expect(result.flows == ids)
    #expect(result.answer == .allow)
}

@Test func helperAndAppShareAPrompt() throws {
    var broker = AskBroker()
    let chrome = Fixtures.chrome
    let first = try openedPrompt(try admit(&broker, origin: FlowOrigin(process: chrome, app: nil)))
    let helperFlow = UUID()
    let joined = try admit(&broker, flow: helperFlow, origin: FlowOrigin(process: Fixtures.chromeHelper, app: chrome))
    #expect(joined == .joined(promptID: first.id))
}

@Test func differentHostOpensAnotherPrompt() throws {
    var broker = AskBroker()
    let a = try openedPrompt(try admit(&broker, host: "a.example"))
    let b = try openedPrompt(try admit(&broker, host: "b.example"))
    #expect(a.id != b.id)
    #expect(broker.openPrompts.count == 2)
}

@Test func differentAppOpensAnotherPrompt() throws {
    var broker = AskBroker()
    _ = try openedPrompt(try admit(&broker, origin: origin("one")))
    _ = try openedPrompt(try admit(&broker, origin: origin("two")))
    #expect(broker.openPrompts.count == 2)
}

@Test func sameAppForAnotherUserOpensAnotherPrompt() throws {
    var broker = AskBroker()
    _ = try openedPrompt(try admit(&broker, origin: origin("chrome", uid: 501)))
    _ = try openedPrompt(try admit(&broker, origin: origin("chrome", uid: 502)))
    #expect(broker.openPrompts.count == 2)
}

@Test func trailingDotHostnameJoinsThePromptOfTheBareName() throws {
    var broker = AskBroker()
    let first = try openedPrompt(try admit(&broker, host: "example.com"))
    #expect(try admit(&broker, host: "Example.COM.") == .joined(promptID: first.id))
    let dotted = try openedPrompt(try admit(&broker, host: "Other.Example."))
    #expect(dotted.destination == "other.example")
}

@Test func trailingDotHostnameUsesTheCachedAnswerOfTheBareName() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker, host: "example.com"))
    _ = broker.answer(promptID: prompt.id, .allow, now: t0)
    #expect(try admit(&broker, host: "example.com.", at: at(1)) == .cached(.allow))
}

@Test func flowWithARootProcessDoesNotJoinThePromptOfTheUsersProcess() throws {
    var broker = AskBroker()
    let app = Fixtures.identity(signingID: "com.test.app", teamID: "T", uid: 501)
    let userFlow = FlowOrigin(process: Fixtures.identity(signingID: "com.test.helper", teamID: "T", uid: 501), app: app)
    let rootFlow = FlowOrigin(process: Fixtures.identity(signingID: "com.test.helper", teamID: "T", uid: 0), app: app)

    let first = try openedPrompt(try admit(&broker, origin: userFlow))
    let second = try openedPrompt(try admit(&broker, origin: rootFlow))
    #expect(second.id != first.id)
    #expect(second.origin == rootFlow)
    #expect(broker.openPrompts.count == 2)
}

@Test func rootProcessFlowDoesNotReuseTheUsersCachedAnswer() throws {
    var broker = AskBroker()
    let app = Fixtures.identity(signingID: "com.test.app", teamID: "T", uid: 501)
    let userFlow = FlowOrigin(process: Fixtures.identity(signingID: "com.test.helper", teamID: "T", uid: 501), app: app)
    let rootFlow = FlowOrigin(process: Fixtures.identity(signingID: "com.test.helper", teamID: "T", uid: 0), app: app)

    let prompt = try openedPrompt(try admit(&broker, origin: userFlow))
    _ = broker.answer(promptID: prompt.id, .allow, now: t0)
    #expect(try admit(&broker, origin: userFlow, at: at(1)) == .cached(.allow))
    #expect(try admit(&broker, origin: rootFlow, at: at(1)).isOpened)
}

@Test func hostCaseNormalizes() throws {
    var broker = AskBroker()
    let first = try openedPrompt(try admit(&broker, host: "example.com"))
    #expect(try admit(&broker, host: "Example.com") == .joined(promptID: first.id))
    #expect(try admit(&broker, host: "EXAMPLE.COM") == .joined(promptID: first.id))
}

@Test func emptyHostnameKeysByIPAndDoesNotJoinAHostnamePrompt() throws {
    var broker = AskBroker()
    let named = try openedPrompt(try admit(&broker, host: "example.com", ip: "93.184.215.14"))
    let byIP = try openedPrompt(try admit(&broker, host: "", ip: "93.184.215.14"))
    #expect(byIP.id != named.id)
    #expect(byIP.destination == "93.184.215.14")
    #expect(try admit(&broker, host: nil, ip: "93.184.215.14") == .joined(promptID: byIP.id))
    #expect(try admit(&broker, host: "", ip: "93.184.215.15").isOpened)
}

@Test func joinedFlowDoesNotChangeThePromptsRuleDeadlineOrDefault() throws {
    var broker = AskBroker()
    let first = try openedPrompt(
        try admit(&broker, rule: ref(1, rule: "A"), settings: settings(.allow, timeout: 10)))
    _ = try admit(&broker, rule: ref(2, rule: "B"), settings: settings(.block, timeout: 55))
    let shown = try #require(broker.openPrompts.first)
    #expect(shown == first)
}

// MARK: - Answers and the cache

@Test func answerIsCachedForTenMinutes() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker))
    _ = broker.answer(promptID: prompt.id, .allow, now: t0)
    #expect(try admit(&broker, at: at(599)) == .cached(.allow))
    #expect(try admit(&broker, at: t0.advanced(by: .milliseconds(599_999))) == .cached(.allow))
    #expect(try admit(&broker, at: at(600)).isOpened)
}

@Test func blockAnswerIsCachedAndBeatsAnAllowDefault() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker, settings: settings(.allow)))
    _ = broker.answer(promptID: prompt.id, .block, now: t0)
    #expect(try admit(&broker, settings: settings(.allow), at: at(5)) == .cached(.block))
}

@Test func cacheLifetimeRunsFromTheAnswerNotFromTheOpening() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker, at: t0))
    _ = broker.answer(promptID: prompt.id, .allow, now: at(100))
    #expect(try admit(&broker, at: at(699)) == .cached(.allow))
    #expect(try admit(&broker, at: at(700)).isOpened)
}

@Test func cacheLifetimeIsConfigurable() throws {
    var broker = AskBroker(cacheLifetime: .seconds(30))
    let prompt = try openedPrompt(try admit(&broker))
    _ = broker.answer(promptID: prompt.id, .allow, now: t0)
    #expect(try admit(&broker, at: at(29)) == .cached(.allow))
    #expect(try admit(&broker, at: at(30)).isOpened)
}

@Test func cachedAnswerIsScopedToAppAndDestination() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker, origin: origin("one"), host: "a.example"))
    _ = broker.answer(promptID: prompt.id, .allow, now: t0)
    #expect(try admit(&broker, origin: origin("one"), host: "b.example", at: at(1)).isOpened)
    #expect(try admit(&broker, origin: origin("two"), host: "a.example", at: at(1)).isOpened)
    #expect(try admit(&broker, origin: origin("one", uid: 502), host: "a.example", at: at(1)).isOpened)
    #expect(try admit(&broker, origin: origin("one"), host: "A.Example", at: at(1)) == .cached(.allow))
}

@Test func cachedAnswerDoesNotOpenAPrompt() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker))
    _ = broker.answer(promptID: prompt.id, .allow, now: t0)
    _ = try admit(&broker, at: at(1))
    #expect(broker.openPrompts.isEmpty)
}

@Test func answerReturnsEachFlowOnceInAdmissionOrder() throws {
    var broker = AskBroker()
    let ids = (0..<5).map { _ in UUID() }
    let prompt = try openedPrompt(try admit(&broker, flow: ids[0]))
    for id in ids.dropFirst() { try admit(&broker, flow: id) }
    let resultOptional = broker.answer(promptID: prompt.id, .block, now: t0)
    let result = try #require(resultOptional)
    #expect(result.flows == ids)
    #expect(result.answer == .block)
}

@Test func sameFlowAdmittedTwiceIsResumedOnce() throws {
    var broker = AskBroker()
    let id = UUID()
    let prompt = try openedPrompt(try admit(&broker, flow: id))
    _ = try admit(&broker, flow: id)
    let resultOptional = broker.answer(promptID: prompt.id, .allow, now: t0)
    let result = try #require(resultOptional)
    #expect(result.flows == [id])
}

@Test func answeredPromptIsClosed() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker))
    _ = broker.answer(promptID: prompt.id, .allow, now: t0)
    #expect(broker.openPrompts.isEmpty)
}

@Test func answerForAnUnknownPromptIsNil() {
    var broker = AskBroker()
    #expect(broker.answer(promptID: UUID(), .allow, now: t0) == nil)
}

@Test func secondAnswerIsIgnoredAndDoesNotChangeTheCache() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker))
    _ = broker.answer(promptID: prompt.id, .block, now: t0)
    #expect(broker.answer(promptID: prompt.id, .allow, now: at(1)) == nil)
    #expect(try admit(&broker, at: at(2)) == .cached(.block))
}

// MARK: - Timeouts

@Test func timeoutIsNotCached() throws {
    var broker = AskBroker()
    let id = UUID()
    let prompt = try openedPrompt(try admit(&broker, flow: id, settings: settings(.block)))
    let resultOptional = broker.timeOut(promptID: prompt.id)
    let result = try #require(resultOptional)
    #expect(flowAnswers(result) == ["\(id):block"])
    #expect(broker.openPrompts.isEmpty)
    #expect(try admit(&broker, at: at(1)).isOpened)
}

@Test func timeoutOfAnAllowDefaultIsNotCachedEither() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker, settings: settings(.allow)))
    _ = broker.timeOut(promptID: prompt.id)
    #expect(try admit(&broker, settings: settings(.allow), at: at(1)).isOpened)
}

@Test func joinedFlowKeepsItsOwnDefault() throws {
    var broker = AskBroker()
    let a = UUID()
    let b = UUID()
    let c = UUID()
    let prompt = try openedPrompt(try admit(&broker, flow: a, rule: ref(1, rule: "A"), settings: settings(.allow)))
    #expect(try admit(&broker, flow: b, rule: ref(2, rule: "B"), settings: settings(.block)) == .joined(promptID: prompt.id))
    #expect(try admit(&broker, flow: c, rule: ref(1, rule: "A"), settings: settings(.allow)) == .joined(promptID: prompt.id))
    let resultOptional = broker.timeOut(promptID: prompt.id)
    let result = try #require(resultOptional)
    #expect(flowAnswers(result) == ["\(a):allow", "\(b):block", "\(c):allow"])
}

@Test func timeoutForAnUnknownPromptIsNil() {
    var broker = AskBroker()
    #expect(broker.timeOut(promptID: UUID()) == nil)
}

@Test func answerAfterTimeoutIsIgnored() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker))
    _ = broker.timeOut(promptID: prompt.id)
    #expect(broker.answer(promptID: prompt.id, .allow, now: at(1)) == nil)
    #expect(try admit(&broker, at: at(2)).isOpened)
}

@Test func timeoutAfterAnswerIsIgnored() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker))
    _ = broker.answer(promptID: prompt.id, .allow, now: t0)
    #expect(broker.timeOut(promptID: prompt.id) == nil)
    #expect(try admit(&broker, at: at(1)) == .cached(.allow))
}

@Test func secondTimeoutIsIgnored() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker))
    #expect(broker.timeOut(promptID: prompt.id) != nil)
    #expect(broker.timeOut(promptID: prompt.id) == nil)
}

// MARK: - Policy change

@Test func policiesChangedForgetsAnswersAndClosesPrompts() throws {
    var broker = AskBroker()
    let answered = try openedPrompt(try admit(&broker, host: "answered.example"))
    _ = broker.answer(promptID: answered.id, .allow, now: t0)
    let flows = [UUID(), UUID()]
    let open = try openedPrompt(try admit(&broker, flow: flows[0], host: "open.example"))
    try admit(&broker, flow: flows[1], host: "open.example")

    let closed = broker.policiesChanged()
    #expect(closed.count == 1)
    #expect(closed.first?.promptID == open.id)
    #expect(closed.first?.flows == flows)
    #expect(broker.openPrompts.isEmpty)
    #expect(broker.answer(promptID: open.id, .allow, now: at(1)) == nil)
    #expect(broker.timeOut(promptID: open.id) == nil)
    #expect(try admit(&broker, host: "answered.example", at: at(2)).isOpened)
}

@Test func policiesChangedReturnsEveryOpenPromptWithItsOwnFlows() throws {
    var broker = AskBroker()
    let a = (UUID(), UUID())
    let b = UUID()
    let pa = try openedPrompt(try admit(&broker, flow: a.0, host: "a.example"))
    try admit(&broker, flow: a.1, host: "a.example")
    let pb = try openedPrompt(try admit(&broker, flow: b, host: "b.example"))
    let closed = broker.policiesChanged()
    let byPrompt = Dictionary(uniqueKeysWithValues: closed.map { ($0.promptID, $0.flows) })
    #expect(closed.count == 2)
    #expect(byPrompt[pa.id] == [a.0, a.1])
    #expect(byPrompt[pb.id] == [b])
}

@Test func policiesChangedOnAnEmptyBrokerReturnsNothing() {
    var broker = AskBroker()
    #expect(broker.policiesChanged().isEmpty)
}

@Test func policiesChangedTwiceReturnsNothingTheSecondTime() throws {
    var broker = AskBroker()
    try admit(&broker)
    #expect(broker.policiesChanged().count == 1)
    #expect(broker.policiesChanged().isEmpty)
}

@Test func policiesChangedFreesPromptSlots() throws {
    var broker = AskBroker(promptLimit: 1)
    try admit(&broker, host: "a.example")
    #expect(try admit(&broker, host: "b.example") == .overLimit(.block))
    _ = broker.policiesChanged()
    #expect(try admit(&broker, host: "b.example").isOpened)
}

// MARK: - Limits

@Test func overPromptLimitGetsDefaultUncached() throws {
    var broker = AskBroker(promptLimit: 2)
    let first = try openedPrompt(try admit(&broker, host: "a.example"))
    try admit(&broker, host: "b.example")
    #expect(try admit(&broker, host: "c.example", settings: settings(.allow)) == .overLimit(.allow))
    #expect(try admit(&broker, host: "c.example", settings: settings(.block)) == .overLimit(.block))
    #expect(broker.openPrompts.count == 2)

    _ = broker.answer(promptID: first.id, .allow, now: t0)
    #expect(try admit(&broker, host: "c.example", at: at(1)).isOpened)
}

@Test func overLimitFlowIsNotResumedByAnyPrompt() throws {
    var broker = AskBroker(promptLimit: 1)
    let inPrompt = UUID()
    let refused = UUID()
    let prompt = try openedPrompt(try admit(&broker, flow: inPrompt, host: "a.example"))
    #expect(try admit(&broker, flow: refused, host: "b.example") == .overLimit(.block))
    let resultOptional = broker.answer(promptID: prompt.id, .allow, now: t0)
    let result = try #require(resultOptional)
    #expect(result.flows == [inPrompt])
}

@Test func timeoutFreesAPromptSlot() throws {
    var broker = AskBroker(promptLimit: 1)
    let first = try openedPrompt(try admit(&broker, host: "a.example"))
    #expect(try admit(&broker, host: "b.example") == .overLimit(.block))
    _ = broker.timeOut(promptID: first.id)
    #expect(try admit(&broker, host: "b.example").isOpened)
}

@Test func joiningAnOpenPromptIsAllowedAtThePromptLimit() throws {
    var broker = AskBroker(promptLimit: 1)
    let first = try openedPrompt(try admit(&broker, host: "a.example"))
    #expect(try admit(&broker, host: "a.example") == .joined(promptID: first.id))
}

@Test func cachedAnswerIsUsedAtThePromptLimit() throws {
    var broker = AskBroker(promptLimit: 1)
    let first = try openedPrompt(try admit(&broker, host: "a.example"))
    _ = broker.answer(promptID: first.id, .allow, now: t0)
    try admit(&broker, host: "b.example", at: at(1))
    #expect(try admit(&broker, host: "a.example", at: at(2)) == .cached(.allow))
}

@Test func overLimitUsesTheDefaultOfTheRefusedFlowsRule() throws {
    var broker = AskBroker(promptLimit: 1)
    try admit(&broker, host: "a.example", settings: settings(.allow))
    #expect(try admit(&broker, host: "b.example", settings: settings(.block)) == .overLimit(.block))
    #expect(try admit(&broker, host: "b.example", settings: settings(.allow)) == .overLimit(.allow))
}

@Test func overFlowsPerPromptLimitGetsDefault() throws {
    var broker = AskBroker(flowsPerPromptLimit: 3)
    let ids = (0..<3).map { _ in UUID() }
    let prompt = try openedPrompt(try admit(&broker, flow: ids[0]))
    try admit(&broker, flow: ids[1])
    #expect(try admit(&broker, flow: ids[2]) == .joined(promptID: prompt.id))
    #expect(try admit(&broker, flow: UUID(), settings: settings(.allow)) == .overLimit(.allow))
    #expect(try admit(&broker, flow: UUID(), settings: settings(.block)) == .overLimit(.block))
    let resultOptional = broker.answer(promptID: prompt.id, .allow, now: t0)
    let result = try #require(resultOptional)
    #expect(result.flows == ids)
}

@Test func defaultFlowsPerPromptLimitIs256() throws {
    var broker = AskBroker()
    let prompt = try openedPrompt(try admit(&broker, flow: UUID()))
    for _ in 1..<256 { #expect(try admit(&broker, flow: UUID()) == .joined(promptID: prompt.id)) }
    #expect(try admit(&broker, flow: UUID()) == .overLimit(.block))
    let resultOptional = broker.answer(promptID: prompt.id, .allow, now: t0)
    let result = try #require(resultOptional)
    #expect(result.flows.count == 256)
}

@Test func defaultPromptLimitIs32() throws {
    var broker = AskBroker(perAppPromptLimit: 1000)
    for n in 0..<32 { #expect(try admit(&broker, host: "h\(n).example").isOpened, "prompt \(n)") }
    #expect(try admit(&broker, host: "h32.example") == .overLimit(.block))
    #expect(broker.openPrompts.count == 32)
}

@Test func perAppPromptLimit() throws {
    var broker = AskBroker(perAppPromptLimit: 2)
    let one = origin("one")
    let first = try openedPrompt(try admit(&broker, origin: one, host: "a.example"))
    try admit(&broker, origin: one, host: "b.example")
    #expect(try admit(&broker, origin: one, host: "c.example", settings: settings(.allow)) == .overLimit(.allow))
    #expect(try admit(&broker, origin: origin("two"), host: "c.example").isOpened)
    // The same app joining its own open prompt is not a new prompt.
    #expect(try admit(&broker, origin: one, host: "a.example") == .joined(promptID: first.id))

    _ = broker.answer(promptID: first.id, .allow, now: t0)
    #expect(try admit(&broker, origin: one, host: "c.example", at: at(1)).isOpened)
}

@Test func defaultPerAppPromptLimitIs8() throws {
    var broker = AskBroker()
    for n in 0..<8 { #expect(try admit(&broker, host: "h\(n).example").isOpened, "prompt \(n)") }
    #expect(try admit(&broker, host: "h8.example") == .overLimit(.block))
    #expect(try admit(&broker, origin: origin("other"), host: "h8.example").isOpened)
}

@Test func perAppLimitCountsAHelperAndItsAppAsOneApp() throws {
    var broker = AskBroker(perAppPromptLimit: 2)
    let chrome = Fixtures.chrome
    try admit(&broker, origin: FlowOrigin(process: chrome, app: nil), host: "a.example")
    try admit(&broker, origin: FlowOrigin(process: Fixtures.chromeHelper, app: chrome), host: "b.example")
    let third = try admit(&broker, origin: FlowOrigin(process: Fixtures.chromeHelper, app: chrome), host: "c.example")
    #expect(third == .overLimit(.block))
}

@Test func perAppLimitSeparatesUsers() throws {
    var broker = AskBroker(perAppPromptLimit: 1)
    try admit(&broker, origin: origin("chrome", uid: 501), host: "a.example")
    #expect(try admit(&broker, origin: origin("chrome", uid: 502), host: "a.example").isOpened)
}

@Test func timeoutFreesAPerAppSlot() throws {
    var broker = AskBroker(perAppPromptLimit: 1)
    let first = try openedPrompt(try admit(&broker, host: "a.example"))
    #expect(try admit(&broker, host: "b.example") == .overLimit(.block))
    _ = broker.timeOut(promptID: first.id)
    #expect(try admit(&broker, host: "b.example").isOpened)
}

@Test func cacheEvictsOldestAtLimit() throws {
    var broker = AskBroker(cacheLimit: 2)
    for (n, host) in ["a.example", "b.example", "c.example"].enumerated() {
        let prompt = try openedPrompt(try admit(&broker, host: host, at: at(n)))
        _ = broker.answer(promptID: prompt.id, .allow, now: at(n))
    }
    #expect(try admit(&broker, host: "b.example", at: at(5)) == .cached(.allow))
    #expect(try admit(&broker, host: "c.example", at: at(5)) == .cached(.allow))
    #expect(try admit(&broker, host: "a.example", at: at(5)).isOpened)
}

@Test func defaultCacheLimitIs1024() throws {
    var broker = AskBroker(promptLimit: 4000, perAppPromptLimit: 4000)
    for n in 0...1024 {
        // Distinct answer times: an over-limit cache evicts the entry that expires first.
        let time = t0.advanced(by: .milliseconds(n))
        let prompt = try openedPrompt(try admit(&broker, host: "h\(n).example", at: time))
        _ = broker.answer(promptID: prompt.id, .allow, now: time)
    }
    #expect(try admit(&broker, host: "h0.example", at: at(2)).isOpened)
    #expect(try admit(&broker, host: "h1.example", at: at(2)) == .cached(.allow))
    #expect(try admit(&broker, host: "h1024.example", at: at(2)) == .cached(.allow))
}

// MARK: - Sequences against a reference model

private struct ModelPrompt {
    var id: UUID
    var key: AskKey
    var flows: [(id: UUID, answer: AskAnswer)]
}

@Test func randomSequencesMatchAReferenceModel() throws {
    let promptLimit = 4
    let perAppLimit = 2
    let flowsLimit = 3
    let lifetime = 60
    let origins = [origin("one"), origin("two"), origin("one", uid: 502)]
    let hosts = ["a.example", "b.example", "c.example"]

    for seed in UInt64(1)...25 {
        var rng = SeededGenerator(seed: seed)
        var broker = AskBroker(
            promptLimit: promptLimit, perAppPromptLimit: perAppLimit, flowsPerPromptLimit: flowsLimit, cacheLimit: 100,
            cacheLifetime: .seconds(lifetime))
        var open: [ModelPrompt] = []
        var cache: [AskKey: (answer: AskAnswer, expires: Int)] = [:]
        var closed: [UUID] = []
        var elapsed = 0

        for step in 0..<300 {
            let context = "seed \(seed) step \(step)"
            let now = at(elapsed)
            let roll = Int.random(in: 0..<100, using: &rng)
            switch roll {
            case 0..<55:
                let o = rng.pick(origins)
                let host = rng.pick(hosts)
                let def: AskAnswer = rng.chance(50) ? .allow : .block
                let flow = UUID()
                let k = try key(o, host: host)
                let actual = try admit(&broker, flow: flow, origin: o, host: host, settings: settings(def), at: now)
                if let hit = cache[k], hit.expires <= elapsed { cache[k] = nil }
                if let hit = cache[k] {
                    #expect(actual == .cached(hit.answer), "\(context)")
                } else if let index = open.firstIndex(where: { $0.key == k }) {
                    if open[index].flows.count >= flowsLimit {
                        #expect(actual == .overLimit(def), "\(context)")
                    } else {
                        #expect(actual == .joined(promptID: open[index].id), "\(context)")
                        open[index].flows.append((flow, def))
                    }
                } else if open.count >= promptLimit || open.filter({ $0.key.app == k.app }).count >= perAppLimit {
                    #expect(actual == .overLimit(def), "\(context)")
                } else if case .opened(let prompt) = actual {
                    open.append(ModelPrompt(id: prompt.id, key: k, flows: [(flow, def)]))
                } else {
                    Issue.record("expected .opened, got \(actual) (\(context))")
                }
            case 55..<70:
                let answer: AskAnswer = rng.chance(50) ? .allow : .block
                guard !open.isEmpty else {
                    #expect(broker.answer(promptID: UUID(), answer, now: now) == nil, "\(context)")
                    break
                }
                let prompt = open.remove(at: Int.random(in: 0..<open.count, using: &rng))
                let result = broker.answer(promptID: prompt.id, answer, now: now)
                #expect(result?.flows == prompt.flows.map(\.id), "\(context)")
                #expect(result?.answer == answer, "\(context)")
                cache[prompt.key] = (answer, elapsed + lifetime)
                closed.append(prompt.id)
            case 70..<80:
                guard let id = closed.randomElement(using: &rng) else { break }
                #expect(broker.answer(promptID: id, .allow, now: now) == nil, "\(context)")
                #expect(broker.timeOut(promptID: id) == nil, "\(context)")
            case 80..<88:
                guard !open.isEmpty else { break }
                let prompt = open.remove(at: Int.random(in: 0..<open.count, using: &rng))
                let result = broker.timeOut(promptID: prompt.id)
                #expect(flowAnswers(result) == prompt.flows.map { "\($0.id):\($0.answer.rawValue)" }, "\(context)")
                closed.append(prompt.id)
            case 88..<92:
                let result = broker.policiesChanged()
                let actual = Dictionary(uniqueKeysWithValues: result.map { ($0.promptID, $0.flows) })
                #expect(result.count == open.count, "\(context)")
                for prompt in open { #expect(actual[prompt.id] == prompt.flows.map(\.id), "\(context)") }
                closed.append(contentsOf: open.map(\.id))
                open = []
                cache = [:]
            default:
                elapsed += Int.random(in: 1..<40, using: &rng)
            }

            let actualOpen = broker.openPrompts
            #expect(Set(actualOpen.map(\.id)) == Set(open.map(\.id)), "\(context)")
            #expect(actualOpen.count == open.count, "\(context)")
            #expect(actualOpen.count <= promptLimit, "\(context)")
            let perApp = Dictionary(grouping: open, by: { $0.key.app }).mapValues(\.count)
            #expect((perApp.values.max() ?? 0) <= perAppLimit, "\(context)")
        }
    }
}

private extension AskBroker.Admission {
    var isOpened: Bool {
        if case .opened = self { return true }
        return false
    }
}
