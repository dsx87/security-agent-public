import AgentIPC
import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Synchronization
import Testing
import FilterCore

// `resume` and `sendNow` must run outside the engine's lock. Every engine call that could deadlock runs on a
// global queue and is awaited with a timeout, so a regression fails instead of hanging the run.

private final class EngineBox: Sendable {
    private let slot = Mutex<FilterEngine?>(nil)
    var engine: FilterEngine? { slot.withLock { $0 } }
    func set(_ engine: FilterEngine) { slot.withLock { $0 = engine } }
}

private struct Observation: Sendable {
    let result: NewFlowResult
    let allowedInDrain: UInt64
    let blockedInDrain: UInt64
}

/// Runs the first call only; later calls (the re-entered engine call may trigger the callback again) do nothing.
private final class Once: Sendable {
    private let fired = Mutex(false)
    func claim() -> Bool { fired.withLock { let first = !$0; $0 = true; return first } }
}

private let timeout: TimeInterval = 5

@Test func resumeCallbackMayCallNewFlowAndDrainReport() async throws {
    let box = EngineBox()
    let once = Once()
    let observed = EventLog<Observation>()
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    let engine = FilterEngine(
        resolve: { _ in Fixtures.chromeOrigin },
        resume: { _, _ in
            guard once.claim(), let engine = box.engine else { return }
            let result = engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts))
            let drained = engine.drainReport().deltas
            observed.record(Observation(
                result: result, allowedInDrain: total(drained, \.allowedFlows),
                blockedInDrain: total(drained, \.blockedFlows)))
        },
        sendNow: { _ in },
        prompt: { _ in }, promptClosed: { _ in }, schedule: { _, _ in })
    box.set(engine)
    engine.apply(PolicySnapshot(revision: 1, policies: []))
    #expect(engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts)) == .pending)
    #expect(await observed.waitForCount(1, timeout: timeout))
    let observation = try #require(observed.events.first)
    #expect(observation.result == .decided(.allow))
    // The paused flow was already recorded when `resume` ran, and so was the flow sent from inside the callback.
    #expect(observation.allowedInDrain == 2)
}

@Test func sendNowCallbackMayCallNewFlowAndDrainReportAfterResolution() async throws {
    let box = EngineBox()
    let once = Once()
    let observed = EventLog<Observation>()
    let blocks = EventLog<[FlowDelta]>()
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    let engine = FilterEngine(
        resolve: { _ in Fixtures.chromeOrigin },
        resume: { _, _ in },
        sendNow: { report in
            blocks.record(report.deltas)
            guard once.claim(), let engine = box.engine else { return }
            let result = engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts))
            let drained = engine.drainReport().deltas
            observed.record(Observation(
                result: result, allowedInDrain: total(drained, \.allowedFlows),
                blockedInDrain: total(drained, \.blockedFlows)))
        },
        prompt: { _ in }, promptClosed: { _ in }, schedule: { _, _ in })
    box.set(engine)
    engine.apply(PolicySnapshot(revision: 1, policies: [try Fixtures.blockAll()]))
    #expect(engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts)) == .pending)
    #expect(await observed.waitForCount(1, timeout: timeout))
    #expect(observed.events.first?.result == .decided(.drop))
    #expect(observed.events.first?.blockedInDrain == 0)
    #expect(await blocks.waitForCount(2, timeout: timeout))
    #expect(total(blocks.events.flatMap { $0 }, \.blockedFlows) == 2)
}

@Test func sendNowCallbackFromAnInlineDecisionMayCallBackIntoTheEngine() async throws {
    let box = EngineBox()
    let armed = Once()
    let resumes = EventLog<UUID>()
    let observed = EventLog<Observation>()
    let done = EventLog<NewFlowResult>()
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    let armedFlag = Mutex(false)
    let engine = FilterEngine(
        resolve: { _ in Fixtures.chromeOrigin },
        resume: { id, _ in resumes.record(id) },
        sendNow: { _ in
            guard armedFlag.withLock({ $0 }), armed.claim(), let engine = box.engine else { return }
            let result = engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts))
            observed.record(Observation(
                result: result, allowedInDrain: 0, blockedInDrain: total(engine.drainReport().deltas, \.blockedFlows)))
        },
        prompt: { _ in }, promptClosed: { _ in }, schedule: { _, _ in })
    box.set(engine)
    engine.apply(PolicySnapshot(revision: 1, policies: [try Fixtures.blockAll()]))
    #expect(engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts)) == .pending)
    #expect(await resumes.waitForCount(1, timeout: timeout))

    armedFlag.withLock { $0 = true }
    DispatchQueue.global().async {
        done.record(engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts)))
    }
    #expect(await done.waitForCount(1, timeout: timeout))
    #expect(done.events.first == .decided(.drop))
    #expect(await observed.waitForCount(1, timeout: timeout))
    #expect(observed.events.first?.result == .decided(.drop))
}

@Test func drainReportAndStatisticsFromInsideResumeDoNotDeadlockWithConcurrentNewFlows() async throws {
    let box = EngineBox()
    let reentered = EventLog<UUID>()
    let facts = try Fixtures.facts()
    let engine = FilterEngine(
        resolve: { _ in Fixtures.chromeOrigin },
        resume: { id, _ in
            guard let engine = box.engine else { return }
            engine.statistics(id: id, totalIn: 1, totalOut: 1)
            _ = engine.drainReport().deltas
            engine.flowClosed(id: id, totalIn: 2, totalOut: 2)
            reentered.record(id)
        },
        sendNow: { _ in },
        prompt: { _ in }, promptClosed: { _ in }, schedule: { _, _ in })
    box.set(engine)
    engine.apply(PolicySnapshot(revision: 1, policies: []))
    let ids = (0..<50).map { _ in UUID() }
    let pendingIDs = EventLog<UUID>()
    let submitted = EventLog<Int>()
    DispatchQueue.global().async {
        DispatchQueue.concurrentPerform(iterations: ids.count) { index in
            let request = FlowRequest(id: ids[index], tokens: Fixtures.tokens(UInt8(index % 5)), facts: facts)
            if engine.newFlow(request) == .pending { pendingIDs.record(ids[index]) }
        }
        submitted.record(ids.count)
    }
    #expect(await submitted.waitForCount(1, timeout: timeout))
    // Flows that found their token cached are decided inline and never resume; each pending flow resumes once.
    let pending = pendingIDs.events
    #expect(pending.count >= 5)
    #expect(await reentered.waitForCount(pending.count, timeout: timeout))
    let resumed = reentered.events
    #expect(Set(resumed).count == resumed.count)
    #expect(Set(resumed) == Set(pending))
}

// MARK: - Ask callbacks

private struct AskObservation: Sendable {
    let openPromptsSeen: Int
    let joined: NewFlowResult
    let drainedAllowed: UInt64
}

@Test func promptCallbackMayCallBackIntoTheEngine() async throws {
    let box = EngineBox()
    let once = Once()
    let observed = EventLog<AskObservation>()
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    let onPrompt: @Sendable (AskPrompt) -> Void = { _ in
        guard once.claim(), let engine = box.engine else { return }
        let seen = engine.openPrompts().count
        let joined = engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts, hostnameFinal: true))
        let drained = engine.drainReport().deltas
        observed.record(AskObservation(
            openPromptsSeen: seen, joined: joined, drainedAllowed: total(drained, \.allowedFlows)))
    }
    let engine = FilterEngine(
        resolve: { _ in Fixtures.chromeOrigin }, resume: { _, _ in }, sendNow: { _ in },
        prompt: onPrompt, promptClosed: { _ in }, schedule: { _, _ in })
    box.set(engine)
    engine.apply(PolicySnapshot(revision: 1, policies: [
        try Fixtures.policy(rules: [Fixtures.rule(id: "ask1", hosts: ["*"], action: "ask", askDefault: "block")]),
    ]))
    #expect(engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts, hostnameFinal: true)) == .pending)
    #expect(await observed.waitForCount(1, timeout: timeout))
    let observation = try #require(observed.events.first)
    // The prompt is already open when the callback runs, and a second flow to the same host joins it.
    #expect(observation.openPromptsSeen == 1)
    #expect(observation.joined == .pending)
    #expect(observation.drainedAllowed == 0)
    #expect(engine.openPrompts().count == 1)
}

@Test func promptClosedCallbackMayCallBackIntoTheEngineAndSeesTheAnswerCached() async throws {
    let box = EngineBox()
    let once = Once()
    let observed = EventLog<AskObservation>()
    let prompts = EventLog<AskPrompt>()
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    let onClosed: @Sendable (UUID) -> Void = { _ in
        guard once.claim(), let engine = box.engine else { return }
        let seen = engine.openPrompts().count
        let next = engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts, hostnameFinal: true))
        observed.record(AskObservation(openPromptsSeen: seen, joined: next, drainedAllowed: 0))
    }
    let engine = FilterEngine(
        resolve: { _ in Fixtures.chromeOrigin }, resume: { _, _ in }, sendNow: { _ in },
        prompt: { prompts.record($0) }, promptClosed: onClosed, schedule: { _, _ in })
    box.set(engine)
    engine.apply(PolicySnapshot(revision: 1, policies: [
        try Fixtures.policy(rules: [Fixtures.rule(id: "ask1", hosts: ["*"], action: "ask", askDefault: "block")]),
    ]))
    #expect(engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts, hostnameFinal: true)) == .pending)
    #expect(await prompts.waitForCount(1, timeout: timeout))
    let prompt = try #require(prompts.events.first)

    let answered = EventLog<Bool>()
    DispatchQueue.global().async {
        answered.record(engine.answer(AskReply(promptID: prompt.id, answer: .allow)))
    }
    #expect(await answered.waitForCount(1, timeout: timeout))
    #expect(answered.events == [true])
    #expect(await observed.waitForCount(1, timeout: timeout))
    #expect(observed.events.first?.openPromptsSeen == 0)
    #expect(observed.events.first?.joined == .decided(.allow))
}
