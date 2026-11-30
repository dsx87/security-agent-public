import AgentIPC
import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing
import FilterCore

// A cache-miss flow that would push the paused flows over a limit is not paused: it is allowed inline and recorded
// like a failed resolution (unknown process, uid from its token). Every resolver here is gated, so nothing resolves
// while flows are being sent.

private func tokenWithUID1001() -> FlowTokens {
    FlowTokens(processToken: Fixtures.distinctAuditToken, appToken: nil)
}

@Test(arguments: [1, 2, 5])
func flowsBeyondThePerTokenLimitAreAllowedInlineAsAnUnknownProcess(limit: Int) async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate, pendingPerTokenLimit: limit, pendingLimit: 1000)
    rig.apply([try Fixtures.blockAll()])
    let tokens = tokenWithUID1001()
    let facts = try Fixtures.facts()
    let pendingIDs = (0..<limit).map { _ in UUID() }
    let cappedIDs = (0..<2).map { _ in UUID() }
    for id in pendingIDs { #expect(rig.engine.newFlow(FlowRequest(id: id, tokens: tokens, facts: facts)) == .pending) }
    for id in cappedIDs {
        #expect(rig.engine.newFlow(FlowRequest(id: id, tokens: tokens, facts: facts)) == .decided(.allow))
    }

    let unknown = FlowOrigin(process: .unknown(uid: 1001), app: nil)
    let early = rig.drain()
    #expect(early.allSatisfy { $0.key.origin == unknown })
    #expect(total(early, \.allowedFlows) == 2)
    rig.engine.statistics(id: cappedIDs[0], totalIn: 10, totalOut: 4)
    #expect(total(rig.drain(), \.bytesIn) == 10)

    gate.open()
    let expected = Set(pendingIDs)
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: expected) })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel])
    #expect(resumed.count == limit)
    #expect(Set(resumed.map(\.id)) == expected)
    #expect(resumed.allSatisfy { $0.verdict == .drop })
    #expect(rig.resolver.callCount(for: tokens) == 1)
    #expect(await rig.blocks.wait { total($0.flatMap { $0 }, \.blockedFlows) >= UInt64(limit) })
    #expect(total(rig.blockedDeltas, \.blockedFlows) == UInt64(limit))
    #expect(rig.blockedDeltas.allSatisfy { $0.key.origin == Fixtures.chromeOrigin })
}

@Test func theLimitsOfOneTokenDoNotLimitAnotherToken() async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate, pendingPerTokenLimit: 1, pendingLimit: 1000)
    rig.apply([try Fixtures.blockAll()])
    let facts = try Fixtures.facts()
    for n in 1...5 {
        #expect(rig.engine.newFlow(FlowRequest(id: UUID(), tokens: Fixtures.tokens(UInt8(n)), facts: facts)) == .pending)
    }
}

@Test func pendingCountOfATokenStartsAgainAfterItsResolutionCompletes() async throws {
    let gate = Gate()
    defer { gate.open() }
    // A failed resolution is not cached, so the same token can be paused again.
    let rig = EngineRig(origin: nil, gate: gate, pendingPerTokenLimit: 2, pendingLimit: 1000)
    rig.apply([])
    let tokens = Fixtures.tokens(1)
    let facts = try Fixtures.facts()
    let first = [UUID(), UUID()]
    for id in first { #expect(rig.engine.newFlow(FlowRequest(id: id, tokens: tokens, facts: facts)) == .pending) }
    #expect(rig.engine.newFlow(FlowRequest(id: UUID(), tokens: tokens, facts: facts)) == .decided(.allow))
    gate.open()
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: Set(first)) })
    let again = [UUID(), UUID()]
    for id in again {
        let result = rig.engine.newFlow(FlowRequest(id: id, tokens: tokens, facts: facts))
        #expect(result == .pending)
    }
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: Set(first + again)) })
}

@Test(arguments: [1, 3])
func flowsBeyondTheGlobalLimitAreAllowedInlineAndDoNotPoisonTheirToken(limit: Int) async throws {
    let gate = Gate()
    defer { gate.open() }
    let rig = EngineRig(gate: gate, pendingPerTokenLimit: 1000, pendingLimit: limit)
    rig.apply([try Fixtures.blockAll()])
    let facts = try Fixtures.facts()
    let pendingIDs = (1...limit).map { _ in UUID() }
    for (index, id) in pendingIDs.enumerated() {
        let tokens = Fixtures.tokens(UInt8(index + 1))
        #expect(rig.engine.newFlow(FlowRequest(id: id, tokens: tokens, facts: facts)) == .pending)
    }
    // A new token and a second flow on a paused token both exceed the global limit.
    let overflowTokens = Fixtures.tokens(100)
    let newTokenFlow = FlowRequest(id: UUID(), tokens: overflowTokens, facts: facts)
    #expect(rig.engine.newFlow(newTokenFlow) == .decided(.allow))
    let pausedTokenFlow = FlowRequest(id: UUID(), tokens: Fixtures.tokens(1), facts: facts)
    #expect(rig.engine.newFlow(pausedTokenFlow) == .decided(.allow))

    let unknown = FlowOrigin(process: .unknown(uid: 0), app: nil)
    let early = rig.drain()
    #expect(early.allSatisfy { $0.key.origin == unknown })
    #expect(total(early, \.allowedFlows) == 2)

    gate.open()
    let expected = Set(pendingIDs)
    #expect(await rig.resumes.wait { Set($0.map(\.id)).isSuperset(of: expected) })
    let sentinel = try await rig.barrier()
    let resumed = rig.resumed(except: [sentinel])
    #expect(resumed.count == limit)
    #expect(Set(resumed.map(\.id)) == expected)
    #expect(resumed.allSatisfy { $0.verdict == .drop })
    #expect(rig.resolver.callCount(for: Fixtures.tokens(1)) == 1)

    // The inline allow did not cache an unknown identity: with room again, the token resolves and is blocked.
    #expect(try await rig.settle(overflowTokens) == .drop)
}
