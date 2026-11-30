import Foundation
import AgentIPC
import DaemonCore
import PolicyModel
import Testing

@Test func snapshotStartsAtRevisionZeroWithNoPolicies() throws {
    #expect(SnapshotState().current == PolicySnapshot(revision: 0, policies: []))
}

@Test func snapshotRevisionsIncreaseByOneAndCurrentFollows() throws {
    let state = SnapshotState()
    let policy = try makePolicy()
    for expected: UInt64 in 1...3 {
        let snapshot = state.next(policies: [policy])
        #expect(snapshot == PolicySnapshot(revision: expected, policies: [policy]))
        #expect(state.current == snapshot)
    }
}

@Test func disabledPoliciesLeftOutOfSnapshot() throws {
    let state = SnapshotState()
    let on1 = try makePolicy(id: testID(1), name: "Alpha", enabled: true)
    let off = try makePolicy(id: testID(2), name: "Bravo", enabled: false)
    let on2 = try makePolicy(id: testID(3), name: "Charlie", enabled: true)
    let snapshot = state.next(policies: [on1, off, on2])
    #expect(snapshot.policies == [on1, on2])
    #expect(state.current.policies == [on1, on2])
}

@Test func snapshotKeepsTheOrderOfThePoliciesItIsGiven() throws {
    let state = SnapshotState()
    let a = try makePolicy(id: testID(1), name: "Alpha")
    let b = try makePolicy(id: testID(2), name: "Bravo")
    let c = try makePolicy(id: testID(3), name: "Charlie")
    #expect(state.next(policies: [c, a, b]).policies == [c, a, b])
}

@Test func snapshotOfOnlyDisabledPoliciesIsEmptyButStillGetsANewRevision() throws {
    let state = SnapshotState()
    let off = try makePolicy(enabled: false)
    #expect(state.next(policies: [off]) == PolicySnapshot(revision: 1, policies: []))
    #expect(state.next(policies: []) == PolicySnapshot(revision: 2, policies: []))
}
