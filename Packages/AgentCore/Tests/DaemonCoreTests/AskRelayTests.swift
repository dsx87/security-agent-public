import Foundation
import AgentIPC
import DaemonCore
import Testing

private func ids(_ prompts: [AskPrompt]) -> Set<UUID> { Set(prompts.map(\.id)) }

// MARK: - Routing

@Test func promptGoesOnlyToSameUID() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.subscribe(2, uid: 502)
    _ = relay.subscribe(3, uid: 501)
    #expect(Set(relay.opened(askPrompt(1, uid: 501))) == [1, 3])
    #expect(Set(relay.opened(askPrompt(2, uid: 502))) == [2])
    #expect(relay.opened(askPrompt(3, uid: 503)).isEmpty)
}

@Test func promptIsRoutedByTheFlowProcessUIDNotTheResponsibleApp() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.subscribe(2, uid: 502)
    #expect(relay.opened(askPrompt(1, uid: 501, appUID: 502)) == [1])
    #expect(relay.mayAnswer(promptID(1), uid: 501))
    #expect(!relay.mayAnswer(promptID(1), uid: 502))
}

@Test func rootFlowReachesNoUserSubscriber() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    #expect(relay.opened(askPrompt(1, uid: 0)).isEmpty)
    #expect(relay.subscribe(2, uid: 502).isEmpty)
    #expect(!relay.mayAnswer(promptID(1), uid: 501))
}

@Test func subscribingTwiceWithTheSameUIDNotifiesOnce() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.subscribe(1, uid: 501)
    #expect(relay.opened(askPrompt(1)) == [1])
}

@Test func openingWithNoSubscribersStillTracksThePrompt() {
    let relay = AskRelay()
    #expect(relay.opened(askPrompt(1)).isEmpty)
    #expect(relay.isOpen(promptID(1)))
    #expect(relay.mayAnswer(promptID(1), uid: 501))
}

// MARK: - Late subscribers

@Test func lateSubscriberGetsOpenPrompts() {
    let relay = AskRelay()
    _ = relay.opened(askPrompt(1, uid: 501))
    _ = relay.opened(askPrompt(2, uid: 501))
    _ = relay.opened(askPrompt(3, uid: 502))
    let received = relay.subscribe(7, uid: 501)
    #expect(ids(received) == [promptID(1), promptID(2)])
    #expect(received.count == 2)
    #expect(received.sorted { $0.id.uuidString < $1.id.uuidString } == [askPrompt(1), askPrompt(2)])
}

@Test func lateSubscriberDoesNotGetClosedPrompts() {
    let relay = AskRelay()
    _ = relay.opened(askPrompt(1))
    _ = relay.opened(askPrompt(2))
    _ = relay.closed(promptID(1))
    #expect(ids(relay.subscribe(7, uid: 501)) == [promptID(2)])
}

@Test func subscribeWithNothingOpenReturnsNothing() {
    #expect(AskRelay().subscribe(1, uid: 501).isEmpty)
}

@Test func lateSubscriberIsNotifiedOfCloseAndNewPrompts() {
    let relay = AskRelay()
    _ = relay.opened(askPrompt(1))
    _ = relay.subscribe(7, uid: 501)
    #expect(relay.closed(promptID(1)) == [7])
    #expect(relay.opened(askPrompt(2)) == [7])
}

// MARK: - Close and answer

@Test func closedPromptIsNotAnswerable() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.opened(askPrompt(1))
    #expect(relay.mayAnswer(promptID(1), uid: 501))
    #expect(relay.closed(promptID(1)) == [1])
    #expect(!relay.mayAnswer(promptID(1), uid: 501))
    #expect(!relay.isOpen(promptID(1)))
}

@Test func closingTwiceNotifiesOnce() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.opened(askPrompt(1))
    #expect(relay.closed(promptID(1)) == [1])
    #expect(relay.closed(promptID(1)).isEmpty)
}

@Test func closingAnUnknownPromptNotifiesNobody() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    #expect(relay.closed(promptID(99)).isEmpty)
}

@Test func closedGoesOnlyToTheFlowsUID() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.subscribe(2, uid: 502)
    _ = relay.opened(askPrompt(1, uid: 501))
    #expect(relay.closed(promptID(1)) == [1])
}

@Test func closingOnePromptKeepsTheOthersAnswerable() {
    let relay = AskRelay()
    _ = relay.opened(askPrompt(1))
    _ = relay.opened(askPrompt(2))
    _ = relay.closed(promptID(1))
    #expect(relay.mayAnswer(promptID(2), uid: 501))
    #expect(relay.isOpen(promptID(2)))
}

@Test func otherUIDCannotAnswer() {
    let relay = AskRelay()
    _ = relay.opened(askPrompt(1, uid: 501))
    #expect(!relay.mayAnswer(promptID(1), uid: 502))
    #expect(!relay.mayAnswer(promptID(1), uid: 0))
    #expect(relay.mayAnswer(promptID(1), uid: 501))
}

@Test func unknownPromptCannotBeAnswered() {
    let relay = AskRelay()
    #expect(!relay.mayAnswer(promptID(1), uid: 501))
    #expect(!relay.isOpen(promptID(1)))
}

@Test func nobodyMayAnswerARootFlowPrompt() {
    let relay = AskRelay()
    _ = relay.opened(askPrompt(1, uid: 0))
    #expect(!relay.mayAnswer(promptID(1), uid: 501))
}

@Test func answerRightFollowsTheFlowNotTheSubscription() {
    let relay = AskRelay()
    _ = relay.opened(askPrompt(1, uid: 501))
    _ = relay.subscribe(1, uid: 502)
    #expect(!relay.mayAnswer(promptID(1), uid: 502))
}

// MARK: - Unsubscribe

@Test func unsubscribedGetsNoMoreNotifications() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.subscribe(2, uid: 501)
    relay.unsubscribe(1)
    #expect(relay.opened(askPrompt(1)) == [2])
    #expect(relay.closed(promptID(1)) == [2])
}

@Test func unsubscribingKeepsPromptsOpen() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.opened(askPrompt(1))
    relay.unsubscribe(1)
    #expect(relay.isOpen(promptID(1)))
    #expect(ids(relay.subscribe(1, uid: 501)) == [promptID(1)])
}

@Test func unsubscribingAnUnknownSubscriberIsHarmless() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    relay.unsubscribe(42)
    #expect(relay.opened(askPrompt(1)) == [1])
}

@Test func unsubscribedIsNotInCloseAll() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.subscribe(2, uid: 501)
    _ = relay.opened(askPrompt(1))
    relay.unsubscribe(1)
    let closes = relay.closeAll()
    #expect(closes.map { $0.0 } == [promptID(1)])
    #expect(Set(closes.flatMap { $0.1 }) == [2])
}

// MARK: - Idempotent open

@Test func reopenedPromptIsNotPushedTwice() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    #expect(relay.opened(askPrompt(1)) == [1])
    #expect(relay.opened(askPrompt(1)).isEmpty)
    #expect(relay.opened(askPrompt(1)).isEmpty)
    #expect(relay.subscribe(2, uid: 501).count == 1)
}

@Test func reopeningDoesNotChangeWhoOwnsThePrompt() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.subscribe(2, uid: 502)
    _ = relay.opened(askPrompt(1, uid: 501))
    #expect(relay.opened(askPrompt(1, uid: 502)).isEmpty)
    #expect(relay.mayAnswer(promptID(1), uid: 501))
    #expect(!relay.mayAnswer(promptID(1), uid: 502))
    #expect(relay.closed(promptID(1)) == [1])
}

@Test func promptOpenedAfterCloseIsIgnored() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.opened(askPrompt(1))
    _ = relay.closed(promptID(1))
    #expect(relay.opened(askPrompt(1)) == [])
    #expect(!relay.isOpen(promptID(1)))
}

@Test func closeBeforeOpenIsIgnored() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    #expect(relay.closed(promptID(1)) == [])
    #expect(relay.opened(askPrompt(1)) == [])
    #expect(!relay.isOpen(promptID(1)))
    #expect(!relay.mayAnswer(promptID(1), uid: 501))
}

@Test func closedLimitEvictsOldest() {
    let relay = AskRelay(closedLimit: 2)
    _ = relay.subscribe(1, uid: 501)
    for n in 1...3 { _ = relay.closed(promptID(n)) }
    #expect(relay.opened(askPrompt(1)) == [1])
    #expect(relay.opened(askPrompt(3)) == [])
}

@Test func reopeningAnOpenPromptDoesNotConsumeALimitSlot() {
    let relay = AskRelay(openLimit: 2)
    _ = relay.opened(askPrompt(1))
    _ = relay.opened(askPrompt(2))
    _ = relay.opened(askPrompt(2))
    #expect(relay.isOpen(promptID(1)))
    #expect(relay.isOpen(promptID(2)))
}

// MARK: - Open limit

@Test func openLimitForgetsOldest() {
    let relay = AskRelay(openLimit: 3)
    _ = relay.subscribe(1, uid: 501)
    for n in 1...3 { _ = relay.opened(askPrompt(n)) }
    #expect(relay.opened(askPrompt(4)) == [1])
    #expect(!relay.isOpen(promptID(1)))
    #expect(!relay.mayAnswer(promptID(1), uid: 501))
    #expect(relay.closed(promptID(1)).isEmpty)
    for n in 2...4 { #expect(relay.isOpen(promptID(n)), "prompt \(n)") }
    #expect(ids(relay.subscribe(2, uid: 501)) == [promptID(2), promptID(3), promptID(4)])
}

@Test func openLimitOfOneKeepsOnlyTheNewest() {
    let relay = AskRelay(openLimit: 1)
    _ = relay.opened(askPrompt(1))
    _ = relay.opened(askPrompt(2))
    #expect(!relay.isOpen(promptID(1)))
    #expect(relay.isOpen(promptID(2)))
}

@Test func openLimitIsSharedAcrossUsers() {
    let relay = AskRelay(openLimit: 2)
    _ = relay.opened(askPrompt(1, uid: 501))
    _ = relay.opened(askPrompt(2, uid: 502))
    _ = relay.opened(askPrompt(3, uid: 503))
    #expect(!relay.isOpen(promptID(1)))
    #expect(relay.isOpen(promptID(2)))
    #expect(relay.isOpen(promptID(3)))
}

@Test func closedPromptsFreeTheirLimitSlots() {
    let relay = AskRelay(openLimit: 2)
    _ = relay.opened(askPrompt(1))
    _ = relay.opened(askPrompt(2))
    _ = relay.closed(promptID(1))
    _ = relay.opened(askPrompt(3))
    #expect(relay.isOpen(promptID(2)))
    #expect(relay.isOpen(promptID(3)))
}

@Test func defaultOpenLimitIs64() {
    let relay = AskRelay()
    for n in 1...65 { _ = relay.opened(askPrompt(n)) }
    #expect(!relay.isOpen(promptID(1)))
    #expect(relay.isOpen(promptID(2)))
    #expect(relay.isOpen(promptID(65)))
    #expect(relay.subscribe(1, uid: 501).count == 64)
}

// MARK: - closeAll

@Test func closeAllReturnsEverySubscriber() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.subscribe(2, uid: 501)
    _ = relay.subscribe(3, uid: 502)
    _ = relay.opened(askPrompt(1, uid: 501))
    _ = relay.opened(askPrompt(2, uid: 502))
    let closes = relay.closeAll()
    #expect(closes.count == 2)
    let byID = Dictionary(uniqueKeysWithValues: closes.map { ($0.0, Set($0.1)) })
    #expect(byID == [promptID(1): [1, 2], promptID(2): [3]])
    for closeEntry in closes { #expect(Set(closeEntry.1).count == closeEntry.1.count, "duplicate subscriber") }
}

@Test func closeAllForgetsEveryPrompt() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.opened(askPrompt(1))
    _ = relay.opened(askPrompt(2, uid: 0))
    _ = relay.closeAll()
    for n in 1...2 {
        #expect(!relay.isOpen(promptID(n)), "prompt \(n)")
        #expect(!relay.mayAnswer(promptID(n), uid: 501), "prompt \(n)")
    }
    #expect(relay.subscribe(2, uid: 501).isEmpty)
    #expect(relay.closeAll().isEmpty)
}

@Test func closeAllOnAnEmptyRelayReturnsNothing() {
    #expect(AskRelay().closeAll().isEmpty)
}

@Test func subscribersStaySubscribedAfterCloseAll() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.opened(askPrompt(1))
    _ = relay.closeAll()
    #expect(relay.opened(askPrompt(2)) == [1])
}

@Test func promptCanBeReopenedAfterCloseAll() {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    _ = relay.opened(askPrompt(1))
    _ = relay.closeAll()
    #expect(relay.opened(askPrompt(1)) == [1])
}

@Test func closeAllIncludesPromptsWithNoSubscribers() {
    let relay = AskRelay()
    _ = relay.opened(askPrompt(1))
    let closes = relay.closeAll()
    for entry in closes { #expect(entry.1.isEmpty) }
    #expect(!relay.isOpen(promptID(1)))
}

// MARK: - Sequences against a model

private struct RelayModel {
    let limit: Int
    let closedLimit: Int
    var subscribers: [UInt64: UInt32] = [:]
    var open: [(id: UUID, uid: UInt32)] = []
    var recentlyClosed: [UUID] = []

    func targets(_ uid: UInt32) -> Set<UInt64> { Set(subscribers.filter { $0.value == uid }.keys) }

    mutating func opened(_ id: UUID, _ uid: UInt32) -> Set<UInt64> {
        guard !open.contains(where: { $0.id == id }), !recentlyClosed.contains(id) else { return [] }
        open.append((id, uid))
        while open.count > limit { open.removeFirst() }
        return targets(uid)
    }

    mutating func closed(_ id: UUID) -> Set<UInt64> {
        if !recentlyClosed.contains(id) {
            recentlyClosed.append(id)
            if recentlyClosed.count > closedLimit { recentlyClosed.removeFirst() }
        }
        guard let index = open.firstIndex(where: { $0.id == id }) else { return [] }
        let uid = open[index].uid
        open.remove(at: index)
        return targets(uid)
    }
}

@Test func randomOperationsMatchAModel() {
    let seed: UInt64 = 0xA5C0_FFEE
    let uids: [UInt32] = [0, 501, 502, 503]
    for run in 0..<40 {
        var rng = SeededGenerator(seed: seed &+ UInt64(run))
        let limit = rng.int(1..<6)
        let closedLimit = rng.int(1..<6)
        let relay = AskRelay(openLimit: limit, closedLimit: closedLimit)
        var model = RelayModel(limit: limit, closedLimit: closedLimit)
        // Subscriber n always has uid `subscriberUIDs[n]`, prompt n always belongs to `promptUIDs[n]`.
        let subscriberUIDs: [UInt32] = (0..<6).map { _ in rng.pick(uids.filter { $0 != 0 }) }
        let promptUIDs: [UInt32] = (0..<10).map { _ in rng.pick(uids.filter { $0 != 0 }) }
        var trace: [String] = []
        for step in 0..<120 {
            let context = "seed \(seed &+ UInt64(run)) limit \(limit) closedLimit \(closedLimit) step \(step) trace \(trace.suffix(8))"
            switch rng.int(0..<7) {
            case 0:
                let s = rng.int(0..<6)
                trace.append("subscribe \(s)")
                model.subscribers[UInt64(s)] = subscriberUIDs[s]
                let got = relay.subscribe(UInt64(s), uid: subscriberUIDs[s])
                let want = Set(model.open.filter { $0.uid == subscriberUIDs[s] }.map(\.id))
                #expect(ids(got) == want && got.count == want.count, "\(context)")
            case 1:
                let s = rng.int(0..<6)
                trace.append("unsubscribe \(s)")
                model.subscribers[UInt64(s)] = nil
                relay.unsubscribe(UInt64(s))
            case 2, 3:
                let p = rng.int(0..<10)
                trace.append("open \(p)")
                let want = model.opened(promptID(p), promptUIDs[p])
                let got = relay.opened(askPrompt(p, uid: promptUIDs[p]))
                #expect(Set(got) == want && got.count == want.count, "\(context)")
            case 4, 5:
                let p = rng.int(0..<10)
                trace.append("close \(p)")
                let want = model.closed(promptID(p))
                let got = relay.closed(promptID(p))
                #expect(Set(got) == want && got.count == want.count, "\(context)")
            default:
                trace.append("closeAll")
                var want: [UUID: Set<UInt64>] = [:]
                for entry in model.open { want[entry.id] = model.targets(entry.uid) }
                model.open = []
                let got = relay.closeAll()
                #expect(got.count == want.count, "\(context)")
                for (id, subs) in got { #expect(want[id] == Set(subs) && Set(subs).count == subs.count, "\(context)") }
            }
            for p in 0..<10 {
                let open = model.open.first { $0.id == promptID(p) }
                #expect(relay.isOpen(promptID(p)) == (open != nil), "isOpen \(p) \(context)")
                for uid in uids {
                    #expect(
                        relay.mayAnswer(promptID(p), uid: uid) == (open?.uid == uid),
                        "mayAnswer \(p) uid \(uid) \(context)")
                }
            }
        }
    }
}

// MARK: - Concurrency

@Test func concurrentOpensOfOneIDNotifyExactlyOnce() async {
    let relay = AskRelay()
    _ = relay.subscribe(1, uid: 501)
    let prompt = askPrompt(1)
    let notified = await withTaskGroup(of: Int.self) { group in
        for _ in 0..<32 { group.addTask { relay.opened(prompt).count } }
        return await group.reduce(0, +)
    }
    #expect(notified == 1)
    #expect(relay.isOpen(promptID(1)))
}

@Test func concurrentOpensNeverExceedTheLimit() async {
    let relay = AskRelay(openLimit: 10)
    await withTaskGroup(of: Void.self) { group in
        for task in 0..<8 {
            group.addTask {
                for n in 0..<25 { _ = relay.opened(askPrompt(task * 100 + n)) }
            }
        }
    }
    let open = relay.subscribe(1, uid: 501)
    #expect(open.count == 10)
    #expect(Set(open.map(\.id)).count == 10)
    for prompt in open { #expect(relay.isOpen(prompt.id)) }
}
