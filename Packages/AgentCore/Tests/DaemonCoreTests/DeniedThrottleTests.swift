import Foundation
import DaemonCore
import Testing

private let t0 = ContinuousClock.now

private func at(_ seconds: Double) -> ContinuousClock.Instant { t0.advanced(by: .seconds(seconds)) }

/// `#expect` cannot call a mutating member, so the struct lives in a class.
private final class Throttle {
    private var throttle = DeniedThrottle()

    func shouldRecord(uid: UInt32?, action: String, now: ContinuousClock.Instant) -> Bool {
        throttle.shouldRecord(uid: uid, action: action, now: now)
    }
}

@Test func throttleWindowIsSixtySeconds() {
    #expect(DeniedThrottle.window == .seconds(60))
}

@Test func firstDenialIsRecorded() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 501, action: "importPolicy", now: t0))
}

@Test func repeatAtTheSameInstantIsDropped() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 501, action: "importPolicy", now: t0))
    #expect(!throttle.shouldRecord(uid: 501, action: "importPolicy", now: t0))
}

@Test func justInsideTheWindowIsDroppedAndExactlyAtItIsRecorded() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 501, action: "deletePolicy", now: t0))
    #expect(!throttle.shouldRecord(uid: 501, action: "deletePolicy", now: at(59.999)))
    #expect(throttle.shouldRecord(uid: 501, action: "deletePolicy", now: at(60)))
}

@Test func afterTheWindowIsRecorded() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 501, action: "editPolicy", now: t0))
    #expect(throttle.shouldRecord(uid: 501, action: "editPolicy", now: at(3_600)))
}

@Test func theWindowRunsFromTheLastRecordedEntryNotFromTheLastAttempt() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 501, action: "editPolicy", now: t0))
    #expect(!throttle.shouldRecord(uid: 501, action: "editPolicy", now: at(59)))
    #expect(throttle.shouldRecord(uid: 501, action: "editPolicy", now: at(60)))
    #expect(!throttle.shouldRecord(uid: 501, action: "editPolicy", now: at(119)))
    #expect(throttle.shouldRecord(uid: 501, action: "editPolicy", now: at(120)))
}

@Test func anotherUIDHasItsOwnWindow() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 501, action: "importPolicy", now: t0))
    #expect(throttle.shouldRecord(uid: 502, action: "importPolicy", now: t0))
    #expect(!throttle.shouldRecord(uid: 501, action: "importPolicy", now: at(1)))
    #expect(!throttle.shouldRecord(uid: 502, action: "importPolicy", now: at(1)))
}

@Test func anotherActionHasItsOwnWindow() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 501, action: "importPolicy", now: t0))
    #expect(throttle.shouldRecord(uid: 501, action: "deletePolicy", now: t0))
    #expect(throttle.shouldRecord(uid: 501, action: "editPolicy", now: t0))
    #expect(throttle.shouldRecord(uid: 501, action: "readAllActivity", now: t0))
    #expect(!throttle.shouldRecord(uid: 501, action: "deletePolicy", now: at(1)))
}

@Test func rootAndAnUnknownUIDAreDifferentCallers() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 0, action: "importPolicy", now: t0))
    #expect(throttle.shouldRecord(uid: nil, action: "importPolicy", now: t0))
    #expect(!throttle.shouldRecord(uid: nil, action: "importPolicy", now: at(1)))
    #expect(!throttle.shouldRecord(uid: 0, action: "importPolicy", now: at(1)))
}

@Test func actionsAreComparedExactly() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 501, action: "importPolicy", now: t0))
    #expect(throttle.shouldRecord(uid: 501, action: "ImportPolicy", now: t0))
    #expect(throttle.shouldRecord(uid: 501, action: "importPolicy ", now: t0))
}

@Test func aDroppedAttemptDoesNotAffectAnotherKey() {
    let throttle = Throttle()
    #expect(throttle.shouldRecord(uid: 501, action: "importPolicy", now: t0))
    #expect(!throttle.shouldRecord(uid: 501, action: "importPolicy", now: at(10)))
    #expect(throttle.shouldRecord(uid: 502, action: "importPolicy", now: at(10)))
}

@Test func randomSequencesMatchAModel() {
    let uids: [UInt32?] = [nil, 0, 501, 502]
    let actions = ["importPolicy", "deletePolicy", "editPolicy", "readAllActivity"]
    for seed: UInt64 in [1, 2, 3, 4] {
        var rng = SeededGenerator(seed: seed)
        let throttle = Throttle()
        var lastRecorded: [String: Double] = [:]
        var clock = 0.0
        for step in 0..<400 {
            clock += Double(rng.pick([0, 1, 30, 59, 60, 61, 120]))
            let uid = rng.pick(uids)
            let action = rng.pick(actions)
            let key = "\(uid.map(String.init) ?? "nil")/\(action)"
            let expected = lastRecorded[key].map { clock - $0 >= 60 } ?? true
            let actual = throttle.shouldRecord(uid: uid, action: action, now: at(clock))
            #expect(actual == expected, "seed \(seed) step \(step) key \(key) clock \(clock) last \(lastRecorded[key] ?? -1)")
            if expected { lastRecorded[key] = clock }
        }
    }
}
