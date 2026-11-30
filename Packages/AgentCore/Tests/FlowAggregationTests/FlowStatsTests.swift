import Foundation
import FlowAggregation
import Testing

@Test func mergeAddsEveryCounter() {
    var a = stats(out: 1, in: 2, allowed: 3, blocked: 4, wouldBlock: 5)
    a.merge(stats(out: 10, in: 20, allowed: 30, blocked: 40, wouldBlock: 50))
    #expect(a == stats(out: 11, in: 22, allowed: 33, blocked: 44, wouldBlock: 55))
}

@Test func mergeTakesMinFirstSeenAndMaxLastSeen() {
    var a = stats(first: ts(10), last: ts(20))
    a.merge(stats(first: ts(5), last: ts(15)))
    #expect(a.firstSeen == ts(5))
    #expect(a.lastSeen == ts(20))
    var b = stats(first: ts(10), last: ts(20))
    b.merge(stats(first: ts(12), last: ts(99)))
    #expect(b.firstSeen == ts(10))
    #expect(b.lastSeen == ts(99))
}

@Test func mergeSaturatesEachCounterIndependently() {
    let counters: [(String, WritableKeyPath<FlowStats, UInt64>)] = [
        ("bytesOut", \.bytesOut), ("bytesIn", \.bytesIn), ("allowedFlows", \.allowedFlows),
        ("blockedFlows", \.blockedFlows), ("wouldBlockFlows", \.wouldBlockFlows),
    ]
    for (name, path) in counters {
        var a = stats()
        a[keyPath: path] = .max
        var b = stats()
        b[keyPath: path] = 1
        a.merge(b)
        #expect(a[keyPath: path] == .max, "\(name) did not saturate")
        for (otherName, other) in counters where otherName != name {
            #expect(a[keyPath: other] == 0, "\(name) overflow leaked into \(otherName)")
        }
    }
}

@Test func mergeOneBelowTheMaximumLandsExactlyOnIt() {
    var a = stats(in: .max - 1)
    a.merge(stats(in: 1))
    #expect(a.bytesIn == .max)
    a.merge(stats(in: 1))
    #expect(a.bytesIn == .max)
}

@Test func mergeOfTwoMaximaStaysAtTheMaximum() {
    var a = stats(out: .max, in: .max, allowed: .max, blocked: .max, wouldBlock: .max)
    a.merge(a)
    #expect(a == stats(out: .max, in: .max, allowed: .max, blocked: .max, wouldBlock: .max))
}

@Test func mergeWithAZeroStatsChangesOnlyWhatTheDatesDictate() {
    var a = stats(out: 5, in: 6, allowed: 1, first: ts(10), last: ts(20))
    a.merge(stats(first: ts(10), last: ts(20)))
    #expect(a == stats(out: 5, in: 6, allowed: 1, first: ts(10), last: ts(20)))
}

@Test func mergeIsCommutativeAndAssociativeOnRandomStats() {
    let seed: UInt64 = 0x57A75
    var rng = SeededGenerator(seed: seed)
    let values: [UInt64] = [0, 1, 2, .max - 1, .max, .max / 2, .max / 2 + 1]
    func random() -> FlowStats {
        let first = Int.random(in: 0...1000, using: &rng)
        let last = first + Int.random(in: 0...1000, using: &rng)
        func counter() -> UInt64 { rng.chance(60) ? rng.pick(values) : UInt64.random(in: 0...1_000_000, using: &rng) }
        return stats(
            out: counter(), in: counter(), allowed: counter(), blocked: counter(), wouldBlock: counter(),
            first: ts(first), last: ts(last))
    }
    for i in 0..<300 {
        let a = random(), b = random(), c = random()
        var ab = a; ab.merge(b)
        var ba = b; ba.merge(a)
        #expect(ab == ba, "seed \(seed) iteration \(i): merge not commutative for \(a) and \(b)")
        var left = ab; left.merge(c)
        var bc = b; bc.merge(c)
        var right = a; right.merge(bc)
        #expect(left == right, "seed \(seed) iteration \(i): merge not associative for \(a), \(b), \(c)")
    }
}

@Test func mergeNeverBelowEitherOperand() {
    let seed: UInt64 = 0xB0B0
    var rng = SeededGenerator(seed: seed)
    let values: [UInt64] = [0, 1, .max - 1, .max]
    for i in 0..<300 {
        var a = stats(out: rng.pick(values), in: UInt64.random(in: 0...100, using: &rng))
        let b = stats(out: rng.pick(values), in: rng.pick(values))
        let before = a
        a.merge(b)
        #expect(
            a.bytesOut >= before.bytesOut && a.bytesOut >= b.bytesOut && a.bytesIn >= before.bytesIn && a.bytesIn >= b.bytesIn,
            "seed \(seed) iteration \(i): merge of \(before) and \(b) went below an operand: \(a)")
    }
}
