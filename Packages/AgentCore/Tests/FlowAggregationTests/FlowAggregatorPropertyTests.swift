import Foundation
import FlowAggregation
import PolicyEngine
import Testing

private struct Tally: Equatable {
    var bytesIn: UInt64 = 0
    var bytesOut: UInt64 = 0
    var allowed: UInt64 = 0
    var blocked: UInt64 = 0
    var wouldBlock: UInt64 = 0

    init() {}
    init(_ s: FlowStats) {
        bytesIn = s.bytesIn
        bytesOut = s.bytesOut
        allowed = s.allowedFlows
        blocked = s.blockedFlows
        wouldBlock = s.wouldBlockFlows
    }
    var isZero: Bool { self == Tally() }
    static func += (l: inout Tally, r: Tally) {
        l.bytesIn += r.bytesIn
        l.bytesOut += r.bytesOut
        l.allowed += r.allowed
        l.blocked += r.blocked
        l.wouldBlock += r.wouldBlock
    }
}

private struct ModelFlow {
    var key: FlowKey
    var baseIn: UInt64 = 0
    var baseOut: UInt64 = 0
    var isOpen = true
}

private enum Pool {
    static let origins = [origin("curl"), origin("wget"), origin("helper", app: "Browser")]
    static let endpoints = ["a.example.com", "b.example.com", "1.2.3.4"]
    static let keys: [FlowKey] = origins.flatMap { o in
        endpoints.flatMap { e in
            [443, 80].flatMap { p in
                [FlowTransport.tcp, .udp].map { t in key(e, port: p, transport: t, origin: o) }
            }
        }
    }
    static let outcomes: [FlowOutcome] = [.allowed, .blocked, .wouldBlock]
    static let idCount = 30
}

private func describe(_ log: [String]) -> String { log.suffix(6).joined(separator: "; ") }

@Test func drainedBytesEqualTheMaxCumulativeTotalPerFlowWhenNoCapIsHit() {
    let seed: UInt64 = 0xF10A6
    var rng = SeededGenerator(seed: seed)
    var openedAny = 0
    var sawReset = 0

    for sequence in 0..<60 {
        var ext = FlowAggregator()
        var daemon = FlowAggregator()
        var flows: [Int: ModelFlow] = [:]
        var pending: [FlowKey: Tally] = [:]
        var total: [FlowKey: Tally] = [:]
        var drained: [FlowKey: Tally] = [:]
        var lastDrainTick = 0
        var log: [String] = []

        func ctx(_ tick: Int) -> String { "seed \(seed) sequence \(sequence) tick \(tick); recent events: \(describe(log))" }

        func checkDrain(_ tick: Int) {
            let deltas = ext.drain()
            let byKey = index(deltas)
            for (k, s) in byKey {
                let expected = pending[k] ?? Tally()
                #expect(Tally(s) == expected, "\(ctx(tick)): delta for \(k) is \(s), model says \(expected)")
                #expect(s.firstSeen <= s.lastSeen, "\(ctx(tick)): firstSeen after lastSeen")
                #expect(s.firstSeen >= ts(lastDrainTick), "\(ctx(tick)): delta covers an event from before the last drain")
                #expect(s.lastSeen <= ts(tick), "\(ctx(tick)): delta covers an event from the future")
                drained[k, default: Tally()] += Tally(s)
            }
            for (k, t) in pending where !t.isZero {
                #expect(byKey[k] != nil, "\(ctx(tick)): missing delta for \(k), model has \(t)")
            }
            #expect(ext.drain().isEmpty, "\(ctx(tick)): second drain was not empty")
            daemon.merge(deltas)
            pending = [:]
            lastDrainTick = tick
        }

        for tick in 1...200 {
            let roll = Int.random(in: 0..<100, using: &rng)
            switch roll {
            case 0..<25:
                let free = (0..<Pool.idCount).filter { flows[$0] == nil }
                guard !free.isEmpty else { continue }
                let n = rng.pick(free)
                let k = rng.pick(Pool.keys)
                let outcome = rng.pick(Pool.outcomes)
                log.append("open \(n) \(k.endpoint):\(k.port) \(outcome)")
                ext.flowOpened(id: flowID(n), key: k, outcome: outcome, at: ts(tick))
                flows[n] = ModelFlow(key: k)
                var t = Tally()
                switch outcome {
                case .allowed: t.allowed = 1
                case .blocked: t.blocked = 1
                case .wouldBlock: t.wouldBlock = 1
                }
                pending[k, default: Tally()] += t
                total[k, default: Tally()] += t
                openedAny += 1
            case 25..<65, 65..<80:
                let n = Int.random(in: 0..<Pool.idCount, using: &rng)
                let totalIn = UInt64.random(in: 0...1_000_000, using: &rng)
                let totalOut = UInt64.random(in: 0...1_000_000, using: &rng)
                let closing = roll >= 65
                log.append("\(closing ? "close" : "stats") \(n) in \(totalIn) out \(totalOut)")
                if closing {
                    ext.flowClosed(id: flowID(n), totalIn: totalIn, totalOut: totalOut, at: ts(tick))
                } else {
                    ext.statistics(id: flowID(n), totalIn: totalIn, totalOut: totalOut, at: ts(tick))
                }
                if var f = flows[n], f.isOpen {
                    var t = Tally()
                    if totalIn > f.baseIn { t.bytesIn = totalIn - f.baseIn; f.baseIn = totalIn } else { sawReset += 1 }
                    if totalOut > f.baseOut { t.bytesOut = totalOut - f.baseOut; f.baseOut = totalOut }
                    f.isOpen = !closing
                    flows[n] = f
                    pending[f.key, default: Tally()] += t
                    total[f.key, default: Tally()] += t
                }
            default:
                log.append("drain")
                checkDrain(tick)
            }
        }
        checkDrain(201)

        let keys = Set(total.keys).union(daemon.entries.keys).union(drained.keys)
        for k in keys {
            let expected = total[k] ?? Tally()
            #expect(drained[k] ?? Tally() == expected, "seed \(seed) sequence \(sequence): drained sum for \(k) is \(String(describing: drained[k])), model says \(expected)")
            let merged = daemon.entries[k].map(Tally.init) ?? Tally()
            #expect(merged == expected, "seed \(seed) sequence \(sequence): daemon entry for \(k) is \(merged), model says \(expected)")
        }
    }
    #expect(openedAny > 500, "seed \(seed): property barely exercised")
    #expect(sawReset > 100, "seed \(seed): counter resets never exercised")
}

// MARK: - Caps and hostile input

private let hostileValues: [UInt64] = [0, 1, .max - 1, .max]

private func hostileCounter(_ rng: inout SeededGenerator) -> UInt64 {
    rng.chance(70) ? rng.pick(hostileValues) : UInt64.random(in: 0...1_000_000, using: &rng)
}

private func checkBounds(
    _ keys: [FlowKey], perOrigin: Int, global: Int, _ context: @autoclosure () -> String,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(keys.count <= global, "\(context()): \(keys.count) keys exceed the global cap \(global)", sourceLocation: sourceLocation)
    #expect(Set(keys).count == keys.count, "\(context()): duplicate keys", sourceLocation: sourceLocation)
    var perOriginCount: [FlowOrigin: Int] = [:]
    for k in keys {
        if k.endpoint == otherEndpoint {
            #expect(k.port == 0, "\(context()): folded key with port \(k.port)", sourceLocation: sourceLocation)
        } else {
            perOriginCount[k.origin, default: 0] += 1
        }
    }
    for (o, n) in perOriginCount {
        #expect(n <= perOrigin, "\(context()): origin \(o.process.path) has \(n) named keys, cap \(perOrigin)", sourceLocation: sourceLocation)
    }
}

@Test func randomSequencesNeverTrapAndRespectTheCaps() {
    let seed: UInt64 = 0xCA95
    var rng = SeededGenerator(seed: seed)
    let perOrigin = 3, global = 8, openLimit = 5

    for sequence in 0..<60 {
        var agg = FlowAggregator(perOriginLimit: perOrigin, globalLimit: global, openFlowLimit: openLimit)
        var log: [String] = []
        for tick in 1...200 {
            let ctx = { "seed \(seed) sequence \(sequence) tick \(tick); recent events: \(describe(log))" }
            switch Int.random(in: 0..<100, using: &rng) {
            case 0..<25:
                let k = rng.pick(Pool.keys)
                let n = Int.random(in: 0..<40, using: &rng)
                log.append("open \(n) \(k.endpoint)")
                agg.flowOpened(id: flowID(n), key: k, outcome: rng.pick(Pool.outcomes), at: ts(tick))
            case 25..<50:
                log.append("stats")
                agg.statistics(
                    id: flowID(Int.random(in: 0..<40, using: &rng)), totalIn: hostileCounter(&rng),
                    totalOut: hostileCounter(&rng), at: ts(tick))
            case 50..<65:
                log.append("close")
                agg.flowClosed(
                    id: flowID(Int.random(in: 0..<40, using: &rng)), totalIn: hostileCounter(&rng),
                    totalOut: hostileCounter(&rng), at: ts(tick))
            case 65..<85:
                let k = rng.pick(Pool.keys)
                let a = Int.random(in: 0...tick, using: &rng), b = Int.random(in: 0...tick, using: &rng)
                let s = stats(
                    out: hostileCounter(&rng), in: hostileCounter(&rng), allowed: hostileCounter(&rng),
                    blocked: hostileCounter(&rng), wouldBlock: hostileCounter(&rng), first: ts(min(a, b)), last: ts(max(a, b)))
                log.append("merge \(k.endpoint)")
                let before = agg.entries[k]
                agg.merge([delta(k, s)])
                if let before, let after = agg.entries[k] {
                    #expect(
                        after.bytesIn >= before.bytesIn && after.bytesOut >= before.bytesOut
                            && after.allowedFlows >= before.allowedFlows && after.blockedFlows >= before.blockedFlows
                            && after.wouldBlockFlows >= before.wouldBlockFlows && after.firstSeen <= before.firstSeen
                            && after.lastSeen >= before.lastSeen,
                        "\(ctx()): merging \(s) into \(before) produced \(after)")
                }
                checkBounds(Array(agg.entries.keys), perOrigin: perOrigin, global: global, "entries after \(ctx())")
            default:
                log.append("drain")
                let deltas = agg.drain()
                checkBounds(deltas.map(\.key), perOrigin: perOrigin, global: global, "drain at \(ctx())")
                for d in deltas { #expect(d.stats.firstSeen <= d.stats.lastSeen, "\(ctx()): firstSeen after lastSeen") }
                agg.merge(deltas)
                checkBounds(Array(agg.entries.keys), perOrigin: perOrigin, global: global, "entries after remerge at \(ctx())")
            }
        }
        checkBounds(agg.drain().map(\.key), perOrigin: perOrigin, global: global, "final drain, seed \(seed) sequence \(sequence)")
        checkBounds(Array(agg.entries.keys), perOrigin: perOrigin, global: global, "final entries, seed \(seed) sequence \(sequence)")
    }
}

@Test func evictedAndClosedFlowsNeverReappearAfterTheirKeysAreGone() {
    let seed: UInt64 = 0xDEAD
    var rng = SeededGenerator(seed: seed)
    for sequence in 0..<40 {
        var agg = FlowAggregator(openFlowLimit: 3)
        var closed: Set<Int> = []
        for tick in 1...100 {
            let n = Int.random(in: 0..<10, using: &rng)
            if rng.chance(40) {
                if !closed.contains(n) {
                    agg.flowOpened(id: flowID(n), key: key("h\(n)", origin: origin("p\(n)")), outcome: .allowed, at: ts(tick))
                }
            } else if rng.chance(50) {
                agg.flowClosed(id: flowID(n), totalIn: 5, totalOut: 5, at: ts(tick))
                closed.insert(n)
            }
        }
        _ = agg.drain()
        for n in closed {
            agg.statistics(id: flowID(n), totalIn: 1_000_000, totalOut: 1_000_000, at: ts(1000))
            agg.flowClosed(id: flowID(n), totalIn: 1_000_000, totalOut: 1_000_000, at: ts(1001))
        }
        #expect(agg.drain().isEmpty, "seed \(seed) sequence \(sequence): a closed flow reported again produced a delta")
    }
}
