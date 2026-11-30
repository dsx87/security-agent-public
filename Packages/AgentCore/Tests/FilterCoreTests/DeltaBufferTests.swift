import Foundation
import FlowAggregation
import PolicyEngine
import Testing
import FilterCore

private func delta(_ label: String) -> FlowDelta {
    let date = Date(timeIntervalSince1970: 1_700_000_000)
    return FlowDelta(
        key: Fixtures.key(endpoint: label),
        stats: FlowStats(
            bytesOut: 1, bytesIn: 2, allowedFlows: 3, blockedFlows: 0, wouldBlockFlows: 0, firstSeen: date, lastSeen: date))
}

private func batch(_ labels: String...) -> [FlowDelta] { labels.map(delta) }

private func labels(_ batches: [[FlowDelta]]) -> [[String]] { batches.map { $0.map(\.key.endpoint) } }

@Test func takeAllOnAnEmptyBufferReturnsNothing() {
    var buffer = DeltaBuffer(capacity: 3)
    #expect(buffer.takeAll().isEmpty)
}

@Test func takeAllReturnsBatchesOldestFirstAndKeepsTheirContents() {
    var buffer = DeltaBuffer(capacity: 5)
    buffer.append(batch("a", "b"))
    buffer.append(batch("c"))
    let taken = buffer.takeAll()
    #expect(labels(taken) == [["a", "b"], ["c"]])
    #expect(taken.first?.first?.stats.bytesIn == 2)
    #expect(taken.first?.first?.stats.allowedFlows == 3)
}

@Test func takeAllEmptiesTheBuffer() {
    var buffer = DeltaBuffer(capacity: 3)
    buffer.append(batch("a"))
    #expect(buffer.takeAll().count == 1)
    #expect(buffer.takeAll().isEmpty)
    buffer.append(batch("b"))
    #expect(labels(buffer.takeAll()) == [["b"]])
}

@Test func appendingToAFullBufferDropsTheOldestBatch() {
    var buffer = DeltaBuffer(capacity: 3)
    for label in ["1", "2", "3", "4"] { buffer.append(batch(label)) }
    #expect(labels(buffer.takeAll()) == [["2"], ["3"], ["4"]])
}

@Test func filledToExactlyCapacityDropsNothing() {
    var buffer = DeltaBuffer(capacity: 3)
    for label in ["1", "2", "3"] { buffer.append(batch(label)) }
    #expect(labels(buffer.takeAll()) == [["1"], ["2"], ["3"]])
}

@Test func capacityIsCountedInBatchesNotDeltas() {
    var buffer = DeltaBuffer(capacity: 2)
    buffer.append(batch("a", "b", "c", "d"))
    buffer.append(batch("e"))
    #expect(labels(buffer.takeAll()) == [["a", "b", "c", "d"], ["e"]])
}

@Test func capacityOfOneKeepsTheNewestBatch() {
    var buffer = DeltaBuffer(capacity: 1)
    buffer.append(batch("a"))
    buffer.append(batch("b"))
    #expect(labels(buffer.takeAll()) == [["b"]])
}

@Test func defaultCapacityIs600Batches() {
    var buffer = DeltaBuffer()
    for n in 0..<601 { buffer.append(batch("\(n)")) }
    let taken = labels(buffer.takeAll())
    #expect(taken.count == 600)
    #expect(taken.first == ["1"])
    #expect(taken.last == ["600"])
}

@Test(arguments: [1, 2, 3, 7])
func randomOperationsMatchADropOldestModel(capacity: Int) {
    let seed = UInt64(0xD17A + capacity)
    var rng = SeededGenerator(seed: seed)
    var buffer = DeltaBuffer(capacity: capacity)
    var model: [[String]] = []
    for step in 0..<400 {
        if rng.chance(25) {
            #expect(labels(buffer.takeAll()) == model, "seed \(seed) step \(step): takeAll")
            model = []
        } else {
            let size = Int.random(in: 1...3, using: &rng)
            let names = (0..<size).map { "s\(step)-\($0)" }
            buffer.append(names.map(delta))
            model.append(names)
            if model.count > capacity { model.removeFirst(model.count - capacity) }
        }
    }
    #expect(labels(buffer.takeAll()) == model, "seed \(seed) final")
}
