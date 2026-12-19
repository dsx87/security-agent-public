import Foundation
import DaemonCore
import PolicyModel
import Testing

// Seeded mutational fuzz in the style of `TLSClientHelloFuzzTests`. A trap in `decode` kills the run. Byte mutations
// mostly break the JSON, so a second kind rewrites parsed fixtures (drop, null, wrong type, out-of-range number,
// huge string) to reach the field-level code.

private let seed: UInt64 = 0x5EED_E510_6600_0001
private let iterations = 3_000
private let randomBufferEvery = 20
private let structuralEvery = 2
private let interestingBytes: [UInt8] = [0x00, 0x22, 0x2C, 0x3A, 0x5C, 0x7B, 0x7D, 0x7F, 0x80, 0xC3, 0xFF]

private func randomBytes(_ count: Int, using rng: inout SeededGenerator) -> [UInt8] {
    (0..<count).map { _ in UInt8(truncatingIfNeeded: rng.next()) }
}

private func mutateBytes(_ original: [UInt8], using rng: inout SeededGenerator) -> [UInt8] {
    var bytes = original
    for _ in 0..<rng.int(1..<9) where !bytes.isEmpty {
        let position = rng.int(0..<bytes.count)
        let value = rng.chance(50) ? rng.pick(interestingBytes) : UInt8(truncatingIfNeeded: rng.next())
        switch rng.int(0..<4) {
        case 0: bytes[position] = value
        case 1: bytes.insert(value, at: position)
        case 2: bytes.remove(at: position)
        default: bytes.removeSubrange(position..<bytes.count)
        }
    }
    return bytes
}

private func keyPaths(_ value: Any, prefix: [String] = [], into paths: inout [[String]]) {
    guard let dict = value as? [String: Any] else { return }
    for key in dict.keys.sorted() {
        paths.append(prefix + [key])
        keyPaths(dict[key] as Any, prefix: prefix + [key], into: &paths)
    }
}

private func replacement(using rng: inout SeededGenerator) -> Any? {
    switch rng.int(0..<12) {
    case 0: return nil
    case 1: return NSNull()
    case 2: return "x"
    case 3: return ""
    case 4: return -1
    case 5: return 4_294_967_296
    case 6: return 9_007_199_254_740_993
    case 7: return 1e300
    case 8: return true
    case 9: return [Any]()
    case 10: return [String: Any]()
    default: return String(repeating: rng.chance(50) ? "é" : "a", count: 5_000)
    }
}

private func mutateStructure(_ root: [String: Any], using rng: inout SeededGenerator) -> [String: Any] {
    var root = root
    for _ in 0..<rng.int(1..<4) {
        var paths: [[String]] = []
        keyPaths(root, into: &paths)
        guard !paths.isEmpty else { return root }
        setJSON(&root, rng.pick(paths), to: replacement(using: &rng))
    }
    return root
}

/// What every decoded event must satisfy, whatever the input was.
private func violation(of event: FileEvent) -> String? {
    guard !event.paths.isEmpty else { return "no paths" }
    guard event.paths.count == (event.op == .rename ? 2 : 1) else { return "\(event.paths.count) paths for \(event.op)" }
    guard (event.execTarget != nil) == (event.op == .exec) else { return "execTarget \(event.execTarget != nil) for \(event.op)" }
    for id in [event.identity] + (event.execTarget.map { [$0.identity] } ?? []) {
        if id.signingID == "" { return "empty signing id" }
        if id.teamID == "" { return "empty team id" }
        if let cdhash = id.cdhash, cdhash != cdhash.lowercased() || cdhash.isEmpty { return "cdhash \(cdhash)" }
    }
    return nil
}

@Test func decoderNeverTraps() throws {
    var corpus: [Data] = []
    for version in try eslogFixtureVersions() {
        for name in try eslogFixtureNames(version: version) { corpus.append(try eslogFixture(name, version: version)) }
    }
    corpus.append(try editedJSON(try eslogFixture("create_existing_file.json")) {
        setJSON(&$0, ["event", "create", "destination_type"], to: 1)
        setJSON(
            &$0, ["event", "create", "destination"],
            to: ["new_path": ["dir": ["path": "/tmp", "path_truncated": false], "filename": "f"]])
    })
    let objects = try corpus.map(jsonObject)
    #expect(corpus.count >= 9)

    var rng = SeededGenerator(seed: seed)
    var failures = 0
    var tally: [String: Int] = [:]

    for iteration in 0..<iterations where failures < 5 {
        let bytes: [UInt8]
        if iteration % randomBufferEvery == 0 {
            bytes = randomBytes(rng.int(0..<3_000), using: &rng)
        } else if iteration % structuralEvery == 0 {
            let index = rng.int(0..<objects.count)
            bytes = Array((try? jsonBytes(mutateStructure(objects[index], using: &rng))) ?? Data())
        } else {
            bytes = mutateBytes(Array(rng.pick(corpus)), using: &rng)
        }

        let result = ESLoggerDecoder.decode(Data(bytes))
        var problem: String?
        switch result {
        case .event(let event):
            tally["event", default: 0] += 1
            problem = violation(of: event)
        case .ignored: tally["ignored", default: 0] += 1
        case .failed: tally["failed", default: 0] += 1
        }

        if problem == nil, iteration % 7 == 0 {
            let lead = rng.int(1..<6)
            let big = Data(randomBytes(lead, using: &rng) + bytes + randomBytes(rng.int(0..<6), using: &rng))
            let sliced = ESLoggerDecoder.decode(big[lead..<(lead + bytes.count)])
            if sliced != result { problem = "slice at \(lead) decoded as \(sliced), the copy as \(result)" }
        }
        if let problem {
            failures += 1
            Issue.record(
                "iteration \(iteration), seed \(String(seed, radix: 16)): \(problem), result \(result), input \(String(decoding: bytes, as: UTF8.self))")
        }
    }

    #expect(failures == 0)
    for kind in ["event", "ignored", "failed"] {
        #expect(tally[kind, default: 0] > 100, "the fuzz run barely reached \(kind): \(tally)")
    }
}

@Test func everyStrictPrefixOfAFixtureLineIsNotAnEvent() throws {
    for name in try eslogFixtureNames() {
        var line = try eslogFixture(name)
        while line.last == 0x0A { line.removeLast() }
        for length in stride(from: 0, to: line.count, by: 7) {
            let result = ESLoggerDecoder.decode(line.prefix(length))
            #expect(result == .failed, "\(name) cut at \(length) of \(line.count)")
        }
    }
}
