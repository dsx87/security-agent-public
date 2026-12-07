import Foundation
import Testing
import FilterCore

// Seeded mutational fuzz (libFuzzer is not in Xcode's toolchain). A trap in `parse` kills the run; the checks below catch
// invented names and `.needMore` totals that would make the adapter peek forever.

private let seed: UInt64 = 0x5EED_0C11_E270_0001
private let iterations = 200_000
private let randomBufferEvery = 100  // 2 000 of the 200 000 iterations
private let interestingBytes: [UInt8] = [0x00, 0x01, 0x03, 0x0B, 0x16, 0x40, 0x7F, 0x80, 0xFF]

private func lowercasedASCII(_ bytes: [UInt8]) -> Data {
    Data(bytes.map { (0x41...0x5A).contains($0) ? $0 + 0x20 : $0 })
}

private func isNameByte(_ scalar: Unicode.Scalar) -> Bool {
    (0x61...0x7A).contains(scalar.value) || (0x30...0x39).contains(scalar.value) || scalar == "-" || scalar == "."
}

private func randomBytes(_ count: Int, using rng: inout SeededGenerator) -> [UInt8] {
    var bytes: [UInt8] = []
    bytes.reserveCapacity(count + 8)
    while bytes.count < count {
        var word = rng.next()
        for _ in 0..<8 {
            bytes.append(UInt8(truncatingIfNeeded: word))
            word >>= 8
        }
    }
    return Array(bytes.prefix(count))
}

private func mutate(_ original: [UInt8], using rng: inout SeededGenerator) -> [UInt8] {
    var bytes = original
    for _ in 0..<Int.random(in: 1...8, using: &rng) where !bytes.isEmpty {
        let nearHeader = rng.chance(30)
        let position = Int.random(in: 0..<(nearHeader ? min(bytes.count, 64) : bytes.count), using: &rng)
        let value = rng.chance(40) ? rng.pick(interestingBytes) : UInt8.random(in: 0...255, using: &rng)
        switch Int.random(in: 0..<4, using: &rng) {
        case 0: bytes[position] = value
        case 1: bytes.insert(value, at: position)
        case 2: bytes.remove(at: position)
        default: bytes.removeSubrange(Int.random(in: position...bytes.count, using: &rng)..<bytes.count)
        }
    }
    return bytes
}

/// Half the random buffers get a plausible record header so the parser is driven past its first check.
private func randomBuffer(using rng: inout SeededGenerator) -> [UInt8] {
    let count = Int.random(in: 0...17_000, using: &rng)
    var bytes = randomBytes(count, using: &rng)
    if count >= 9, rng.chance(50) {
        let payload = Int.random(in: 0...min(count - 5, 16_384), using: &rng)
        bytes.replaceSubrange(0..<5, with: [0x16, 0x03, 0x01] + be16(payload))
        bytes[5] = 0x01
        if rng.chance(70) { bytes.replaceSubrange(6..<9, with: be24(max(0, payload - 4))) }
    }
    return bytes
}

private func violation(of result: ClientHelloResult, for bytes: [UInt8]) -> String? {
    switch result {
    case .serverName(let name):
        guard (1...253).contains(name.utf8.count) else { return "name length \(name.utf8.count)" }
        guard name.unicodeScalars.allSatisfy(isNameByte) else { return "name has characters outside [a-z0-9-.]: \(name)" }
        guard lowercasedASCII(bytes).range(of: Data(name.utf8)) != nil else { return "name \(name) is not in the input" }
        return nil
    case .needMore(let total):
        guard bytes.count < total, total >= 5, total <= 16_389 else { return "needMore(total: \(total)) for \(bytes.count) bytes" }
        return nil
    case .noServerName, .notClientHello:
        return nil
    }
}

@Test func fuzzNeverTrapsAndNeverInventsNames() throws {
    var corpus = try HelloCapture.allCases.map { Array(try $0.data) }
    corpus.append(Array(buildHello(HelloSpec(extensions: [sniExtension("Example.COM"), paddingExtension(dataCount: 8)]))))
    corpus.append(Array(buildHello(HelloSpec(extensions: [groupsExtension, sniExtension("a-b.example.org")]))))

    var rng = SeededGenerator(seed: seed)
    var failures = 0
    var tally: [String: Int] = [:]

    for iteration in 0..<iterations where failures < 5 {
        let bytes = iteration % randomBufferEvery == 0
            ? randomBuffer(using: &rng) : mutate(rng.pick(corpus), using: &rng)
        let result = TLSClientHello.parse(Data(bytes))
        switch result {
        case .serverName: tally["serverName", default: 0] += 1
        case .needMore: tally["needMore", default: 0] += 1
        case .noServerName: tally["noServerName", default: 0] += 1
        case .notClientHello: tally["notClientHello", default: 0] += 1
        }

        var problem = violation(of: result, for: bytes)
        if problem == nil, iteration % 7 == 0 {
            let lead = Int.random(in: 1...5, using: &rng)
            let tail = Int.random(in: 0...5, using: &rng)
            let big = Data(randomBytes(lead, using: &rng) + bytes + randomBytes(tail, using: &rng))
            let slice = big[lead..<(lead + bytes.count)]
            let sliceResult = TLSClientHello.parse(slice)
            if sliceResult != result { problem = "slice at \(lead) parsed as \(sliceResult), the copy as \(result)" }
        }
        if let problem {
            failures += 1
            Issue.record(
                "iteration \(iteration), seed \(String(seed, radix: 16)): \(problem), result \(result), bytes \(bytes.count): \(hex(Data(bytes)))")
        }
    }

    #expect(failures == 0)
    for kind in ["serverName", "needMore", "noServerName", "notClientHello"] {
        #expect(tally[kind, default: 0] > 100, "the fuzz run barely reached \(kind): \(tally)")
    }
}
