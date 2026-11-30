import Foundation
import PolicyEngine
import PolicyModel
import Testing

// PolicyModel validates policy text and PolicyEngine parses it again. These tests fail when the two disagree
// about which CIDRs and host patterns are valid.

private func accepted(cidr: String) -> Bool {
    let data = PolicyJSON.policy(n: 1, name: "P", rules: [PolicyJSON.rule(id: "r1", cidrs: [cidr])])
    return (try? PolicyCodec.decode(data)) != nil
}

private func accepted(host: String) -> Bool {
    let data = PolicyJSON.policy(n: 1, name: "P", rules: [PolicyJSON.rule(id: "r1", hosts: [host])])
    return (try? PolicyCodec.decode(data)) != nil
}

private func mutated(_ base: String, using rng: inout SeededGenerator, noise: [Character]) -> String {
    var chars = Array(base)
    for _ in 0..<Int.random(in: 0...2, using: &rng) {
        switch Int.random(in: 0..<3, using: &rng) {
        case 0: chars.insert(rng.pick(noise), at: Int.random(in: 0...chars.count, using: &rng))
        case 1 where !chars.isEmpty: chars.remove(at: Int.random(in: 0..<chars.count, using: &rng))
        case 2 where !chars.isEmpty: chars[Int.random(in: 0..<chars.count, using: &rng)] = rng.pick(noise)
        default: break
        }
    }
    return String(chars)
}

private let cidrAddresses = [
    "10.0.0.0", "010.0.0.0", "1.1.1.1", "255.255.255.255", "0.0.0.0", "1", "10.0.0", "10.1", "0x7f.0.0.1",
    "256.0.0.1", "1.2.3.4.5", "1.2.3.", "\u{FF11}\u{FF10}.0.0.1", "1.2.3.\u{0664}", "::1", "::", "2001:db8::",
    "fe80::1%en0", "fe80::1%", "::ffff:10.1.2.3", "::ffff:0a01:0203", "::1\u{0}x", "10.0.0.0\u{0}", "::g", "1::2::3",
    "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:9", "::1.2.3.4", "", " 10.0.0.0", "10.0.0.0 ", "-1.0.0.1", "+1.0.0.1",
]
private let cidrPrefixes = [
    "0", "1", "8", "32", "33", "64", "96", "104", "128", "129", "255", "-1", "+8", "", "08", "008", "0008",
    " 8", "8 ", "\u{FF18}", "abc", "8/8", "\u{0}", "1e1",
]
private let cidrNoise: [Character] = ["/", ":", ".", "%", "0", "1", "f", "g", "x", " ", "-", "\u{0}", "\u{FF11}", "\n"]

@Test func cidrAcceptanceAgreesBetweenValidationAndEngine() {
    let seed: UInt64 = 0xC1D4
    var rng = SeededGenerator(seed: seed)
    var corpus: [String] = ["", "/", "/8", "10.0.0.0/", "garbage", "10.0.0.0/8", "::1/128", "fe80::1%en0/64", "::1\u{0}x"]
    for address in cidrAddresses { corpus += [address, address + "/8", address + "/24", address + "/64", address + "/128"] }
    for _ in 0..<400 {
        let address = rng.pick(cidrAddresses)
        let base = rng.chance(25) ? address : address + "/" + rng.pick(cidrPrefixes)
        corpus.append(rng.chance(50) ? base : mutated(base, using: &rng, noise: cidrNoise))
    }
    var acceptedCount = 0, rejectedCount = 0
    for text in corpus {
        let model = accepted(cidr: text), engine = CIDR(text) != nil
        #expect(model == engine, "seed \(seed): CIDR \(text.debugDescription): PolicyCodec accepts=\(model), CIDR(_:) accepts=\(engine)")
        if model { acceptedCount += 1 } else { rejectedCount += 1 }
    }
    #expect(acceptedCount > 20 && rejectedCount > 20, "corpus is lopsided: \(acceptedCount) accepted, \(rejectedCount) rejected")
}

private let hostPieces = [
    "example", "com", "a", "A-b", "-", "a-", "xn--bcher-kva", "123", "*", "**", "a*", "_x", "x_y", "ex ample", "ex\u{0}ample",
    "\u{FF45}xample", "b\u{00FC}cher", "\u{0}", "", "a\u{0301}", "\t", "ex%41mple", "ex/ample", "ex:ample",
]
private let hostNoise: [Character] = [".", "*", "-", "_", " ", "\u{0}", "\u{00FC}", "a", "Z", "0", "/", ":", "\u{FF41}"]

@Test func hostPatternAcceptanceAgreesBetweenValidationAndEngine() {
    let seed: UInt64 = 0x4057
    var rng = SeededGenerator(seed: seed)
    var corpus = [
        "*", "*.", "*.*", "**", "", ".", "..", ".a", "a.", "a..b", "*.a", "*.a.com", "*..a", "*a.com", "a.*.com",
        "example.com", "Example.COM", "example.com.", "*.example.com.",
        String(repeating: "a", count: 253), String(repeating: "a", count: 254), "*." + String(repeating: "a", count: 251),
        "*." + String(repeating: "a", count: 252), String(repeating: "a.", count: 126) + "a", String(repeating: "a", count: 64) + ".com",
    ]
    for _ in 0..<400 {
        var pieces = (0..<Int.random(in: 1...4, using: &rng)).map { _ in rng.pick(hostPieces) }
        if rng.chance(25) { pieces.insert("*", at: 0) }
        let base = pieces.joined(separator: rng.pick([".", ".", ".", "-"]))
        corpus.append(rng.chance(60) ? base : mutated(base, using: &rng, noise: hostNoise))
    }
    var acceptedCount = 0, rejectedCount = 0
    for text in corpus {
        let model = accepted(host: text), engine = HostPattern(text) != nil
        #expect(model == engine, "seed \(seed): host pattern \(text.debugDescription): PolicyCodec accepts=\(model), HostPattern(_:) accepts=\(engine)")
        if model { acceptedCount += 1 } else { rejectedCount += 1 }
    }
    #expect(acceptedCount > 20 && rejectedCount > 20, "corpus is lopsided: \(acceptedCount) accepted, \(rejectedCount) rejected")
}
