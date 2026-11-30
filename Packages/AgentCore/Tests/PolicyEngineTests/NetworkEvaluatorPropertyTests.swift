import Foundation
import PolicyEngine
import PolicyModel
import Testing

private let iterations = 300

private enum Pools {
    static let origins: [FlowOrigin] = [
        FlowOrigin(process: Who.chrome, app: nil),
        FlowOrigin(process: Who.chromeHelper, app: Who.chrome),
        FlowOrigin(process: Who.curl, app: nil),
        FlowOrigin(process: Who.unknown, app: nil),
        FlowOrigin(process: Who.identity(path: "/opt/tool"), app: nil),
        FlowOrigin(process: Who.identity(cdhash: "0123456789abcdef0123456789abcdef01234567", path: "/opt/tool"), app: Who.chrome),
    ]
    // Includes names and ports an attacker or a buggy source could produce.
    static let hostnames: [String?] = [
        nil, "", "example.com", "A.Example.COM", "a.b.example.com", "api.slack.com", "other.org", "slack.com",
        String(repeating: "a", count: 300) + ".com",
    ]
    static let addresses = ["10.1.2.3", "10.200.0.1", "1.1.1.1", "8.8.8.8", "0.0.0.0", "255.255.255.255", "2001:db8::1", "::1", "::"]
    static let ports = [-1, 0, 1, 22, 53, 80, 443, 8080, 65535, 65536]
}

private func randomFlow(using rng: inout SeededGenerator) throws -> FlowFacts {
    FlowFacts(
        hostname: rng.pick(Pools.hostnames), ip: try ip(rng.pick(Pools.addresses)), port: rng.pick(Pools.ports),
        transport: rng.pick([FlowTransport.tcp, .udp]), direction: rng.pick([.outbound, .inbound]))
}

private func describe(_ f: FlowFacts) -> String {
    "host=\(f.hostname.debugDescription) ip=\(f.ip) port=\(f.port) \(f.transport) \(f.direction)"
}

private func isStrictlyAscending(_ hits: [RuleRef]) -> Bool {
    zip(hits, hits.dropFirst()).allSatisfy { ($0.policyName, $0.ruleID) < ($1.policyName, $1.ruleID) }
}

@Test func auditOnlyPolicySetsAlwaysAllow() throws {
    let seed: UInt64 = 0xA0D17
    var rng = SeededGenerator(seed: seed)
    var totalHits = 0
    for i in 0..<iterations {
        let specs = randomPolicySpecs(using: &rng)
        let policies = try specs.map { try $0.render(forceAudit: true) }
        let origin = rng.pick(Pools.origins)
        let f = try randomFlow(using: &rng)
        let d = CompiledPolicySet(policies: policies).evaluate(origin: origin, flow: f)
        let context = "seed \(seed) iteration \(i): \(describe(f)) origin \(origin.process.path.debugDescription); specs \(specs.map(\.name))"
        #expect(d.verdict == .allow, "\(context): got \(d.verdict)")
        #expect(isStrictlyAscending(d.auditHits), "\(context): auditHits not sorted and unique: \(d.auditHits)")
        totalHits += d.auditHits.count
    }
    #expect(totalHits > 0, "seed \(seed): no audit hit in \(iterations) iterations, so the property was never exercised")
}

@Test func enforcingSetsReportTheirWinnerAsAnAuditHitWhenConvertedToAudit() throws {
    let seed: UInt64 = 0xE4F0
    var rng = SeededGenerator(seed: seed)
    var enforced = 0
    for i in 0..<iterations {
        let specs = randomPolicySpecs(using: &rng)
        let origin = rng.pick(Pools.origins)
        let f = try randomFlow(using: &rng)
        let enforcing = CompiledPolicySet(policies: try specs.map { try $0.render(forceAudit: false) })
            .evaluate(origin: origin, flow: f)
        let auditing = CompiledPolicySet(policies: try specs.map { try $0.render(forceAudit: true) })
            .evaluate(origin: origin, flow: f)
        let context = "seed \(seed) iteration \(i): \(describe(f)) specs \(specs.map(\.name))"

        #expect(enforcing.auditHits.isEmpty, "\(context): enforcing set recorded audit hits \(enforcing.auditHits)")
        #expect(auditing.verdict == .allow, "\(context): audit set returned \(auditing.verdict)")
        switch enforcing.verdict {
        case .allow:
            #expect(auditing.auditHits.isEmpty, "\(context): enforcing allowed but audit set hit \(auditing.auditHits)")
        case .block(let winner), .ask(let winner, _):
            enforced += 1
            #expect(auditing.auditHits.contains(winner), "\(context): winner \(winner) missing from \(auditing.auditHits)")
        }
    }
    #expect(enforced > 0, "seed \(seed): no enforcing verdict in \(iterations) iterations, so the property was never exercised")
}

@Test func decisionDoesNotDependOnPolicyOrder() throws {
    let seed: UInt64 = 0x0DE2
    var rng = SeededGenerator(seed: seed)
    var nonTrivial = 0
    for i in 0..<iterations {
        let specs = randomPolicySpecs(using: &rng)
        let policies = try specs.map { try $0.render() }
        let origin = rng.pick(Pools.origins)
        let f = try randomFlow(using: &rng)
        let expected = CompiledPolicySet(policies: policies).evaluate(origin: origin, flow: f)
        let shuffled = CompiledPolicySet(policies: policies.shuffled(using: &rng)).evaluate(origin: origin, flow: f)
        #expect(
            shuffled == expected,
            "seed \(seed) iteration \(i): \(describe(f)) specs \(specs.map(\.name)): \(shuffled) != \(expected)")
        if expected.verdict != .allow || !expected.auditHits.isEmpty { nonTrivial += 1 }
    }
    #expect(nonTrivial > 0, "seed \(seed): every decision was an empty allow, so the property was never exercised")
}
