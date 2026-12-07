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

// MARK: - hostnameMatters

private enum HostnamePools {
    static let probes = ["example.com", "a.example.com", "ok.example", "x.slack.com", "slack.com", "A.Example.COM", "other.org"]
}

private func randomLabelHostname(using rng: inout SeededGenerator) -> String {
    let letters = Array("abcdefghijklmnopqrstuvwxyz0123456789")
    let labels = (0..<Int.random(in: 1...3, using: &rng)).map { _ in
        String((0..<Int.random(in: 1...8, using: &rng)).map { _ in rng.pick(letters) })
    }
    return (labels + [rng.pick(["com", "org", "example"])]).joined(separator: ".")
}

private func kind(_ v: NetworkVerdict) -> String {
    switch v {
    case .allow: "allow"
    case .block: "block"
    case .ask: "ask"
    }
}

@Test func hostnameMattersFalseMeansNoHostnameChangesVerdict() throws {
    let seed: UInt64 = 0x4057
    var rng = SeededGenerator(seed: seed)
    var decidedWithoutHost = 0
    var decidedNonTrivially = 0
    var matterCases = 0
    var hostnameChangedVerdict = 0
    for i in 0..<iterations {
        let specs = randomPolicySpecs(using: &rng)
        let policies = try specs.map { try $0.render() }
        let origin = rng.pick(Pools.origins)
        let set = CompiledPolicySet(policies: policies)
        // Only outbound TCP can be peeked, so only there does `false` promise that no hostname could matter. A UDP or
        // inbound flow with an unknown host legitimately differs from the same flow with a known one.
        let base = FlowFacts(
            hostname: rng.pick([nil, ""]), ip: try ip(rng.pick(Pools.addresses)), port: rng.pick(Pools.ports),
            transport: .tcp, direction: .outbound)
        let baseline = set.evaluate(origin: origin, flow: base)
        let probes = HostnamePools.probes + [randomLabelHostname(using: &rng), randomLabelHostname(using: &rng)]
        let context = "seed \(seed) iteration \(i): \(describe(base)) specs \(specs.map(\.name))"

        var changed = false
        for host in probes {
            var known = base
            known.hostname = host
            let withHost = set.evaluate(origin: origin, flow: known)
            if baseline.hostnameMatters {
                if kind(withHost.verdict) != kind(baseline.verdict)
                    || (baseline.verdict != withHost.verdict && kind(baseline.verdict) == "ask") {
                    changed = true
                }
                continue
            }
            #expect(
                kind(withHost.verdict) == kind(baseline.verdict),
                "\(context): hostname \(host) changed \(baseline.verdict) to \(withHost.verdict)")
            if case .ask = baseline.verdict {
                #expect(
                    withHost.verdict == baseline.verdict,
                    "\(context): hostname \(host) changed the ask rule or settings: \(baseline.verdict) to \(withHost.verdict)")
            }
        }
        if baseline.hostnameMatters {
            matterCases += 1
            if changed { hostnameChangedVerdict += 1 }
        } else {
            decidedWithoutHost += 1
            if baseline.verdict != .allow { decidedNonTrivially += 1 }
        }
    }
    #expect(decidedNonTrivially > 0, "seed \(seed): no block or ask among hostnameMatters == false cases, so the property was never exercised")
    #expect(decidedWithoutHost > 0, "seed \(seed): hostnameMatters was always true")
    #expect(matterCases > 0, "seed \(seed): hostnameMatters was never true")
    #expect(hostnameChangedVerdict > 0, "seed \(seed): no hostname ever changed a verdict, so the generator cannot show a bypass")
}
