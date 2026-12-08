import Foundation
import PolicyEngine
import PolicyModel
import Testing

// `hostnameMatters` tells the extension whether to peek for an SNI: true only when the flow's host is unknown and a
// hostname could still change the decision. Every false case below is paired with a true case, so a constant fails.

private let inNet = "93.184.216.34"
private let net = "93.184.216.0/24"

private func single(_ rules: String..., name: String = "P", n: Int = 1, enabled: Bool = true) throws -> [Policy] {
    [try makePolicy(n: n, name: name, enabled: enabled, rules: rules)]
}

private func decide(
    _ policies: [Policy], host: String? = nil, ip address: String = inNet, port: Int = 443,
    transport: FlowTransport = .tcp, direction: FlowDirection = .outbound,
    process: ProcessIdentity = Who.chrome, app: ProcessIdentity? = nil
) throws -> NetworkDecision {
    evaluate(
        policies, process: process, app: app,
        flow: try flow(host: host, ip: address, port: port, transport: transport, direction: direction))
}

private let askSettings = PolicyJSON.ask(timeout: 10, default: "block")

// MARK: - Host patterns make the hostname matter

@Test func hostRuleMakesHostnameMatter() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    let d = try decide(policies)
    #expect(d.hostnameMatters)
    #expect(d.verdict == .allow)
}

@Test func hostRuleOnTheAppIdentityMakesHostnameMatter() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    #expect(try decide(policies, process: Who.chromeHelper, app: Who.chrome).hostnameMatters)
    #expect(try !decide(policies, process: Who.chromeHelper, app: Who.curl).hostnameMatters)
}

@Test func wildcardHostPatternMakesHostnameMatter() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*.example.com"]))
    #expect(try decide(policies).hostnameMatters)
}

@Test func exceptHostMakesHostnameMatter() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["*.slack.com"]), action: "ask", ask: askSettings))
    let d = try decide(policies)
    #expect(d.hostnameMatters)
    #expect(d.verdict == .ask(ref(1, "P", "r1"), AskSettings(timeoutSeconds: 10, defaultAnswer: .block)))
}

@Test func starOnlyDoesNotMatter() throws {
    let star = try single(PolicyJSON.rule(id: "r1", hosts: ["*"]))
    let d = try decide(star)
    #expect(!d.hostnameMatters)
    #expect(d.verdict == .block(ref(1, "P", "r1")))

    let named = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    #expect(try decide(named).hostnameMatters)
}

@Test func cidrOnlyRuleDoesNotMatter() throws {
    let cidrOnly = try single(PolicyJSON.rule(id: "r1", cidrs: [net], action: "ask", ask: askSettings))
    #expect(try !decide(cidrOnly).hostnameMatters)
    #expect(try !decide(cidrOnly, ip: "1.1.1.1").hostnameMatters)

    let withHost = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], cidrs: [net], action: "ask", ask: askSettings))
    #expect(try decide(withHost, ip: "1.1.1.1").hostnameMatters)
}

@Test func noPoliciesNeverMatters() throws {
    let d = try decide([])
    #expect(d.verdict == .allow)
    #expect(!d.hostnameMatters)
}

@Test func disabledPolicyDoesNotMatter() throws {
    let rule = PolicyJSON.rule(id: "r1", hosts: ["example.com"])
    #expect(try decide(try single(rule)).hostnameMatters)
    #expect(try !decide(try single(rule, enabled: false)).hostnameMatters)
}

// MARK: - A block the hostname cannot lift decides at connect

@Test func blockWithoutHostExceptIsDecidedAtConnect() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", cidrs: [net]),
        PolicyJSON.rule(id: "r2", hosts: ["other.example"], action: "ask", ask: askSettings))
    let d = try decide(policies)
    #expect(d.verdict == .block(ref(1, "P", "r1")))
    #expect(!d.hostnameMatters)

    // Same rules, flow outside the CIDR: the block no longer matches, so the host rule can still decide.
    let outside = try decide(policies, ip: "1.1.1.1")
    #expect(outside.verdict == .allow)
    #expect(outside.hostnameMatters)
}

@Test func secondBlockWithoutHostExceptStillDecidesAtConnect() throws {
    // "A" sorts first and wins the tie-break, but its host except can lift it; "B"'s block cannot be lifted.
    let policies = [
        try makePolicy(n: 1, name: "A", rules: [
            PolicyJSON.rule(id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["ok.example"]))
        ]),
        try makePolicy(n: 2, name: "B", rules: [PolicyJSON.rule(id: "r1", cidrs: [net])]),
    ]
    let d = try decide(policies)
    #expect(d.verdict == .block(ref(1, "A", "r1")))
    #expect(!d.hostnameMatters)

    let onlyA = try decide([policies[0]])
    #expect(onlyA.hostnameMatters)
}

@Test func blockWithHostExceptStillMatters() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["ok.example"])))
    let d = try decide(policies)
    #expect(d.verdict == .block(ref(1, "P", "r1")))
    #expect(d.hostnameMatters)
}

@Test func blockWithOnlyCIDRExceptIsDecidedAtConnect() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", hosts: ["*"], except: PolicyJSON.except(cidrs: ["10.0.0.0/8"])),
        PolicyJSON.rule(id: "r2", hosts: ["other.example"], action: "ask", ask: askSettings))
    let d = try decide(policies)
    #expect(d.verdict == .block(ref(1, "P", "r1")))
    #expect(!d.hostnameMatters)
}

@Test func blockWithOnlyPortExceptIsDecidedAtConnect() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", cidrs: [net], except: PolicyJSON.except(ports: [80])),
        PolicyJSON.rule(id: "r2", hosts: ["other.example"], action: "ask", ask: askSettings))
    #expect(try !decide(policies).hostnameMatters)
}

@Test func cidrLiftedBlockDoesNotDecideAtConnect() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", cidrs: ["93.184.0.0/16"], except: PolicyJSON.except(cidrs: [net])),
        PolicyJSON.rule(id: "r2", hosts: ["other.example"], action: "ask", ask: askSettings))
    let lifted = try decide(policies, ip: inNet)
    #expect(lifted.verdict == .allow)
    #expect(lifted.hostnameMatters)

    let blocked = try decide(policies, ip: "93.184.215.14")
    #expect(blocked.verdict == .block(ref(1, "P", "r1")))
    #expect(!blocked.hostnameMatters)
}

@Test func auditBlockDoesNotDecideAtConnect() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", cidrs: [net], audit: true),
        PolicyJSON.rule(id: "r2", hosts: ["other.example"], action: "ask", ask: askSettings))
    let d = try decide(policies)
    #expect(d.verdict == .allow)
    #expect(d.auditHits == [ref(1, "P", "r1")])
    #expect(d.hostnameMatters)

    let enforcing = try single(
        PolicyJSON.rule(id: "r1", cidrs: [net]),
        PolicyJSON.rule(id: "r2", hosts: ["other.example"], action: "ask", ask: askSettings))
    #expect(try !decide(enforcing).hostnameMatters)
}

@Test func askRuleWithoutHostExceptDoesNotDecideAtConnect() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", cidrs: [net], action: "ask", ask: askSettings),
        PolicyJSON.rule(id: "r2", hosts: ["other.example"]))
    let d = try decide(policies)
    #expect(d.verdict == .ask(ref(1, "P", "r1"), AskSettings(timeoutSeconds: 10, defaultAnswer: .block)))
    #expect(d.hostnameMatters)
}

@Test func blockOfAnotherTargetDoesNotDecideAtConnect() throws {
    let policies = [
        try makePolicy(n: 1, name: "Curl", acknowledgePlatform: true, matches: [PolicyJSON.curlMatch], rules: [PolicyJSON.rule(id: "r1", cidrs: [net])]),
        try makePolicy(n: 2, name: "Chrome", rules: [PolicyJSON.rule(id: "r1", hosts: ["other.example"])]),
    ]
    #expect(try decide(policies, process: Who.chrome).hostnameMatters)
    #expect(try !decide(policies, process: Who.curl).hostnameMatters)
}

@Test func blockOnAnotherPortDoesNotDecideAtConnect() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", cidrs: [net], ports: [80]),
        PolicyJSON.rule(id: "r2", hosts: ["other.example"], action: "ask", ask: askSettings))
    #expect(try decide(policies, port: 443).hostnameMatters)
    #expect(try !decide(policies, port: 80).hostnameMatters)
}

// MARK: - Flows a hostname cannot change

@Test func knownHostnameNeverMatters() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    #expect(try decide(policies, host: nil).hostnameMatters)
    let d = try decide(policies, host: "example.com")
    #expect(!d.hostnameMatters)
    #expect(d.verdict == .block(ref(1, "P", "r1")))
    #expect(try !decide(policies, host: "unrelated.net").hostnameMatters)
}

@Test func emptyHostnameCountsAsUnknown() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    let d = try decide(policies, host: "")
    #expect(d.hostnameMatters)
    #expect(d.verdict == .allow)
}

@Test func udpNeverMatters() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    #expect(try decide(policies, transport: .tcp).hostnameMatters)
    #expect(try !decide(policies, transport: .udp).hostnameMatters)
}

@Test func udpNeverMattersEvenForAnyTransportRule() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], proto: "any"))
    #expect(try decide(policies, transport: .tcp).hostnameMatters)
    #expect(try !decide(policies, transport: .udp).hostnameMatters)
}

@Test func inboundNeverMatters() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], direction: "any"))
    #expect(try decide(policies, direction: .outbound).hostnameMatters)
    #expect(try !decide(policies, direction: .inbound).hostnameMatters)
}

@Test func otherTargetDoesNotMatter() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    #expect(try decide(policies, process: Who.chrome).hostnameMatters)
    #expect(try !decide(policies, process: Who.curl).hostnameMatters)
}

@Test func ruleTransportAndDirectionMustMatchTheFlow() throws {
    let udpOnly = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], proto: "udp"))
    #expect(try !decide(udpOnly, transport: .tcp).hostnameMatters)
    let inboundOnly = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], direction: "inbound"))
    #expect(try !decide(inboundOnly).hostnameMatters)
    let tcpOutbound = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], proto: "tcp", direction: "outbound"))
    #expect(try decide(tcpOutbound).hostnameMatters)
}

@Test func portMismatchDoesNotMatter() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], ports: [80]))
    #expect(try !decide(policies, port: 443).hostnameMatters)
    #expect(try decide(policies, port: 80).hostnameMatters)
}

@Test func exceptPortMismatchLeavesTheExceptHostsIrrelevant() throws {
    // The except only applies on port 80; on 443 the rule is "*" and nothing the hostname says changes that.
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["ok.example"], ports: [80]),
        action: "ask", ask: askSettings))
    #expect(try !decide(policies, port: 443).hostnameMatters)
    #expect(try decide(policies, port: 80).hostnameMatters)
}

@Test func port53NeverMatters() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    #expect(try decide(policies, port: 443).hostnameMatters)
    #expect(try !decide(policies, port: 53).hostnameMatters)
}

@Test func port53NeverMattersWhenOnlyExceptHostsExist() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["ok.example"])))
    #expect(try decide(policies, port: 443).hostnameMatters)
    let d = try decide(policies, port: 53)
    #expect(!d.hostnameMatters)
    #expect(d.verdict == .block(ref(1, "P", "r1")))
}

// MARK: - Audit

@Test func auditHostRuleMatters() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], audit: true))
    let d = try decide(policies)
    #expect(d.hostnameMatters)
    #expect(d.verdict == .allow)
    #expect(d.auditHits.isEmpty)
}

@Test func auditHitsStayRuleRefs() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], audit: true))
    let d = try decide(policies, host: "example.com")
    #expect(d.auditHits == [ref(1, "P", "r1")])
    #expect(!d.hostnameMatters)
}
