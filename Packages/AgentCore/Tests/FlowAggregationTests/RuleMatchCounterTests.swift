import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing

private let counterTeam = "TEAM123456"

private let counterApp = ProcessIdentity(
    signingID: "com.foo.app", teamID: counterTeam, cdhash: nil, isPlatform: false,
    path: "/Applications/Foo.app/Contents/MacOS/Foo", uid: 501)
private let counterHelper = ProcessIdentity(
    signingID: "com.foo.helper", teamID: counterTeam, cdhash: nil, isPlatform: false,
    path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper", uid: 501)
private let counterOtherApp = ProcessIdentity(
    signingID: "com.bar.app", teamID: counterTeam, cdhash: nil, isPlatform: false,
    path: "/Applications/Bar.app/Contents/MacOS/Bar", uid: 501)

private let fooTarget = Target(match: [.signed(signingID: "com.foo.app", teamID: counterTeam)])

private func row(
    _ endpoint: String, port: Int = 443, transport: FlowTransport = .tcp, direction: FlowDirection = .outbound,
    process: ProcessIdentity = counterApp, app: ProcessIdentity? = nil,
    allowed: UInt64 = 0, blocked: UInt64 = 0, wouldBlock: UInt64 = 0
) -> FlowDelta {
    FlowDelta(
        key: FlowKey(
            origin: FlowOrigin(process: process, app: app), endpoint: endpoint, port: port, transport: transport,
            direction: direction),
        // Bytes are large on purpose: only the three flow counters may contribute.
        stats: stats(out: 1_000_000, in: 1_000_000, allowed: allowed, blocked: blocked, wouldBlock: wouldBlock))
}

private func hostRule(
    _ hosts: [String], cidrs: [String] = [], ports: [Int] = [], transport: TransportProtocol = .any,
    direction: TrafficDirection = .outbound, action: NetworkAction = .block
) -> NetworkRule {
    NetworkRule(
        id: "r", dest: Destination(hosts: hosts, cidrs: cidrs, ports: ports, transport: transport), direction: direction,
        action: action, ask: action == .ask ? AskSettings(timeoutSeconds: 30, defaultAnswer: .block) : nil, audit: true)
}

private func cidrRule(_ cidrs: [String]) -> NetworkRule { hostRule([], cidrs: cidrs) }

private func count(_ rule: NetworkRule, target: Target = fooTarget, _ rows: [FlowDelta]) -> UInt64 {
    RuleMatchCounter.count(rule: rule, target: target, rows: rows)
}

@Test func hostRuleCountsHostRows() {
    let rows = [
        row("api.example.com", allowed: 2, blocked: 3, wouldBlock: 4),
        row("api.example.com", port: 80, allowed: 10),
        row("other.example.com", allowed: 100),
        row("example.com", allowed: 1000),
    ]
    #expect(count(hostRule(["api.example.com"]), rows) == 19)
}

@Test func hostRuleMatchesCaseInsensitively() {
    #expect(count(hostRule(["api.example.com"]), [row("API.Example.COM", allowed: 5)]) == 5)
}

@Test func emptyAndZeroFlowRowsCountZero() {
    #expect(count(hostRule(["api.example.com"]), []) == 0)
    #expect(count(hostRule(["api.example.com"]), [row("api.example.com")]) == 0)
}

@Test func wildcardCountsSubdomains() {
    let rule = hostRule(["example.com", "*.example.com"])
    let rows = [
        row("example.com", allowed: 1),
        row("a.example.com", allowed: 10),
        row("a.b.example.com", allowed: 100),
        row("notexample.com", allowed: 1000),
        row("example.com.evil.test", allowed: 10_000),
    ]
    #expect(count(rule, rows) == 111)
}

@Test func wildcardAloneDoesNotCountApex() {
    #expect(count(hostRule(["*.example.com"]), [row("example.com", allowed: 1), row("a.example.com", allowed: 2)]) == 2)
}

@Test func cidrCountsIPRows() {
    let rows = [
        row("10.1.2.3", allowed: 1),
        row("10.1.2.200", blocked: 10),
        row("10.1.3.1", allowed: 100),
        row("2001:db8::1", allowed: 1000),
    ]
    #expect(count(cidrRule(["10.1.2.0/24"]), rows) == 11)
    #expect(count(cidrRule(["10.1.2.3/32"]), rows) == 1)
}

@Test func cidrCountsIPv6AndMappedRows() {
    let rows = [
        row("2001:db8::5", allowed: 1),
        row("2001:db8:0:1::1", allowed: 10),
        row("::ffff:10.1.2.3", allowed: 100),
        row("10.1.2.3", allowed: 1000),
    ]
    #expect(count(cidrRule(["2001:db8::/64"]), rows) == 1)
    #expect(count(cidrRule(["10.1.2.0/24"]), rows) == 1100)
}

@Test func cidrIgnoresHostRows() {
    // 0.0.0.0 is the evaluator's placeholder for rows without an IP; a catch-all or zero CIDR must not pick it up.
    let rows = [row("api.example.com", allowed: 7), row("10.1.2.example.com", allowed: 7)]
    #expect(count(cidrRule(["0.0.0.0/0"]), rows) == 0)
    #expect(count(cidrRule(["0.0.0.0/32"]), rows) == 0)
    #expect(count(cidrRule(["::/0"]), rows) == 0)
    #expect(count(cidrRule(["10.1.2.0/24"]), rows) == 0)
}

@Test func hostRuleIgnoresIPRows() {
    let rows = [row("10.1.2.3", allowed: 7), row("2001:db8::1", allowed: 7), row("::ffff:10.1.2.3", allowed: 7)]
    #expect(count(hostRule(["*"]), rows) == 0)
    #expect(count(hostRule(["10.1.2.3"]), rows) == 0)
    #expect(count(hostRule(["*.example.com"]), rows) == 0)
}

@Test func hostWildcardAllCountsEveryHostRow() {
    let rows = [row("a.example.com", allowed: 1), row("b.test", allowed: 2), row("10.0.0.1", allowed: 4)]
    #expect(count(hostRule(["*"]), rows) == 3)
}

@Test func ruleWithHostsAndCIDRsCountsEachRowByItsLabel() {
    let rule = hostRule(["api.example.com"], cidrs: ["10.1.2.0/24"])
    let rows = [
        row("api.example.com", allowed: 1),
        row("10.1.2.3", allowed: 10),
        row("other.example.com", allowed: 100),
        row("10.9.9.9", allowed: 1000),
    ]
    #expect(count(rule, rows) == 11)
}

@Test func hostRowsOnPort53DoNotMatchHostRules() {
    let rows = [
        row("api.example.com", port: 53, transport: .udp, allowed: 5),
        row("api.example.com", port: 53, transport: .tcp, allowed: 5),
        row("api.example.com", port: 443, allowed: 1),
    ]
    #expect(count(hostRule(["api.example.com"]), rows) == 1)
    #expect(count(hostRule(["example.com", "*.example.com"]), [row("api.example.com", port: 53, transport: .udp, allowed: 5)]) == 0)
}

@Test func ruleHonoursPortProtocolAndDirection() {
    let rows = [
        row("api.example.com", port: 443, transport: .tcp, allowed: 1),
        row("api.example.com", port: 8443, transport: .tcp, allowed: 10),
        row("api.example.com", port: 443, transport: .udp, allowed: 100),
        row("api.example.com", port: 443, transport: .tcp, direction: .inbound, allowed: 1000),
    ]
    #expect(count(hostRule(["api.example.com"], ports: [443]), rows) == 101)
    #expect(count(hostRule(["api.example.com"], ports: [443], transport: .tcp), rows) == 1)
    #expect(count(hostRule(["api.example.com"], ports: [443], transport: .tcp, direction: .any), rows) == 1001)
    #expect(count(hostRule(["api.example.com"], direction: .inbound), rows) == 1000)
    #expect(count(hostRule(["api.example.com"], direction: .any), rows) == 1111)
}

@Test func askAndAuditRulesCountAsBlocking() {
    let rows = [row("api.example.com", allowed: 3)]
    #expect(count(hostRule(["api.example.com"], action: .ask), rows) == 3)
    var audit = hostRule(["api.example.com"])
    audit.audit = true
    #expect(count(audit, rows) == 3)
}

@Test func otherAppNotCounted() {
    let rows = [
        row("api.example.com", process: counterOtherApp, allowed: 50),
        row("api.example.com", allowed: 1),
    ]
    #expect(count(hostRule(["api.example.com"]), rows) == 1)
    #expect(count(cidrRule(["10.1.2.0/24"]), [row("10.1.2.3", process: counterOtherApp, allowed: 50)]) == 0)
}

@Test func helperOfAppCounted() {
    let rows = [
        row("api.example.com", process: counterHelper, app: counterApp, allowed: 4),
        row("api.example.com", process: counterHelper, app: counterOtherApp, allowed: 50),
        row("api.example.com", process: counterHelper, app: nil, allowed: 500),
    ]
    #expect(count(hostRule(["api.example.com"]), rows) == 4)
}

@Test func existingPolicyWholeTargetCounted() {
    let multi = Target(match: [
        .signed(signingID: "com.foo.app", teamID: counterTeam),
        .path("/usr/local/bin/tool", cdhash: nil),
    ])
    let tool = ProcessIdentity(
        signingID: nil, teamID: nil, cdhash: nil, isPlatform: false, path: "/usr/local/bin/tool", uid: 501)
    let rows = [
        row("api.example.com", allowed: 1),
        row("api.example.com", process: tool, allowed: 10),
        row("api.example.com", process: counterOtherApp, allowed: 100),
        row("api.example.com", process: counterHelper, app: counterApp, allowed: 1000),
    ]
    #expect(count(hostRule(["api.example.com"]), target: multi, rows) == 1011)
    #expect(count(hostRule(["api.example.com"]), target: fooTarget, rows) == 1001)
    #expect(count(hostRule(["api.example.com"]), target: Target(match: []), rows) == 0)
}

@Test func foldedRowsIgnored() {
    let live = row("api.example.com", allowed: 1)
    let folded = [
        row("api.example.com", allowed: 50).key.folded,
        row("10.1.2.3", allowed: 50).key.folded,
    ].map { FlowDelta(key: $0, stats: stats(allowed: 50, blocked: 50, wouldBlock: 50)) }
    #expect(count(hostRule(["*"]), [live] + folded) == 1)
    #expect(count(hostRule(["(other)"]), folded) == 0)
    #expect(count(cidrRule(["0.0.0.0/0", "::/0"]), folded) == 0)
}

@Test func sumSaturates() {
    let rule = hostRule(["api.example.com"])
    #expect(count(rule, [row("api.example.com", allowed: .max, blocked: 5, wouldBlock: 5)]) == .max)
    #expect(count(rule, [row("api.example.com", allowed: .max), row("api.example.com", port: 80, allowed: .max)]) == .max)
    #expect(count(rule, [row("api.example.com", allowed: .max - 1, blocked: 1)]) == .max)
    #expect(count(rule, [row("api.example.com", allowed: .max - 2, blocked: 1, wouldBlock: 1)]) == .max)
    #expect(count(rule, [row("api.example.com", allowed: .max / 2 + 1), row("api.example.com", port: 80, blocked: .max / 2 + 1)]) == .max)
    #expect(count(rule, [row("api.example.com", allowed: .max), row("api.example.com", port: 80)]) == .max)
}

@Test func hostRuleWithCIDRExceptionDoesNotCountHostRows() {
    // Host rows carry no real IP, so an IP exception can't be evaluated for them; the rule must not count them.
    var rule = hostRule(["api.example.com"])
    rule.except = DestinationException(cidrs: ["10.0.0.0/8"])
    #expect(count(rule, [row("api.example.com", allowed: 5)]) == 0)
}
