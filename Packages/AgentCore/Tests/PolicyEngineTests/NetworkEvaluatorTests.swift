import Foundation
import PolicyEngine
import PolicyModel
import Testing

/// One policy "P" (id 1) targeting Chrome with the given rules.
private func single(_ rules: String..., name: String = "P", n: Int = 1) throws -> [Policy] {
    [try makePolicy(n: n, name: name, rules: rules)]
}

// MARK: - Destination matching

@Test func hostOnlyRuleIgnoresFlowWithoutHostname() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    #expect(evaluate(policies, flow: try flow(host: nil, ip: "93.184.215.14")).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "example.com", ip: "93.184.215.14")).verdict == .block(ref(1, "P", "r1")))
}

@Test func wildcardHostRuleIgnoresFlowWithoutHostname() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*.example.com"]))
    #expect(evaluate(policies, flow: try flow(host: nil)).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "a.example.com")).verdict == .block(ref(1, "P", "r1")))
}

@Test func starMatchesUnknownHost() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"]))
    #expect(evaluate(policies, flow: try flow(host: nil)).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(host: "anything.example")).verdict == .block(ref(1, "P", "r1")))
}

@Test func cidrRuleMatchesWithoutHostname() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", cidrs: ["1.1.1.1/32"]))
    #expect(evaluate(policies, flow: try flow(host: nil, ip: "1.1.1.1")).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(host: nil, ip: "1.1.1.2")).verdict == .allow)
}

@Test func cidrRuleMatchesRegardlessOfHostname() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", cidrs: ["1.1.1.1/32"]))
    #expect(evaluate(policies, flow: try flow(host: "unrelated.net", ip: "1.1.1.1")).verdict == .block(ref(1, "P", "r1")))
}

@Test func hostsAndCIDRsAreAlternatives() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"], cidrs: ["1.1.1.1/32"]))
    let blocked = NetworkVerdict.block(ref(1, "P", "r1"))
    #expect(evaluate(policies, flow: try flow(host: "example.com", ip: "9.9.9.9")).verdict == blocked)
    #expect(evaluate(policies, flow: try flow(host: "other.net", ip: "1.1.1.1")).verdict == blocked)
    #expect(evaluate(policies, flow: try flow(host: "other.net", ip: "9.9.9.9")).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: nil, ip: "9.9.9.9")).verdict == .allow)
}

@Test func emptyAddressListsMatchAnyAddressSoPortAloneDecides() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", ports: [22]))
    #expect(evaluate(policies, flow: try flow(host: nil, ip: "8.8.8.8", port: 22)).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(host: "a.b", ip: "2001:db8::1", port: 22)).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(host: nil, ip: "8.8.8.8", port: 23)).verdict == .allow)
}

@Test func completelyEmptyDestinationMatchesEveryOutboundFlow() throws {
    let policies = try single(PolicyJSON.rule(id: "r1"))
    #expect(evaluate(policies, flow: try flow(host: nil, port: 1, transport: .udp)).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(host: "x.y", port: 65535)).verdict == .block(ref(1, "P", "r1")))
}

@Test func hostMatchingIsCaseInsensitiveInTheEvaluator() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["Example.COM"]))
    #expect(evaluate(policies, flow: try flow(host: "EXAMPLE.com")).verdict == .block(ref(1, "P", "r1")))
}

@Test func ipv6FlowMatchesV6CIDRAndNotV4CIDR() throws {
    let v6 = try single(PolicyJSON.rule(id: "r1", cidrs: ["2001:db8::/32"]))
    #expect(evaluate(v6, flow: try flow(ip: "2001:db8::1")).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(v6, flow: try flow(ip: "10.1.2.3")).verdict == .allow)
    let v4 = try single(PolicyJSON.rule(id: "r1", cidrs: ["0.0.0.0/0"]))
    #expect(evaluate(v4, flow: try flow(ip: "10.1.2.3")).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(v4, flow: try flow(ip: "2001:db8::1")).verdict == .allow)
}

@Test func leadingZeroCIDRInARuleMatchesTheDecimalAddress() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", cidrs: ["010.0.0.0/8"]))
    #expect(evaluate(policies, flow: try flow(ip: "10.1.2.3")).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(ip: "8.1.2.3")).verdict == .allow)
}

@Test func flowHostWithOneTrailingDotMatchesLikeTheBareName() throws {
    let exact = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com"]))
    let wildcard = try single(PolicyJSON.rule(id: "r1", hosts: ["*.example.com"]))
    #expect(evaluate(exact, flow: try flow(host: "example.com.")).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(wildcard, flow: try flow(host: "a.example.com.")).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(wildcard, flow: try flow(host: "example.com.")).verdict == .allow)
    #expect(evaluate(exact, flow: try flow(host: "example.com..")).verdict == .allow)
}

@Test func lonelyDotHostnameMatchesOnlyStarRules() throws {
    let specific = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com", "*.example.com"]))
    let star = try single(PolicyJSON.rule(id: "r1", hosts: ["*"]))
    #expect(evaluate(specific, flow: try flow(host: ".")).verdict == .allow)
    #expect(evaluate(star, flow: try flow(host: ".")).verdict == .block(ref(1, "P", "r1")))
}

@Test func ipv4MappedFlowAddressMatchesV4CIDRRule() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", cidrs: ["10.0.0.0/8"]))
    #expect(evaluate(policies, flow: try flow(ip: "::ffff:10.1.2.3")).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(ip: "::ffff:11.1.2.3")).verdict == .allow)
}

@Test func cidrRuleWithoutPrefixMatchesOnlyThatHost() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", cidrs: ["1.1.1.1"]))
    #expect(evaluate(policies, flow: try flow(ip: "1.1.1.1")).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(ip: "1.1.1.2")).verdict == .allow)
}

@Test func hostnameThatIsAnEmptyStringMatchesNoHostRule() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["example.com", "*.example.com"]))
    #expect(evaluate(policies, flow: try flow(host: "")).verdict == .allow)
}

// MARK: - Targets

@Test func targetMatchesResponsibleApp() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"]))
    let f = try flow()
    let blocked = NetworkVerdict.block(ref(1, "P", "r1"))
    #expect(evaluate(policies, process: Who.chromeHelper, app: Who.chrome, flow: f).verdict == blocked)
    #expect(evaluate(policies, process: Who.chromeHelper, app: nil, flow: f).verdict == .allow)
    #expect(evaluate(policies, process: Who.chromeHelper, app: Who.curl, flow: f).verdict == .allow)
    #expect(evaluate(policies, process: Who.chrome, app: nil, flow: f).verdict == blocked)
}

@Test func targetMatchesProcessEvenWhenAppDiffers() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"]))
    let other = Who.identity(signingID: "com.example.other", teamID: "ZZZZZZZZZZ", path: "/Applications/Other")
    #expect(evaluate(policies, process: Who.chrome, app: other, flow: try flow()).verdict == .block(ref(1, "P", "r1")))
}

@Test func signedTargetNeedsBothSigningIDAndTeamID() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"]))
    let f = try flow()
    let wrongTeam = Who.identity(signingID: Who.chromeSigningID, teamID: "AAAAAAAAAA", path: Who.chromePath)
    let noTeam = Who.identity(signingID: Who.chromeSigningID, teamID: nil, path: Who.chromePath)
    let wrongID = Who.identity(signingID: "com.google.Chrome.beta", teamID: Who.chromeTeam, path: Who.chromePath)
    let noID = Who.identity(signingID: nil, teamID: Who.chromeTeam, path: Who.chromePath)
    #expect(evaluate(policies, process: Who.chrome, flow: f).verdict == .block(ref(1, "P", "r1")))
    for impostor in [wrongTeam, noTeam, wrongID, noID] {
        #expect(evaluate(policies, process: impostor, flow: f).verdict == .allow, "matched \(impostor)")
    }
}

@Test func unknownIdentityMatchesNoTarget() throws {
    let policies = [
        try makePolicy(n: 1, name: "S", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])]),
        try makePolicy(n: 2, name: "C", acknowledgePlatform: true, matches: [PolicyJSON.curlMatch],
                       rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])]),
        try makePolicy(n: 3, name: "T", matches: [PolicyJSON.pathMatch("/opt/tool")],
                       rules: [PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true)]),
    ]
    let f = try flow()
    let known = evaluate(policies, process: Who.chrome, flow: f)
    #expect(known.verdict == .block(ref(1, "S", "r1")))
    let unknown = evaluate(policies, process: Who.unknown, app: nil, flow: f)
    #expect(unknown.verdict == .allow)
    #expect(unknown.auditHits.isEmpty)
    let unknownWithUnknownApp = evaluate(policies, process: Who.unknown, app: Who.unknown, flow: f)
    #expect(unknownWithUnknownApp.verdict == .allow)
    #expect(unknownWithUnknownApp.auditHits.isEmpty)
}

@Test func pathTargetMatchesExactPathAndPinnedCdhash() throws {
    let pinned = "0123456789abcdef0123456789abcdef01234567"
    let policies = [try makePolicy(n: 1, name: "P", matches: [PolicyJSON.pathMatch("/opt/tool", cdhash: pinned)],
                                   rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])]
    let f = try flow()
    let match = Who.identity(cdhash: pinned, path: "/opt/tool")
    #expect(evaluate(policies, process: match, flow: f).verdict == .block(ref(1, "P", "r1")))
    let otherHash = Who.identity(cdhash: "ffffffffffffffffffffffffffffffffffffffff", path: "/opt/tool")
    #expect(evaluate(policies, process: otherHash, flow: f).verdict == .allow)
    let noHash = Who.identity(cdhash: nil, path: "/opt/tool")
    #expect(evaluate(policies, process: noHash, flow: f).verdict == .allow)
    let otherPath = Who.identity(cdhash: pinned, path: "/opt/tool2")
    #expect(evaluate(policies, process: otherPath, flow: f).verdict == .allow)
}

@Test func cdhashComparisonIgnoresCase() throws {
    let lower = "0123456789abcdef0123456789abcdef01234567"
    let upper = lower.uppercased()
    let f = try flow()
    for (pin, actual) in [(upper, lower), (lower, upper), (upper, upper), (lower, lower)] {
        let policies = [try makePolicy(n: 1, name: "P", matches: [PolicyJSON.pathMatch("/opt/tool", cdhash: pin)],
                                       rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])]
        #expect(evaluate(policies, process: Who.identity(cdhash: actual, path: "/opt/tool"), flow: f).verdict
            == .block(ref(1, "P", "r1")), "pin \(pin) vs identity \(actual)")
        let different = String(actual.dropLast()) + (actual.hasSuffix("7") ? "8" : "7")
        #expect(evaluate(policies, process: Who.identity(cdhash: different, path: "/opt/tool"), flow: f).verdict == .allow,
                "pin \(pin) matched different hash \(different)")
    }
}

@Test func unpinnedPathTargetMatchesAnyCdhashButOnlyTheExactPath() throws {
    let policies = [try makePolicy(n: 1, name: "P", matches: [PolicyJSON.pathMatch("/opt/tool")],
                                   rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])]
    let f = try flow()
    #expect(evaluate(policies, process: Who.identity(cdhash: nil, path: "/opt/tool"), flow: f).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, process: Who.identity(cdhash: "abcd", path: "/opt/tool"), flow: f).verdict == .block(ref(1, "P", "r1")))
    for path in ["/opt/tool-extra", "/opt/tool/", "/opt", "/opt/tool/sub", "/OPT/TOOL", ""] {
        #expect(evaluate(policies, process: Who.identity(path: path), flow: f).verdict == .allow, "matched \(path.debugDescription)")
    }
}

@Test func platformTargetRequiresPlatformFlag() throws {
    let policies = [try makePolicy(n: 1, name: "P", acknowledgePlatform: true, matches: [PolicyJSON.curlMatch],
                                   rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])]
    let f = try flow()
    #expect(evaluate(policies, process: Who.curl, flow: f).verdict == .block(ref(1, "P", "r1")))
    let notPlatform = Who.identity(signingID: "com.apple.curl", isPlatform: false, path: "/usr/bin/curl")
    #expect(evaluate(policies, process: notPlatform, flow: f).verdict == .allow)
    let otherPlatform = Who.identity(signingID: "com.apple.wget", isPlatform: true, path: "/usr/bin/wget")
    #expect(evaluate(policies, process: otherPlatform, flow: f).verdict == .allow)
    let appleSignedNotPlatform = Who.identity(signingID: "com.apple.curl", teamID: "APPLETEAM1", path: "/tmp/curl")
    #expect(evaluate(policies, process: appleSignedNotPlatform, flow: f).verdict == .allow)
}

@Test func anyOneTargetEntryIsEnoughAndPolicyIsCountedOnce() throws {
    let policies = [try makePolicy(
        n: 1, name: "P", acknowledgePlatform: true,
        matches: [PolicyJSON.chromeMatch, PolicyJSON.pathMatch(Who.chromePath), PolicyJSON.curlMatch],
        rules: [PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true)])]
    let d = evaluate(policies, process: Who.chrome, app: Who.chrome, flow: try flow())
    #expect(d.verdict == .allow)
    #expect(d.auditHits == [ref(1, "P", "r1")])
}

@Test func policyMatchedByBothProcessAndAppIsCountedOnce() throws {
    let policies = [try makePolicy(
        n: 1, name: "P", matches: [PolicyJSON.chromeMatch, PolicyJSON.pathMatch("/helper")],
        rules: [PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true)])]
    let helper = Who.identity(signingID: "x", path: "/helper")
    let d = evaluate(policies, process: helper, app: Who.chrome, flow: try flow())
    #expect(d.auditHits == [ref(1, "P", "r1")])
}

@Test func policiesWithDifferentTargetsApplyIndependently() throws {
    let slack = #"{"signing_id":"com.tinyspeck.slackmacgap","team_id":"BQR82RBBHL"}"#
    let policies = [
        try makePolicy(n: 1, name: "Chrome", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])]),
        try makePolicy(n: 2, name: "Slack", matches: [slack], rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])]),
    ]
    let slackIdentity = Who.identity(signingID: "com.tinyspeck.slackmacgap", teamID: "BQR82RBBHL", path: "/Applications/Slack")
    #expect(evaluate(policies, process: slackIdentity, flow: try flow()).verdict == .block(ref(2, "Slack", "r1")))
    #expect(evaluate(policies, process: Who.chrome, flow: try flow()).verdict == .block(ref(1, "Chrome", "r1")))
}

// MARK: - Ports, protocol, direction

@Test func portsAndProtocolAndDirectionFilter() throws {
    let blocked = NetworkVerdict.block(ref(1, "P", "r1"))

    let ports = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], ports: [443]))
    #expect(evaluate(ports, flow: try flow(port: 443)).verdict == blocked)
    #expect(evaluate(ports, flow: try flow(port: 80)).verdict == .allow)

    let tcp = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], proto: "tcp"))
    #expect(evaluate(tcp, flow: try flow(transport: .tcp)).verdict == blocked)
    #expect(evaluate(tcp, flow: try flow(transport: .udp)).verdict == .allow)

    let udp = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], proto: "udp"))
    #expect(evaluate(udp, flow: try flow(transport: .udp)).verdict == blocked)
    #expect(evaluate(udp, flow: try flow(transport: .tcp)).verdict == .allow)

    let inbound = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], direction: "inbound"))
    #expect(evaluate(inbound, flow: try flow(direction: .inbound)).verdict == blocked)
    #expect(evaluate(inbound, flow: try flow(direction: .outbound)).verdict == .allow)

    let outbound = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], direction: "outbound"))
    #expect(evaluate(outbound, flow: try flow(direction: .outbound)).verdict == blocked)
    #expect(evaluate(outbound, flow: try flow(direction: .inbound)).verdict == .allow)
}

@Test func protocolAnyAndOmittedMatchBothTransports() throws {
    for proto in ["any", nil] as [String?] {
        let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], proto: proto))
        #expect(evaluate(policies, flow: try flow(transport: .tcp)).verdict == .block(ref(1, "P", "r1")))
        #expect(evaluate(policies, flow: try flow(transport: .udp)).verdict == .block(ref(1, "P", "r1")))
    }
}

@Test func directionAnyMatchesBothDirections() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], direction: "any"))
    #expect(evaluate(policies, flow: try flow(direction: .outbound)).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(direction: .inbound)).verdict == .block(ref(1, "P", "r1")))
}

@Test func omittedDirectionMeansOutboundOnly() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"]))
    #expect(evaluate(policies, flow: try flow(direction: .outbound)).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(direction: .inbound)).verdict == .allow)
}

@Test func anyOfSeveralPortsMatchesAndBoundariesAreExact() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], ports: [1, 80, 65535]))
    for port in [1, 80, 65535] {
        #expect(evaluate(policies, flow: try flow(port: port)).verdict == .block(ref(1, "P", "r1")), "port \(port)")
    }
    for port in [0, 2, 79, 81, 443, 65534, 65536, -1, Int.max, Int.min] {
        #expect(evaluate(policies, flow: try flow(port: port)).verdict == .allow, "port \(port)")
    }
}

@Test func everyDimensionMustMatchAtOnce() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["example.com"], ports: [443], proto: "tcp", direction: "outbound"))
    let blocked = NetworkVerdict.block(ref(1, "P", "r1"))
    #expect(evaluate(policies, flow: try flow(host: "example.com", port: 443, transport: .tcp, direction: .outbound)).verdict == blocked)
    #expect(evaluate(policies, flow: try flow(host: "other.com", port: 443, transport: .tcp, direction: .outbound)).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "example.com", port: 80, transport: .tcp, direction: .outbound)).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "example.com", port: 443, transport: .udp, direction: .outbound)).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "example.com", port: 443, transport: .tcp, direction: .inbound)).verdict == .allow)
}

// MARK: - Except

@Test func exceptRemovesMatch() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["*.slack.com"])))
    #expect(evaluate(policies, flow: try flow(host: "api.slack.com")).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "example.com")).verdict == .block(ref(1, "P", "r1")))
}

@Test func exceptHostCannotExcludeFlowWithoutHostname() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["*.slack.com"])))
    #expect(evaluate(policies, flow: try flow(host: nil)).verdict == .block(ref(1, "P", "r1")))
}

@Test func exceptWithStarHostExcludesEvenUnknownHosts() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", cidrs: ["10.0.0.0/8"], except: PolicyJSON.except(hosts: ["*"])))
    #expect(evaluate(policies, flow: try flow(host: nil, ip: "10.1.2.3")).verdict == .allow)
    let withoutExcept = try single(PolicyJSON.rule(id: "r1", cidrs: ["10.0.0.0/8"]))
    #expect(evaluate(withoutExcept, flow: try flow(host: nil, ip: "10.1.2.3")).verdict == .block(ref(1, "P", "r1")))
}

@Test func exceptByCIDR() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", cidrs: ["10.0.0.0/8"], except: PolicyJSON.except(cidrs: ["10.1.0.0/16"])))
    #expect(evaluate(policies, flow: try flow(ip: "10.1.2.3")).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(ip: "10.2.0.1")).verdict == .block(ref(1, "P", "r1")))
}

@Test func exceptByPortAlone() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(ports: [8080])))
    #expect(evaluate(policies, flow: try flow(host: "a.b", port: 8080)).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: nil, port: 8080)).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "a.b", port: 443)).verdict == .block(ref(1, "P", "r1")))
}

@Test func exceptNeedsAddressAndPortToMatchTogether() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["*.slack.com"], ports: [443])))
    #expect(evaluate(policies, flow: try flow(host: "api.slack.com", port: 443)).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "api.slack.com", port: 80)).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate(policies, flow: try flow(host: "example.com", port: 443)).verdict == .block(ref(1, "P", "r1")))
}

@Test func exceptHostOrCIDREitherExcludes() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["*.slack.com"], cidrs: ["10.0.0.0/8"])))
    #expect(evaluate(policies, flow: try flow(host: "api.slack.com", ip: "8.8.8.8")).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "example.com", ip: "10.1.2.3")).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(host: "example.com", ip: "8.8.8.8")).verdict == .block(ref(1, "P", "r1")))
}

@Test func exceptAppliesToEveryProtocolOfTheRule() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], proto: "any", except: PolicyJSON.except(ports: [53])))
    #expect(evaluate(policies, flow: try flow(port: 53, transport: .udp)).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(port: 53, transport: .tcp)).verdict == .allow)
    #expect(evaluate(policies, flow: try flow(port: 54, transport: .udp)).verdict == .block(ref(1, "P", "r1")))
}

@Test func exceptOnlyRemovesTheMatchOfItsOwnRule() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["*.slack.com"])),
        PolicyJSON.rule(id: "r2", hosts: ["*.slack.com"]))
    #expect(evaluate(policies, flow: try flow(host: "api.slack.com")).verdict == .block(ref(1, "P", "r2")))
}

@Test func exceptOnAnAuditRuleSuppressesItsHit() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], except: PolicyJSON.except(hosts: ["*.slack.com"]), audit: true))
    #expect(evaluate(policies, flow: try flow(host: "api.slack.com")).auditHits.isEmpty)
    #expect(evaluate(policies, flow: try flow(host: "example.com")).auditHits == [ref(1, "P", "r1")])
}

// MARK: - Actions and ordering

@Test func noPoliciesAllowsEverything() throws {
    let d = evaluate([], flow: try flow())
    #expect(d.verdict == .allow)
    #expect(d.auditHits.isEmpty)
}

@Test func policyWithoutNetworkRulesAllows() throws {
    let policies = [try makePolicy(n: 1, name: "P", rules: [])]
    #expect(evaluate(policies, flow: try flow()).verdict == .allow)
}

@Test func askRuleReturnsItsRefAndSettings() throws {
    let policies = try single(PolicyJSON.rule(
        id: "r1", hosts: ["*"], action: "ask", ask: PolicyJSON.ask(timeout: 17, default: "allow")))
    #expect(evaluate(policies, flow: try flow()).verdict
        == .ask(ref(1, "P", "r1"), AskSettings(timeoutSeconds: 17, defaultAnswer: .allow)))
}

@Test func askRuleOnAUDPFlowStillReturnsAsk() throws {
    for proto in ["any", "udp", nil] as [String?] {
        let policies = try single(PolicyJSON.rule(
            id: "r1", hosts: ["*"], proto: proto, action: "ask", ask: PolicyJSON.ask(timeout: 12, default: "allow")))
        #expect(evaluate(policies, flow: try flow(transport: .udp)).verdict
            == .ask(ref(1, "P", "r1"), AskSettings(timeoutSeconds: 12, defaultAnswer: .allow)), "protocol \(proto ?? "omitted")")
    }
}

@Test func askSettingsCarryThroughFromTheWinningRule() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", hosts: ["*"], action: "ask", ask: PolicyJSON.ask(timeout: 5, default: "block")),
        PolicyJSON.rule(id: "r2", hosts: ["*"], action: "ask", ask: PolicyJSON.ask(timeout: 60, default: "allow")))
    #expect(evaluate(policies, flow: try flow()).verdict
        == .ask(ref(1, "P", "r1"), AskSettings(timeoutSeconds: 5, defaultAnswer: .block)))
}

@Test func strongestActionWins() throws {
    let blocker = try makePolicy(n: 1, name: "Z", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])
    let asker = try makePolicy(n: 2, name: "A", rules: [
        PolicyJSON.rule(id: "r1", hosts: ["*"], action: "ask", ask: PolicyJSON.ask())])
    let f = try flow()
    #expect(evaluate([blocker, asker], flow: f).verdict == .block(ref(1, "Z", "r1")))
    #expect(evaluate([asker, blocker], flow: f).verdict == .block(ref(1, "Z", "r1")))
    #expect(evaluate([asker], flow: f).verdict == .ask(ref(2, "A", "r1"), AskSettings(timeoutSeconds: 30, defaultAnswer: .block)))
}

@Test func blockBeatsAskWithinOnePolicyWhateverTheDeclaredOrder() throws {
    let blockRule = PolicyJSON.rule(id: "r9", hosts: ["*"])
    let askRule = PolicyJSON.rule(id: "r1", hosts: ["*"], action: "ask", ask: PolicyJSON.ask())
    for rules in [[blockRule, askRule], [askRule, blockRule]] {
        let policies = [try makePolicy(n: 1, name: "P", rules: rules)]
        #expect(evaluate(policies, flow: try flow()).verdict == .block(ref(1, "P", "r9")))
    }
}

@Test func nonMatchingStrongRuleDoesNotOutrankAMatchingWeakOne() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", hosts: ["other.com"]),
        PolicyJSON.rule(id: "r2", hosts: ["*"], action: "ask", ask: PolicyJSON.ask()))
    #expect(evaluate(policies, flow: try flow(host: "example.com")).verdict
        == .ask(ref(1, "P", "r2"), AskSettings(timeoutSeconds: 30, defaultAnswer: .block)))
}

@Test func tieBreakByPolicyNameThenRuleID() throws {
    // "A" has the larger id and "B" is listed first, so ordering by id or by input position picks the wrong rule.
    let b = try makePolicy(n: 1, name: "B", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])
    let a = try makePolicy(n: 9, name: "A", rules: [
        PolicyJSON.rule(id: "r2", hosts: ["*"]), PolicyJSON.rule(id: "r1", hosts: ["*"])])
    let f = try flow()
    #expect(evaluate([b, a], flow: f).verdict == .block(ref(9, "A", "r1")))
    #expect(evaluate([a, b], flow: f).verdict == .block(ref(9, "A", "r1")))
}

@Test func tieBreakWithinOnePolicyPicksSmallestRuleID() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r3", hosts: ["*"]), PolicyJSON.rule(id: "r1", hosts: ["*"]), PolicyJSON.rule(id: "r2", hosts: ["*"]))
    #expect(evaluate(policies, flow: try flow()).verdict == .block(ref(1, "P", "r1")))
}

@Test func tieBreakComparesPolicyNamesCaseSensitively() throws {
    // Plain String <: "B" (0x42) sorts before "a" (0x61).
    let lower = try makePolicy(n: 1, name: "a", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])
    let upper = try makePolicy(n: 2, name: "B", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])
    #expect(evaluate([lower, upper], flow: try flow()).verdict == .block(ref(2, "B", "r1")))
    #expect(evaluate([upper, lower], flow: try flow()).verdict == .block(ref(2, "B", "r1")))
}

@Test func tieBreakComparesRuleIDsLexicographicallyNotNumerically() throws {
    let policies = try single(PolicyJSON.rule(id: "r2", hosts: ["*"]), PolicyJSON.rule(id: "r10", hosts: ["*"]))
    #expect(evaluate(policies, flow: try flow()).verdict == .block(ref(1, "P", "r10")))
}

@Test func auditHitsOrderIsLexicographicAndCaseSensitive() throws {
    let lower = try makePolicy(n: 1, name: "a", rules: [
        PolicyJSON.rule(id: "r2", hosts: ["*"], audit: true), PolicyJSON.rule(id: "r10", hosts: ["*"], audit: true)])
    let upper = try makePolicy(n: 2, name: "B", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true)])
    let expected = [ref(2, "B", "r1"), ref(1, "a", "r10"), ref(1, "a", "r2")]
    #expect(evaluate([lower, upper], flow: try flow()).auditHits == expected)
    #expect(evaluate([upper, lower], flow: try flow()).auditHits == expected)
}

@Test func tieBreakAmongAsksPicksTheFirstPolicyByNameAndItsSettings() throws {
    let b = try makePolicy(n: 1, name: "B", rules: [
        PolicyJSON.rule(id: "r1", hosts: ["*"], action: "ask", ask: PolicyJSON.ask(timeout: 10, default: "allow"))])
    let a = try makePolicy(n: 9, name: "A", rules: [
        PolicyJSON.rule(id: "r1", hosts: ["*"], action: "ask", ask: PolicyJSON.ask(timeout: 20, default: "block"))])
    #expect(evaluate([b, a], flow: try flow()).verdict
        == .ask(ref(9, "A", "r1"), AskSettings(timeoutSeconds: 20, defaultAnswer: .block)))
}

@Test func samePolicyNameGivesTheSameDecisionInEitherInputOrder() throws {
    let first = try makePolicy(n: 1, name: "P", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])
    let second = try makePolicy(n: 2, name: "P", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])
    let f = try flow()
    let forward = evaluate([first, second], flow: f)
    let backward = evaluate([second, first], flow: f)
    #expect(forward == backward)
    guard case .block(let winner) = forward.verdict else {
        Issue.record("expected a block, got \(forward.verdict)")
        return
    }
    #expect(winner.policyName == "P" && winner.ruleID == "r1")
}

@Test func samePolicyNameAuditHitsAreOrderedTheSameInEitherInputOrder() throws {
    let rules = [PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true)]
    let first = try makePolicy(n: 1, name: "P", rules: rules)
    let second = try makePolicy(n: 2, name: "P", rules: rules)
    let f = try flow()
    let forward = evaluate([first, second], flow: f).auditHits
    #expect(forward == evaluate([second, first], flow: f).auditHits)
    #expect(Set(forward) == [ref(1, "P", "r1"), ref(2, "P", "r1")])
}

// MARK: - Audit

@Test func auditRuleNeverChangesOutcome() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true))
    let d = evaluate(policies, flow: try flow())
    #expect(d.verdict == .allow)
    #expect(d.auditHits == [ref(1, "P", "r1")])
}

@Test func auditAskRuleIsAllowedAndRecorded() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["*"], action: "ask", ask: PolicyJSON.ask(), audit: true))
    let d = evaluate(policies, flow: try flow())
    #expect(d.verdict == .allow)
    #expect(d.auditHits == [ref(1, "P", "r1")])
}

@Test func nonMatchingAuditRuleIsNotRecorded() throws {
    let policies = try single(PolicyJSON.rule(id: "r1", hosts: ["other.com"], audit: true))
    #expect(evaluate(policies, flow: try flow(host: "example.com")).auditHits.isEmpty)
    #expect(evaluate(policies, flow: try flow(host: "other.com")).auditHits == [ref(1, "P", "r1")])
}

@Test func auditHitIsRecordedAlongsideAnEnforcingWinner() throws {
    let policies = try single(
        PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true),
        PolicyJSON.rule(id: "r2", hosts: ["*"]))
    let d = evaluate(policies, flow: try flow())
    #expect(d.verdict == .block(ref(1, "P", "r2")))
    #expect(d.auditHits == [ref(1, "P", "r1")])
}

@Test func auditRuleDoesNotWinATieAgainstAnEnforcingRule() throws {
    let audit = try makePolicy(n: 1, name: "A", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true)])
    let enforce = try makePolicy(n: 2, name: "B", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"], action: "ask", ask: PolicyJSON.ask())])
    let d = evaluate([audit, enforce], flow: try flow())
    #expect(d.verdict == .ask(ref(2, "B", "r1"), AskSettings(timeoutSeconds: 30, defaultAnswer: .block)))
    #expect(d.auditHits == [ref(1, "A", "r1")])
}

@Test func auditHitsAreSortedByPolicyNameThenRuleID() throws {
    // Declared and listed in the reverse of the expected order; "Alpha" has the larger id.
    let beta = try makePolicy(n: 1, name: "Beta", rules: [
        PolicyJSON.rule(id: "r2", hosts: ["*"], audit: true),
        PolicyJSON.rule(id: "r1", hosts: ["*"], action: "ask", ask: PolicyJSON.ask(), audit: true)])
    let alpha = try makePolicy(n: 5, name: "Alpha", rules: [
        PolicyJSON.rule(id: "r3", hosts: ["*"], audit: true),
        PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true),
        PolicyJSON.rule(id: "r2", hosts: ["*"], audit: true)])
    let expected = [
        ref(5, "Alpha", "r1"), ref(5, "Alpha", "r2"), ref(5, "Alpha", "r3"),
        ref(1, "Beta", "r1"), ref(1, "Beta", "r2"),
    ]
    let f = try flow()
    #expect(evaluate([beta, alpha], flow: f).auditHits == expected)
    #expect(evaluate([alpha, beta], flow: f).auditHits == expected)
}

@Test func auditHitsFromPoliciesWithDifferentTargetsOnlyIncludeTheMatchingOnes() throws {
    let slack = #"{"signing_id":"com.tinyspeck.slackmacgap","team_id":"BQR82RBBHL"}"#
    let policies = [
        try makePolicy(n: 1, name: "Chrome", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true)]),
        try makePolicy(n: 2, name: "Slack", matches: [slack], rules: [PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true)]),
    ]
    #expect(evaluate(policies, process: Who.chrome, flow: try flow()).auditHits == [ref(1, "Chrome", "r1")])
}

@Test func fileRulesAreIgnoredByTheNetworkEvaluator() throws {
    let data = Data(#"""
    {"schema_version":1,"id":"5e570000-0000-4000-8000-000000000001","name":"P",
     "target":{"match":[{"signing_id":"com.google.Chrome","team_id":"EQHXZ8M8AV"}]},
     "file_rules":[{"id":"f1","paths":["~/x/**"],"ops":["read"],"action":"block","audit":true}],
     "network_rules":[]}
    """#.utf8)
    let policies = [try PolicyCodec.decode(data)]
    let d = evaluate(policies, flow: try flow())
    #expect(d.verdict == .allow)
    #expect(d.auditHits.isEmpty)
}

// MARK: - Policy state

@Test func disabledPolicyIgnored() throws {
    let rules = [PolicyJSON.rule(id: "r1", hosts: ["*"])]
    let f = try flow()
    #expect(evaluate([try makePolicy(n: 1, name: "P", enabled: true, rules: rules)], flow: f).verdict == .block(ref(1, "P", "r1")))
    #expect(evaluate([try makePolicy(n: 1, name: "P", enabled: false, rules: rules)], flow: f).verdict == .allow)
}

@Test func disabledPolicyRecordsNoAuditHits() throws {
    let policies = [try makePolicy(n: 1, name: "P", enabled: false, rules: [PolicyJSON.rule(id: "r1", hosts: ["*"], audit: true)])]
    #expect(evaluate(policies, flow: try flow()).auditHits.isEmpty)
}

@Test func disabledPolicyDoesNotShadowAnEnabledOne() throws {
    let disabled = try makePolicy(n: 1, name: "A", enabled: false, rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])
    let enabled = try makePolicy(n: 2, name: "B", rules: [PolicyJSON.rule(id: "r1", hosts: ["*"])])
    #expect(evaluate([disabled, enabled], flow: try flow()).verdict == .block(ref(2, "B", "r1")))
}

@Test func evaluationDoesNotMutateTheSetBetweenCalls() throws {
    let set = CompiledPolicySet(policies: [
        try makePolicy(n: 1, name: "P", rules: [PolicyJSON.rule(id: "r1", hosts: ["example.com"])])])
    let origin = FlowOrigin(process: Who.chrome, app: nil)
    let hit = try flow(host: "example.com"), miss = try flow(host: "other.com")
    for _ in 0..<3 {
        #expect(set.evaluate(origin: origin, flow: hit).verdict == .block(ref(1, "P", "r1")))
        #expect(set.evaluate(origin: origin, flow: miss).verdict == .allow)
    }
}

// MARK: - Process agreement

private func agreeProcess(
    _ signingID: String?, team: String? = nil, platform: Bool = false, path: String = "/x/p", cdhash: String? = nil
) -> ProcessIdentity {
    ProcessIdentity(signingID: signingID, teamID: team, cdhash: cdhash, isPlatform: platform, path: path, uid: 501)
}

@Test func agreementDirectMatchOnProcessAlwaysCounts() {
    let platform = TargetMatch.platform(signingID: "com.apple.Safari")
    let signed = TargetMatch.signed(signingID: "com.example.app", teamID: "TEAMAAAAAA")
    let path = TargetMatch.path("/x/p", cdhash: nil)
    let unrelatedApp = agreeProcess("com.other", team: "OTHERTEAM1", path: "/other/app")
    for (target, process) in [
        (platform, agreeProcess("com.apple.Safari", platform: true)),
        (signed, agreeProcess("com.example.app", team: "TEAMAAAAAA")),
        (path, agreeProcess("anything")),
    ] {
        #expect(target.matchesWithProcessAgreement(FlowOrigin(process: process, app: nil)), "\(target) without app")
        #expect(target.matchesWithProcessAgreement(FlowOrigin(process: process, app: unrelatedApp)), "\(target) with other app")
    }
}

@Test func agreementPlatformEntryMatchesTheProcessItselfOnly() {
    let target = TargetMatch.platform(signingID: "com.apple.Safari")
    let app = agreeProcess("com.apple.Safari", platform: true, path: "/Applications/Safari.app")
    let planted = agreeProcess("com.evil.x", team: "EVILTEAM01", platform: false, path: "/tmp/Safari.app/x")
    let helper = agreeProcess("com.apple.Safari.helper", platform: true, path: "/Applications/Safari.app/h")
    #expect(!target.matchesWithProcessAgreement(FlowOrigin(process: planted, app: app)))
    let copiedTool = agreeProcess("com.apple.other", platform: true, path: "/tmp/Safari.app/Contents/MacOS/tool")
    #expect(!target.matchesWithProcessAgreement(FlowOrigin(process: helper, app: app)), "a platform helper in a platform app")
    #expect(!target.matchesWithProcessAgreement(FlowOrigin(process: copiedTool, app: app)), "a copied Apple tool")
    #expect(!target.matchesWithProcessAgreement(FlowOrigin(process: helper, app: nil)))
    #expect(target.matchesWithProcessAgreement(FlowOrigin(process: app, app: nil)), "the process itself")
    #expect(target.matchesWithProcessAgreement(FlowOrigin(process: app, app: planted)), "the process itself, any app")
    #expect(target.matches(FlowOrigin(process: planted, app: app)), "plain matches still takes the app on its word")
    #expect(target.matches(FlowOrigin(process: helper, app: app)), "plain matches still takes the app on its word")
}

@Test func agreementSignedAppNeedsSameTeamProcess() {
    let target = TargetMatch.signed(signingID: "com.google.Chrome", teamID: "EQHXZ8M8AV")
    let app = agreeProcess("com.google.Chrome", team: "EQHXZ8M8AV", path: "/Applications/Google Chrome.app")
    let otherTeam = agreeProcess("com.evil.x", team: "EVILTEAM01", path: "/tmp/Google Chrome.app/x")
    let unsigned = agreeProcess("com.evil.y", team: nil, path: "/tmp/Google Chrome.app/y")
    let sameTeamHelper = agreeProcess("com.google.Chrome.helper", team: "EQHXZ8M8AV", path: "/Applications/Google Chrome.app/h")
    #expect(!target.matchesWithProcessAgreement(FlowOrigin(process: otherTeam, app: app)))
    #expect(!target.matchesWithProcessAgreement(FlowOrigin(process: unsigned, app: app)))
    #expect(target.matchesWithProcessAgreement(FlowOrigin(process: sameTeamHelper, app: app)))
}

@Test func agreementPathAppNeedsNothingMore() {
    let target = TargetMatch.path("/Applications/Tool.app", cdhash: nil)
    let app = agreeProcess("com.example.tool", path: "/Applications/Tool.app")
    let helper = agreeProcess(nil, team: nil, path: "/Applications/Tool.app/Contents/MacOS/helper")
    #expect(target.matchesWithProcessAgreement(FlowOrigin(process: helper, app: app)))
}

@Test func agreementFalseWhenNeitherProcessNorAppMatches() {
    let target = TargetMatch.signed(signingID: "com.example.app", teamID: "TEAMAAAAAA")
    let process = agreeProcess("com.other", team: "TEAMAAAAAA")
    let app = agreeProcess("com.another", team: "TEAMAAAAAA")
    #expect(!target.matchesWithProcessAgreement(FlowOrigin(process: process, app: app)))
    #expect(!target.matchesWithProcessAgreement(FlowOrigin(process: process, app: nil)))
}
