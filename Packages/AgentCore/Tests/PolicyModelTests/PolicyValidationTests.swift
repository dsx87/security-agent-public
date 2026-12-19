import Foundation
import PolicyModel
import Testing

private func networkPolicy(
    dest: String = PolicyJSON.dest(), except: String? = nil, action: String = "block", ask: String? = nil
) -> Data {
    PolicyJSON.policy(networkRules: [PolicyJSON.networkRule(dest: dest, except: except, action: action, ask: ask)])
}

private func filePolicy(
    paths: [String] = ["~/Documents/**"], except: [String]? = nil, ops: [String] = ["read"]
) -> Data {
    PolicyJSON.policy(fileRules: [PolicyJSON.fileRule(paths: paths, except: except, ops: ops)])
}

// MARK: - Whole-policy rules

@Test func baselinePolicyIsAccepted() {
    expectAccepted(PolicyJSON.policy())
}

@Test func rejectsEmptyName() {
    expectInvalid(PolicyJSON.policy(name: ""), [.emptyName])
}

@Test func rejectsEmptyTargetMatchList() {
    expectInvalid(PolicyJSON.policy(matches: []), [.emptyTarget])
}

@Test(arguments: [0, 2, 3, -1, 100])
func rejectsUnsupportedSchemaVersions(version: Int) {
    expectInvalid(PolicyJSON.policy(schemaVersion: String(version)), [.unsupportedSchemaVersion(version)])
}

@Test func acceptsPlatformTargetWhenAcknowledged() throws {
    let data = PolicyJSON.policy(
        acknowledgePlatform: true, matches: [#"{"signing_id":"com.apple.curl","platform":true}"#])
    let p = try #require(expectAccepted(data))
    #expect(p.target.match == [.platform(signingID: "com.apple.curl")])
}

@Test func rejectsPlatformTargetWhenAcknowledgementIsExplicitlyFalse() {
    let data = PolicyJSON.policy(
        acknowledgePlatform: false,
        matches: [PolicyJSON.signedMatch, #"{"signing_id":"com.apple.curl","platform":true}"#])
    expectInvalid(data, [.platformNotAcknowledged])
}

@Test func acceptsAcknowledgementWithoutPlatformTarget() {
    expectAccepted(PolicyJSON.policy(acknowledgePlatform: true))
}

@Test func reportsPlatformNotAcknowledgedOnceForSeveralPlatformEntries() {
    let data = PolicyJSON.policy(matches: [
        #"{"signing_id":"com.apple.curl","platform":true}"#,
        #"{"signing_id":"com.apple.ssh","platform":true}"#,
    ])
    expectInvalid(data, [.platformNotAcknowledged])
}

@Test(arguments: ["locked", "fence"])
func rejectsUnsupportedFeaturesEvenInOtherwiseValidPolicy(feature: String) {
    if feature == "locked" {
        expectInvalid(PolicyJSON.policy(extraTopLevel: #""locked":true"#), [.unsupported("locked")])
    } else {
        let data = PolicyJSON.policy(matches: [#"{"fence":"ai-agent"}"#, PolicyJSON.signedMatch])
        expectInvalid(data, [.unsupported("fence target")])
    }
}

@Test func acceptsLockedFalse() {
    expectAccepted(PolicyJSON.policy(extraTopLevel: #""locked":false"#))
}

// MARK: - File rules

@Test func rejectsFileRuleWithEmptyPaths() {
    expectInvalid(filePolicy(paths: []), [.emptyPaths(rule: "r1")])
}

@Test func rejectsFileRuleWithEmptyOps() {
    expectInvalid(filePolicy(ops: []), [.emptyOps(rule: "r1")])
}

@Test(arguments: [
    "~/Documents/**", "/tmp/*.log", "**/secret", "**", "/etc/hosts", "~",
    "/Users/*/Library/**", "/a/**/**/b",
])
func acceptsValidGlobs(glob: String) {
    expectAccepted(filePolicy(paths: [glob]))
    expectAccepted(filePolicy(except: [glob]))
}

@Test(arguments: [
    "a/***/b", "***", "a**b", "a/b**", "**a/b", "a/**b/c", "/x/****",
])
func rejectsInvalidGlobs(glob: String) {
    expectInvalid(filePolicy(paths: [glob]), [.invalidGlob(rule: "r1", glob)])
}

@Test(arguments: ["~", "**"])
func tildeAndDoubleStarAloneAccepted(glob: String) {
    expectAccepted(filePolicy(paths: [glob]))
    expectAccepted(filePolicy(except: [glob]))
}

@Test(arguments: [
    "a/**/b", "a/b*c/d", "Documents/**", "*.log", "*", "tmp/x", ".", "./x", "../x", "~x", "~user/x", "x/~", " /x",
])
func unanchoredPatternRejected(glob: String) {
    expectInvalid(filePolicy(paths: [glob]), [.invalidGlob(rule: "r1", glob)])
    expectInvalid(filePolicy(except: [glob]), [.invalidGlob(rule: "r1", glob)])
}

@Test(arguments: ["~/x", "**/x", "**/**", "/x", "/"])
func anchoredPatternsAreAccepted(glob: String) {
    expectAccepted(filePolicy(paths: [glob]))
}

@Test func rejectsEmptyGlobString() {
    expectInvalid(filePolicy(paths: [""]), [.invalidGlob(rule: "r1", "")])
}

@Test func validatesGlobsInExceptListToo() {
    expectInvalid(filePolicy(except: ["a/***/b"]), [.invalidGlob(rule: "r1", "a/***/b")])
}

@Test func reportsEveryBadGlobOfOneRule() {
    expectInvalid(
        filePolicy(paths: ["a/***/b", "~/ok/**", "x**y"]),
        [.invalidGlob(rule: "r1", "a/***/b"), .invalidGlob(rule: "r1", "x**y")])
}

// MARK: - Ask settings

@Test(arguments: [5, 6, 30, 59, 60])
func acceptsAskTimeoutInRange(timeout: Int) throws {
    let p = try #require(expectAccepted(
        networkPolicy(action: "ask", ask: PolicyJSON.ask(timeout: timeout))))
    #expect(p.networkRules[0].ask?.timeoutSeconds == timeout)
}

@Test(arguments: [Int.min, -1, 0, 1, 4, 61, 62, 3600, Int.max])
func rejectsAskTimeoutOutOfRange(timeout: Int) {
    expectInvalid(
        networkPolicy(action: "ask", ask: PolicyJSON.ask(timeout: timeout)),
        [.askTimeoutOutOfRange(rule: "r2", timeout)])
}

@Test func doesNotRangeCheckTimeoutOfRuleThatIsNotAsk() {
    expectAccepted(networkPolicy(action: "block", ask: PolicyJSON.ask(timeout: 30)))
}

@Test func acceptsAskDefaultAllow() throws {
    let p = try #require(expectAccepted(
        networkPolicy(action: "ask", ask: PolicyJSON.ask(timeout: 20, default: "allow"))))
    #expect(p.networkRules[0].ask == AskSettings(timeoutSeconds: 20, defaultAnswer: .allow))
}

// MARK: - Ports

@Test(arguments: [1, 80, 443, 65534, 65535])
func acceptsPortsInRange(port: Int) {
    expectAccepted(networkPolicy(dest: PolicyJSON.dest(ports: [port])))
}

@Test(arguments: [Int.min, -1, 0, 65536, 70000, Int.max])
func rejectsPortsOutOfRange(port: Int) {
    expectInvalid(networkPolicy(dest: PolicyJSON.dest(ports: [port])), [.invalidPort(rule: "r2", port)])
}

@Test func validatesPortsInExceptToo() {
    let data = networkPolicy(
        dest: PolicyJSON.dest(hosts: ["*"]), except: #"{"ports":[0]}"#)
    expectInvalid(data, [.invalidPort(rule: "r2", 0)])
}

@Test func reportsEachBadPortOfOneRule() {
    expectInvalid(
        networkPolicy(dest: PolicyJSON.dest(ports: [0, 443, 65536])),
        [.invalidPort(rule: "r2", 0), .invalidPort(rule: "r2", 65536)])
}

// MARK: - CIDRs

@Test(arguments: [
    "10.0.0.0/8", "0.0.0.0/0", "192.168.1.1/32", "10.1.2.3", "255.255.255.255",
    "::1", "::1/128", "::/0", "2001:db8::/32", "fe80::/10", "2001:db8::1",
    "010.0.0.0/8",
])
func acceptsValidCIDRs(cidr: String) throws {
    let p = try #require(expectAccepted(networkPolicy(dest: PolicyJSON.dest(hosts: [], cidrs: [cidr]))))
    #expect(p.networkRules[0].dest.cidrs == [cidr])
}

@Test(arguments: [
    "10.0.0.0/33", "::/129", "256.0.0.1/8", "10.0.0.0/-1", "10.0.0.0/", "/8", "not-an-ip", "",
    "10.0.0.0/8/8", "10.0.0/8", "1.2.3.4.5", "::g/64", "10.0.0.0/abc", "10.0.0.0/ 8", "::1/129",
    "1", "0x7f.0.0.1", "10.0.0", "fe80::1%en0", "10.0.0.0/+8",
])
func rejectsInvalidCIDRs(cidr: String) {
    expectInvalid(
        networkPolicy(dest: PolicyJSON.dest(hosts: [], cidrs: [cidr])),
        [.invalidCIDR(rule: "r2", cidr)])
}

@Test func validatesCIDRsInExceptToo() {
    let data = networkPolicy(dest: PolicyJSON.dest(hosts: ["*"]), except: #"{"cidrs":["10.0.0.0/33"]}"#)
    expectInvalid(data, [.invalidCIDR(rule: "r2", "10.0.0.0/33")])
}

// MARK: - Host patterns

private let label63 = String(repeating: "a", count: 63)

@Test(arguments: [
    "*", "example.com", "*.example.com", "EXAMPLE.com", "*.Example.COM", "a-b.example.com",
    "localhost", "1.2.3.4", "a", "xn--bcher-kva.example",
    "\(label63).\(label63).\(label63).\(String(repeating: "a", count: 61))",
])
func acceptsValidHostPatterns(host: String) throws {
    let p = try #require(expectAccepted(networkPolicy(dest: PolicyJSON.dest(hosts: [host]))))
    #expect(p.networkRules[0].dest.hosts == [host])
}

@Test func acceptsHostNameOfExactly253Characters() {
    let name = "\(label63).\(label63).\(label63).\(String(repeating: "a", count: 61))"
    #expect(name.count == 253)
    expectAccepted(networkPolicy(dest: PolicyJSON.dest(hosts: [name])))
}

@Test func rejectsHostNameOf254Characters() {
    let name = "\(label63).\(label63).\(label63).\(String(repeating: "a", count: 62))"
    #expect(name.count == 254)
    expectInvalid(networkPolicy(dest: PolicyJSON.dest(hosts: [name])), [.invalidHostPattern(rule: "r2", name)])
}

@Test(arguments: [
    "ex*ample.com", "", "*.", "a..b", ".example.com", "example.com.", "*.*.example.com",
    "exa mple.com", "ünicode.example", "*example.com", "foo.*", "**", "*.*", "a_b.example.com",
    "http://example.com", "example.com:443", "example.com/path", "*..example.com", ".",
])
func rejectsInvalidHostPatterns(host: String) {
    expectInvalid(
        networkPolicy(dest: PolicyJSON.dest(hosts: [host])),
        [.invalidHostPattern(rule: "r2", host)])
}

@Test func validatesHostPatternsInExceptToo() {
    let data = networkPolicy(dest: PolicyJSON.dest(hosts: ["*"]), except: #"{"hosts":["a..b"]}"#)
    expectInvalid(data, [.invalidHostPattern(rule: "r2", "a..b")])
}

// MARK: - Except

@Test(arguments: [
    #"{}"#,
    #"{"hosts":[]}"#,
    #"{"hosts":[],"cidrs":[],"ports":[]}"#,
])
func rejectsExceptWithAllListsEmpty(except: String) {
    expectInvalid(
        networkPolicy(dest: PolicyJSON.dest(hosts: ["*"]), except: except),
        [.emptyException(rule: "r2")])
}

@Test(arguments: [
    #"{"hosts":["a.example.com"]}"#,
    #"{"cidrs":["10.0.0.0/8"]}"#,
    #"{"ports":[443]}"#,
])
func acceptsExceptWithOneNonEmptyList(except: String) {
    expectAccepted(networkPolicy(dest: PolicyJSON.dest(hosts: ["*"]), except: except))
}

// MARK: - Rule ids

@Test func rejectsDuplicateNetworkRuleID() {
    let data = PolicyJSON.policy(networkRules: [
        PolicyJSON.networkRule(id: "r2"),
        PolicyJSON.networkRule(id: "r2", dest: PolicyJSON.dest(hosts: ["other.example"])),
    ])
    expectInvalid(data, [.duplicateRuleID("r2")])
}

@Test func acceptsDistinctRuleIDsAcrossRuleKinds() {
    let data = PolicyJSON.policy(
        fileRules: [PolicyJSON.fileRule(id: "a"), PolicyJSON.fileRule(id: "b")],
        networkRules: [PolicyJSON.networkRule(id: "c"), PolicyJSON.networkRule(id: "d")])
    expectAccepted(data)
}

// MARK: - Several errors at once

@Test func reportsAllFileRuleErrorsInRuleOrder() {
    let data = PolicyJSON.policy(fileRules: [
        PolicyJSON.fileRule(id: "r1", audit: false),
        PolicyJSON.fileRule(id: "r4"),
        PolicyJSON.fileRule(id: "r3", paths: ["a/***/b"]),
    ])
    expectInvalid(data, [.fileRuleMustBeAudit(rule: "r1"), .invalidGlob(rule: "r3", "a/***/b")])
}

@Test func reportsPolicyLevelThenDuplicateIDsThenFileRulesThenNetworkRules() {
    let data = PolicyJSON.policy(
        name: "",
        fileRules: [PolicyJSON.fileRule(id: "x", audit: false)],
        networkRules: [PolicyJSON.networkRule(id: "x", dest: PolicyJSON.dest(ports: [0]))])
    expectInvalid(data, [
        .emptyName,
        .duplicateRuleID("x"),
        .fileRuleMustBeAudit(rule: "x"),
        .invalidPort(rule: "x", 0),
    ])
}

@Test func rejectsFileRuleActionAlertAsUnsupported() {
    expectInvalid(
        PolicyJSON.policy(fileRules: [PolicyJSON.fileRule(action: "alert")]),
        [.unsupported("alert action")])
}

@Test func targetWithOnlyFenceEntriesReportsOnlyUnsupportedFence() {
    expectInvalid(
        PolicyJSON.policy(matches: [#"{"fence":"ai-agent"}"#]),
        [.unsupported("fence target")])
}

@Test func rejectsRuleIDSharedByFileAndNetworkRuleOnce() {
    let data = PolicyJSON.policy(
        fileRules: [PolicyJSON.fileRule(id: "same")],
        networkRules: [PolicyJSON.networkRule(id: "same")])
    expectInvalid(data, [.duplicateRuleID("same")])
}

@Test func reportsOneDuplicateErrorPerRepeatedIDAcrossLists() {
    let data = PolicyJSON.policy(
        fileRules: [PolicyJSON.fileRule(id: "a"), PolicyJSON.fileRule(id: "b"), PolicyJSON.fileRule(id: "a")],
        networkRules: [PolicyJSON.networkRule(id: "a"), PolicyJSON.networkRule(id: "b")])
    guard case .failure(.invalid(let errors)) = decodeOutcome(data) else {
        Issue.record("expected .invalid")
        return
    }
    #expect(errors.count == 2)
    #expect(errors.contains(.duplicateRuleID("a")))
    #expect(errors.contains(.duplicateRuleID("b")))
}

@Test func missingRuleArraysDecodeAsEmpty() throws {
    let head = #""schema_version":1,"id":"0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f","name":"x","target":{"match":[{"signing_id":"a","team_id":"B"}]}"#
    let neither = try #require(expectAccepted(Data("{\(head)}".utf8)))
    #expect(neither.fileRules.isEmpty && neither.networkRules.isEmpty)

    let onlyFile = try #require(expectAccepted(Data(
        "{\(head),\"file_rules\":[\(PolicyJSON.fileRule())]}".utf8)))
    #expect(onlyFile.fileRules.count == 1 && onlyFile.networkRules.isEmpty)

    let onlyNetwork = try #require(expectAccepted(Data(
        "{\(head),\"network_rules\":[\(PolicyJSON.networkRule())]}".utf8)))
    #expect(onlyNetwork.fileRules.isEmpty && onlyNetwork.networkRules.count == 1)
}

@Test func reportsAllNetworkRuleErrorsInRuleOrder() {
    let data = PolicyJSON.policy(networkRules: [
        PolicyJSON.networkRule(id: "n1", dest: PolicyJSON.dest(cidrs: ["10.0.0.0/33"])),
        PolicyJSON.networkRule(id: "n2"),
        PolicyJSON.networkRule(id: "n3", dest: PolicyJSON.dest(ports: [70000])),
        PolicyJSON.networkRule(id: "n4", action: "ask"),
    ])
    expectInvalid(data, [
        .invalidCIDR(rule: "n1", "10.0.0.0/33"),
        .invalidPort(rule: "n3", 70000),
        .askSettingsMissing(rule: "n4"),
    ])
}

@Test func reportsPolicyLevelAndRuleLevelErrorsTogether() throws {
    let data = PolicyJSON.policy(
        name: "",
        networkRules: [PolicyJSON.networkRule(dest: PolicyJSON.dest(ports: [0]))])
    guard case .failure(.invalid(let errors)) = decodeOutcome(data) else {
        Issue.record("expected .invalid")
        return
    }
    #expect(errors.count == 2)
    #expect(errors.contains(.emptyName))
    #expect(errors.contains(.invalidPort(rule: "r2", 0)))
}

@Test func reportsEveryProblemOfASingleRule() throws {
    let data = networkPolicy(dest: PolicyJSON.dest(cidrs: ["10.0.0.0/33"], ports: [70000]))
    guard case .failure(.invalid(let errors)) = decodeOutcome(data) else {
        Issue.record("expected .invalid")
        return
    }
    #expect(errors.count == 2)
    #expect(errors.contains(.invalidCIDR(rule: "r2", "10.0.0.0/33")))
    #expect(errors.contains(.invalidPort(rule: "r2", 70000)))
}

// MARK: - Properties

/// Property: for any generated mix of valid and invalid ports, CIDR prefixes and ask timeouts, a policy is
/// accepted exactly when every value is in range, and otherwise the errors are exactly the out-of-range values.
@Test func validationAgreesWithRangeRulesOnGeneratedValues() {
    let seed: UInt64 = 0xA11C_E510_2026
    var rng = SeededGenerator(seed: seed)
    let interesting = [Int.min, -1, 0, 1, 4, 5, 6, 59, 60, 61, 65534, 65535, 65536, 70000, Int.max]

    func pick(_ rng: inout SeededGenerator) -> Int {
        Bool.random(using: &rng)
            ? interesting[Int.random(in: 0..<interesting.count, using: &rng)]
            : Int.random(in: -100...70_100, using: &rng)
    }

    for iteration in 0..<300 {
        let ports = (0..<Int.random(in: 0...3, using: &rng)).map { _ in pick(&rng) }
        let prefix4 = Int.random(in: -2...40, using: &rng)
        let timeout = pick(&rng)
        let useAsk = Bool.random(using: &rng)
        let cidr = "10.0.0.0/\(prefix4)"

        let data = PolicyJSON.policy(networkRules: [
            PolicyJSON.networkRule(
                dest: PolicyJSON.dest(cidrs: [cidr], ports: ports),
                action: useAsk ? "ask" : "block",
                ask: useAsk ? PolicyJSON.ask(timeout: timeout) : nil)
        ])

        var expected: [PolicyValidationError] = []
        if !(0...32).contains(prefix4) { expected.append(.invalidCIDR(rule: "r2", cidr)) }
        expected += ports.filter { !(1...65535).contains($0) }.map { .invalidPort(rule: "r2", $0) }
        if useAsk && !(5...60).contains(timeout) { expected.append(.askTimeoutOutOfRange(rule: "r2", timeout)) }

        let context = "seed=\(seed) iteration=\(iteration) cidr=\(cidr) ports=\(ports) ask=\(useAsk) timeout=\(timeout)"
        switch decodeOutcome(data) {
        case .success:
            #expect(expected.isEmpty, "accepted an invalid policy. \(context)")
        case .failure(let error):
            guard case .invalid(let actual) = error else {
                Issue.record("expected .invalid or success, got \(error). \(context)")
                return
            }
            let sameElements = actual.count == expected.count && expected.allSatisfy { actual.contains($0) }
            #expect(sameElements, "expected \(expected), got \(actual). \(context)")
        }
    }
}
