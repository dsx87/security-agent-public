import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing

private let draftTeam = "TEAM123456"

private func draftIdentity(
    signingID: String? = nil, teamID: String? = nil, platform: Bool = false, path: String = "", cdhash: String? = nil
) -> ProcessIdentity {
    ProcessIdentity(
        signingID: signingID, teamID: teamID, cdhash: cdhash, isPlatform: platform, path: path, uid: 501)
}

private let fooApp = draftIdentity(
    signingID: "com.foo.app", teamID: draftTeam, path: "/Applications/Foo.app/Contents/MacOS/Foo")
private let fooHelper = draftIdentity(
    signingID: "com.foo.helper", teamID: draftTeam,
    path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper")

private func draftKey(
    _ endpoint: String, process: ProcessIdentity = fooApp, app: ProcessIdentity? = nil,
    direction: FlowDirection = .outbound
) -> FlowKey {
    FlowKey(
        origin: FlowOrigin(process: process, app: app), endpoint: endpoint, port: 443, transport: .tcp,
        direction: direction)
}

private func makeDraft(
    _ endpoint: String, process: ProcessIdentity = fooApp, app: ProcessIdentity? = nil,
    direction: FlowDirection = .outbound
) throws -> RuleDraft {
    try #require(RuleDraft(key: draftKey(endpoint, process: process, app: app, direction: direction)))
}

private func choice(_ draft: RuleDraft, _ kind: RuleDraft.DestinationChoice.Kind) throws -> RuleDraft.DestinationChoice {
    try #require(draft.destinations.first { $0.kind == kind })
}

private func policyID(_ n: Int) -> UUID { flowID(n) }

private func decodeFileRule(id: String) throws -> FileRule {
    let json = #"{"id":"\#(id)","paths":["/tmp/x"],"ops":["read"],"action":"block"}"#
    return try JSONDecoder().decode(FileRule.self, from: Data(json.utf8))
}

// MARK: Target

@Test func signedAppTarget() throws {
    let draft = try makeDraft("api.example.com")
    #expect(draft.targetEntry == .signed(signingID: "com.foo.app", teamID: draftTeam))
    #expect(!draft.isPlatform)
    #expect(draft.appName == "Foo")
}

@Test func platformTargetNeedsAcknowledge() throws {
    let curl = draftIdentity(signingID: "com.apple.curl", platform: true, path: "/usr/bin/curl")
    let draft = try makeDraft("api.example.com", process: curl)
    #expect(draft.targetEntry == .platform(signingID: "com.apple.curl"))
    #expect(draft.isPlatform)
    let rule = draft.rule(try choice(draft, .host), action: .block, in: nil)
    let policy = draft.newPolicy(id: policyID(1), name: draft.appName, rule: rule)
    #expect(policy.acknowledgePlatform)
    #expect(policy.target.match == [.platform(signingID: "com.apple.curl")])
    #expect(policy.networkRules == [rule])
    #expect(policy.name == "curl")
}

@Test func newPolicyForSignedTargetDoesNotAcknowledgePlatform() throws {
    let draft = try makeDraft("api.example.com")
    let rule = draft.rule(try choice(draft, .host), action: .block, in: nil)
    let policy = draft.newPolicy(id: policyID(2), name: "Foo", rule: rule)
    #expect(!policy.acknowledgePlatform)
    #expect(policy.enabled)
    #expect(policy.id == policyID(2))
    #expect(policy.name == "Foo")
    #expect(policy.target.match == [.signed(signingID: "com.foo.app", teamID: draftTeam)])
}

@Test func unsignedUsesPath() throws {
    let tool = draftIdentity(path: "/usr/local/bin/tool", cdhash: "abcdef")
    let draft = try makeDraft("api.example.com", process: tool)
    #expect(draft.targetEntry == .path("/usr/local/bin/tool", cdhash: nil))
    #expect(!draft.isPlatform)
    #expect(draft.appName == "tool")
}

@Test func signingIDWithoutTeamUsesPath() throws {
    let tool = draftIdentity(signingID: "com.x.tool", path: "/opt/x/tool")
    #expect(try makeDraft("a.example.com", process: tool).targetEntry == .path("/opt/x/tool", cdhash: nil))
    let emptyTeam = draftIdentity(signingID: "com.x.tool", teamID: "", path: "/opt/x/tool")
    #expect(try makeDraft("a.example.com", process: emptyTeam).targetEntry == .path("/opt/x/tool", cdhash: nil))
}

@Test func platformWithoutSigningIDUsesPath() throws {
    let tool = draftIdentity(platform: true, path: "/usr/libexec/tool")
    #expect(try makeDraft("a.example.com", process: tool).targetEntry == .path("/usr/libexec/tool", cdhash: nil))
    let emptyID = draftIdentity(signingID: "", platform: true, path: "/usr/libexec/tool")
    #expect(try makeDraft("a.example.com", process: emptyID).targetEntry == .path("/usr/libexec/tool", cdhash: nil))
}

@Test func signedIdentityWithoutPathStillTargetsSigningID() throws {
    let noPath = draftIdentity(signingID: "com.x.tool", teamID: draftTeam)
    #expect(
        try makeDraft("a.example.com", process: noPath).targetEntry
            == .signed(signingID: "com.x.tool", teamID: draftTeam))
}

@Test func unknownIdentityHasNoDraft() {
    #expect(RuleDraft(key: draftKey("api.example.com", process: .unknown(uid: 501))) == nil)
    // Signing id but neither team id nor path: nothing to write into a target.
    #expect(RuleDraft(key: draftKey("api.example.com", process: draftIdentity(signingID: "com.x.tool"))) == nil)
    #expect(RuleDraft(key: draftKey("api.example.com", process: draftIdentity(signingID: "", teamID: draftTeam))) == nil)
}

@Test func helperRowTargetsResponsibleApp() throws {
    let app = draftIdentity(
        signingID: "com.foo.main", teamID: draftTeam, path: "/Applications/Foo.app/Contents/MacOS/Foo")
    let draft = try makeDraft("api.example.com", process: fooHelper, app: app)
    #expect(draft.targetEntry == .signed(signingID: "com.foo.main", teamID: draftTeam))
    #expect(draft.appName == "Foo")
    let rule = draft.rule(try choice(draft, .host), action: .block, in: nil)
    let policy = draft.newPolicy(id: policyID(3), name: draft.appName, rule: rule)
    #expect(policy.target.match == [.signed(signingID: "com.foo.main", teamID: draftTeam)])
}

@Test func helperRowWithUnidentifiableAppHasNoDraft() {
    #expect(RuleDraft(key: draftKey("api.example.com", process: fooHelper, app: .unknown(uid: 501))) == nil)
}

@Test func helperRowFallsBackToProcessWhenNoApp() throws {
    let draft = try makeDraft("api.example.com", process: fooHelper, app: nil)
    #expect(draft.targetEntry == .signed(signingID: "com.foo.helper", teamID: draftTeam))
    #expect(draft.appName == "Foo Helper")
}

@Test func foldedRowHasNoDraft() {
    #expect(RuleDraft(key: draftKey("api.example.com").folded) == nil)
    #expect(RuleDraft(key: draftKey("(other)")) == nil)
}

// MARK: Destinations

@Test func hostChoices() throws {
    let draft = try makeDraft("api.example.com")
    #expect(draft.destinations.map(\.kind) == [.host, .domain])
    #expect(draft.destinations[0].dest == Destination(hosts: ["api.example.com"]))
    #expect(draft.destinations[1].dest == Destination(hosts: ["example.com", "*.example.com"]))
}

@Test func deepHostDropsOnlyFirstLabel() throws {
    let draft = try makeDraft("a.b.example.com")
    #expect(try choice(draft, .domain).dest == Destination(hosts: ["b.example.com", "*.b.example.com"]))
    #expect(try choice(draft, .host).dest == Destination(hosts: ["a.b.example.com"]))
}

@Test func twoLabelHostWildcard() throws {
    let draft = try makeDraft("example.com")
    #expect(draft.destinations.map(\.kind) == [.host, .domain])
    #expect(try choice(draft, .host).dest == Destination(hosts: ["example.com"]))
    #expect(try choice(draft, .domain).dest == Destination(hosts: ["example.com", "*.example.com"]))
}

@Test func singleLabelHostKeepsHostInWildcard() throws {
    let draft = try makeDraft("localhost")
    #expect(try choice(draft, .domain).dest == Destination(hosts: ["localhost", "*.localhost"]))
}

@Test func invalidHostPatternGivesNoHostChoice() throws {
    let tooLong = Array(repeating: String(repeating: "a", count: 63), count: 5).joined(separator: ".")
    for endpoint in ["my_host.example.com", "example.com.", "a..example.com", "a b.example.com", "", "*", "*.example.com", tooLong] {
        let draft = try #require(RuleDraft(key: draftKey(endpoint)), "draft for \(endpoint.prefix(30))")
        #expect(draft.destinations.isEmpty, "endpoint \(endpoint.prefix(30))")
    }
}

@Test func ipv4AndIPv6Choices() throws {
    let v4 = try makeDraft("10.1.2.3")
    #expect(v4.destinations.map(\.kind) == [.address, .network])
    #expect(v4.destinations[0].dest == Destination(cidrs: ["10.1.2.3/32"]))
    #expect(v4.destinations[1].dest == Destination(cidrs: ["10.1.2.0/24"]))

    let v6 = try makeDraft("2001:db8:1:2:3:4:5:6")
    #expect(v6.destinations.map(\.kind) == [.address, .network])
    #expect(v6.destinations[0].dest == Destination(cidrs: ["2001:db8:1:2:3:4:5:6/128"]))
    #expect(v6.destinations[1].dest == Destination(cidrs: ["2001:db8:1:2::/64"]))
}

@Test func ipv6NetworkIsCanonicalCompressed() throws {
    let loopback = try makeDraft("::1")
    #expect(try choice(loopback, .address).dest == Destination(cidrs: ["::1/128"]))
    #expect(try choice(loopback, .network).dest == Destination(cidrs: ["::/64"]))

    let doc = try makeDraft("2001:DB8::1")
    #expect(try choice(doc, .address).dest == Destination(cidrs: ["2001:db8::1/128"]))
    #expect(try choice(doc, .network).dest == Destination(cidrs: ["2001:db8::/64"]))

    let linkLocal = try makeDraft("fe80::aede:48ff:fe00:1122")
    #expect(try choice(linkLocal, .network).dest == Destination(cidrs: ["fe80::/64"]))

    let zeroRun = try makeDraft("2001:0:0:1:5::7")
    #expect(try choice(zeroRun, .network).dest == Destination(cidrs: ["2001:0:0:1::/64"]))
}

@Test func ipv4MappedIPv6UsesIPv4Choices() throws {
    let draft = try makeDraft("::ffff:10.1.2.3")
    #expect(try choice(draft, .address).dest == Destination(cidrs: ["10.1.2.3/32"]))
    #expect(try choice(draft, .network).dest == Destination(cidrs: ["10.1.2.0/24"]))
}

@Test func noHostChoicesForIPEndpoint() throws {
    for endpoint in ["10.1.2.3", "::1", "2001:db8::1", "::ffff:1.2.3.4"] {
        let draft = try makeDraft(endpoint)
        #expect(draft.destinations.allSatisfy { $0.dest.hosts.isEmpty && !$0.dest.cidrs.isEmpty }, "\(endpoint)")
        #expect(!draft.destinations.contains { $0.kind == .host || $0.kind == .domain }, "\(endpoint)")
    }
}

@Test func noIPChoicesForHostEndpoint() throws {
    for endpoint in ["api.example.com", "example.com", "localhost", "999.1.2.3"] {
        let draft = try makeDraft(endpoint)
        #expect(draft.destinations.allSatisfy { $0.dest.cidrs.isEmpty && !$0.dest.hosts.isEmpty }, "\(endpoint)")
        #expect(!draft.destinations.contains { $0.kind == .address || $0.kind == .network }, "\(endpoint)")
    }
}

// MARK: Rules

@Test func ruleIDSanitizedAndUnique() throws {
    let host = try makeDraft("api.example.com")
    #expect(host.rule(try choice(host, .host), action: .block, in: nil).id == "sel-api.example.com")
    #expect(host.rule(try choice(host, .domain), action: .block, in: nil).id == "sel-example.com")

    let upper = try makeDraft("API.Example.COM")
    #expect(upper.rule(try choice(upper, .host), action: .block, in: nil).id == "sel-api.example.com")

    let v4 = try makeDraft("10.1.2.3")
    #expect(v4.rule(try choice(v4, .address), action: .block, in: nil).id == "sel-10.1.2.3-32")
    #expect(v4.rule(try choice(v4, .network), action: .block, in: nil).id == "sel-10.1.2.0-24")

    let v6 = try makeDraft("2001:db8::1")
    #expect(v6.rule(try choice(v6, .address), action: .block, in: nil).id == "sel-2001-db8--1-128")
    #expect(v6.rule(try choice(v6, .network), action: .block, in: nil).id == "sel-2001-db8---64")

    let taken = { (ids: [String], fileIDs: [String]) throws -> Policy in
        Policy(
            id: policyID(4), name: "P", target: Target(match: [host.targetEntry]),
            fileRules: try fileIDs.map(decodeFileRule),
            networkRules: ids.map { NetworkRule(id: $0, dest: Destination(hosts: ["x.test"]), action: .block) })
    }
    let hostChoice = try choice(host, .host)
    let base = "sel-api.example.com"
    #expect(host.rule(hostChoice, action: .block, in: try taken([], [])).id == base)
    #expect(host.rule(hostChoice, action: .block, in: try taken(["other"], [])).id == base)
    #expect(host.rule(hostChoice, action: .block, in: try taken([base], [])).id == "\(base)-2")
    #expect(host.rule(hostChoice, action: .block, in: try taken([base, "\(base)-2"], [])).id == "\(base)-3")
    #expect(host.rule(hostChoice, action: .block, in: try taken([base, "\(base)-3"], [])).id == "\(base)-2")
    #expect(host.rule(hostChoice, action: .block, in: try taken([], [base])).id == "\(base)-2")
    #expect(host.rule(hostChoice, action: .block, in: try taken([base], ["\(base)-2"])).id == "\(base)-3")
    // Only an exact collision counts: an id that merely shares the prefix leaves the base free.
    #expect(host.rule(hostChoice, action: .block, in: try taken(["\(base)-2"], [])).id == base)
}

@Test func defaultsAuditTrue() throws {
    let draft = try makeDraft("api.example.com")
    for kind in [RuleDraft.DestinationChoice.Kind.host, .domain] {
        let c = try choice(draft, kind)
        let rule = draft.rule(c, action: .block, in: nil)
        #expect(rule.audit)
        #expect(rule.action == .block)
        #expect(rule.ask == nil)
        #expect(rule.except == nil)
        #expect(rule.dest == c.dest)
        #expect(rule.dest.ports.isEmpty)
        #expect(rule.dest.transport == .any)
        #expect(rule.direction == .outbound)
    }
}

@Test func directionComesFromRow() throws {
    let inbound = try makeDraft("api.example.com", direction: .inbound)
    #expect(inbound.rule(try choice(inbound, .host), action: .block, in: nil).direction == .inbound)
    let outbound = try makeDraft("api.example.com", direction: .outbound)
    #expect(outbound.rule(try choice(outbound, .host), action: .ask, in: nil).direction == .outbound)
}

@Test func askDefaults() throws {
    let draft = try makeDraft("api.example.com")
    let rule = draft.rule(try choice(draft, .host), action: .ask, in: nil)
    #expect(rule.action == .ask)
    #expect(rule.ask == AskSettings(timeoutSeconds: 30, defaultAnswer: .block))
    #expect(rule.audit)
}

@Test func existingPoliciesForApp() throws {
    let draft = try makeDraft("api.example.com")
    let mine = Target(match: [.signed(signingID: "com.foo.app", teamID: draftTeam)])
    let multi = Target(match: [.path("/usr/bin/x", cdhash: nil), .signed(signingID: "com.foo.app", teamID: draftTeam)])
    let otherApp = Target(match: [.signed(signingID: "com.bar.app", teamID: draftTeam)])
    let otherTeam = Target(match: [.signed(signingID: "com.foo.app", teamID: "OTHERTEAM1")])
    let asPlatform = Target(match: [.platform(signingID: "com.foo.app")])
    let asPath = Target(match: [.path("/Applications/Foo.app/Contents/MacOS/Foo", cdhash: nil)])
    let policies = [
        Policy(id: policyID(10), name: "other app", target: otherApp),
        Policy(id: policyID(11), name: "mine", target: mine),
        Policy(id: policyID(12), name: "other team", target: otherTeam),
        Policy(id: policyID(13), name: "multi", target: multi),
        Policy(id: policyID(14), name: "platform", target: asPlatform),
        Policy(id: policyID(15), name: "path", target: asPath),
    ]
    #expect(draft.existingPolicies(in: policies).map(\.id) == [policyID(11), policyID(13)])
    #expect(draft.existingPolicies(in: []).isEmpty)
}

@Test func existingPoliciesUseHelperRowsApp() throws {
    let app = draftIdentity(signingID: "com.foo.main", teamID: draftTeam, path: "/Applications/Foo.app/Contents/MacOS/Foo")
    let draft = try makeDraft("api.example.com", process: fooHelper, app: app)
    let policies = [
        Policy(id: policyID(20), name: "helper", target: Target(match: [.signed(signingID: "com.foo.helper", teamID: draftTeam)])),
        Policy(id: policyID(21), name: "app", target: Target(match: [.signed(signingID: "com.foo.main", teamID: draftTeam)])),
    ]
    #expect(draft.existingPolicies(in: policies).map(\.id) == [policyID(21)])
}

// MARK: Validation

private func assertRoundTrips(_ policy: Policy, _ label: String) {
    do {
        let decoded = try PolicyCodec.decode(try PolicyCodec.encode(policy))
        #expect(decoded.networkRules == policy.networkRules, "\(label)")
        #expect(decoded.target == policy.target, "\(label)")
        #expect(decoded.acknowledgePlatform == policy.acknowledgePlatform, "\(label)")
    } catch {
        Issue.record("\(label): \(error)")
    }
}

@Test func draftsPassValidation() throws {
    let platform = draftIdentity(signingID: "com.apple.curl", platform: true, path: "/usr/bin/curl")
    let unsigned = draftIdentity(path: "/usr/local/bin/tool")
    let endpoints = [
        "api.example.com", "example.com", "localhost", "a.b.c.example.com", "API.Example.COM", "xn--bcher-kva.example",
        "10.1.2.3", "255.255.255.255", "0.0.0.0", "::1", "::", "2001:db8::1", "fe80::1", "::ffff:10.1.2.3",
        "2001:db8:1:2:3:4:5:6",
    ]
    for process in [fooApp, platform, unsigned] {
        for endpoint in endpoints {
            for direction in [FlowDirection.outbound, .inbound] {
                let draft = try makeDraft(endpoint, process: process, direction: direction)
                #expect(!draft.destinations.isEmpty, "\(endpoint)")
                for c in draft.destinations {
                    for action in [NetworkAction.block, .ask] {
                        let label = "\(process.path) \(endpoint) \(c.kind) \(action) \(direction)"
                        let rule = draft.rule(c, action: action, in: nil)
                        assertRoundTrips(draft.newPolicy(id: policyID(30), name: draft.appName, rule: rule), label)

                        // Adding to a policy that already has the same rule must still yield a valid policy.
                        var existing = draft.newPolicy(id: policyID(31), name: "Existing", rule: rule)
                        existing.networkRules.append(draft.rule(c, action: action, in: existing))
                        existing.networkRules.append(draft.rule(c, action: action, in: existing))
                        assertRoundTrips(existing, "\(label) (added twice)")
                        #expect(Set(existing.networkRules.map(\.id)).count == 3, "\(label)")
                    }
                }
            }
        }
    }
}

@Test func platformDraftWithoutAcknowledgeWouldFailValidationButNewPolicySetsIt() throws {
    let platform = draftIdentity(signingID: "com.apple.curl", platform: true, path: "/usr/bin/curl")
    let draft = try makeDraft("api.example.com", process: platform)
    let rule = draft.rule(try choice(draft, .host), action: .block, in: nil)
    var policy = draft.newPolicy(id: policyID(32), name: "curl", rule: rule)
    #expect(throws: (any Error).self) {
        policy.acknowledgePlatform = false
        _ = try PolicyCodec.decode(try PolicyCodec.encode(policy))
    }
}

@Test func ipChoicesAreContainingNetworksProperty() throws {
    var rng = SeededGenerator(seed: 0x5EED_0001)
    func hex(_ v: UInt16) -> String { String(v, radix: 16) }
    for i in 0..<300 {
        let text: String
        if i % 2 == 0 {
            text = (0..<4).map { _ in String(Int.random(in: 0...255, using: &rng)) }.joined(separator: ".")
        } else {
            text = (0..<8).map { _ in hex(rng.chance(30) ? 0 : UInt16.random(in: 0...UInt16.max, using: &rng)) }
                .joined(separator: ":")
        }
        let seedInfo = "seed 0x5EED0001 iteration \(i) endpoint \(text)"
        let ip = try #require(IPAddress(text), "\(seedInfo)")
        let draft = try #require(RuleDraft(key: draftKey(text)), "\(seedInfo)")
        #expect(draft.destinations.map(\.kind) == [.address, .network], "\(seedInfo)")
        let isV4 = ip.bytes.count == 4

        let addressText = try #require(draft.destinations[0].dest.cidrs.first, "\(seedInfo)")
        #expect(addressText == "\(ip)/\(isV4 ? 32 : 128)", "\(seedInfo)")

        let networkText = try #require(draft.destinations[1].dest.cidrs.first, "\(seedInfo)")
        let parts = networkText.split(separator: "/").map(String.init)
        #expect(parts.count == 2 && parts[1] == (isV4 ? "24" : "64"), "\(seedInfo): \(networkText)")
        let networkIP = try #require(IPAddress(parts[0]), "\(seedInfo): \(networkText)")
        let prefixBytes = isV4 ? 3 : 8
        #expect(networkIP.bytes.count == ip.bytes.count, "\(seedInfo): \(networkText)")
        #expect(Array(networkIP.bytes.prefix(prefixBytes)) == Array(ip.bytes.prefix(prefixBytes)), "\(seedInfo): \(networkText)")
        #expect(networkIP.bytes.dropFirst(prefixBytes).allSatisfy { $0 == 0 }, "\(seedInfo): \(networkText)")
        #expect("\(networkIP)" == parts[0], "not canonical: \(seedInfo): \(networkText)")

        let network = try #require(CIDR(networkText), "\(seedInfo)")
        #expect(network.contains(ip), "\(seedInfo): \(networkText)")
        var inside = ip.bytes
        inside[inside.count - 1] ^= 0xff
        #expect(network.contains(try #require(IPAddress(bytes: inside))), "\(seedInfo)")
        var outside = ip.bytes
        outside[prefixBytes - 1] ^= 0x01
        #expect(!network.contains(try #require(IPAddress(bytes: outside))), "\(seedInfo)")

        let host = try #require(CIDR(addressText), "\(seedInfo)")
        #expect(host.contains(ip), "\(seedInfo)")
        #expect(!host.contains(try #require(IPAddress(bytes: inside))), "\(seedInfo)")

        let rule = draft.rule(draft.destinations[1], action: .block, in: nil)
        assertRoundTrips(draft.newPolicy(id: policyID(33), name: "p", rule: rule), seedInfo)
    }
}

private extension IPAddress {
    init?(bytes: [UInt8]) {
        let text: String
        if bytes.count == 4 {
            text = bytes.map(String.init).joined(separator: ".")
        } else {
            text = stride(from: 0, to: 16, by: 2)
                .map { String(UInt16(bytes[$0]) << 8 | UInt16(bytes[$0 + 1]), radix: 16) }.joined(separator: ":")
        }
        self.init(text)
    }
}

// MARK: Shared target entry

private func sharedEntryIdentities() -> [(label: String, process: ProcessIdentity, app: ProcessIdentity?)] {
    let platform = draftIdentity(signingID: "com.apple.curl", platform: true, path: "/usr/bin/curl")
    return [
        ("signed", fooApp, nil),
        ("platform", platform, nil),
        ("unsigned path", draftIdentity(path: "/usr/local/bin/tool", cdhash: "abcdef"), nil),
        ("signing id without team", draftIdentity(signingID: "com.x.tool", path: "/opt/x/tool"), nil),
        ("platform without signing id", draftIdentity(platform: true, path: "/usr/libexec/tool"), nil),
        ("signed without path", draftIdentity(signingID: "com.x.tool", teamID: draftTeam), nil),
        ("helper with app", fooHelper, fooApp),
        ("helper without app", fooHelper, nil),
    ]
}

@Test func identityTargetEntryFollowsPlatformSignedPathOrder() {
    #expect(draftIdentity(signingID: "com.apple.curl", platform: true, path: "/usr/bin/curl").targetEntry
        == .platform(signingID: "com.apple.curl"))
    #expect(draftIdentity(signingID: "com.apple.curl", teamID: draftTeam, platform: true, path: "/usr/bin/curl").targetEntry
        == .platform(signingID: "com.apple.curl"))
    #expect(fooApp.targetEntry == .signed(signingID: "com.foo.app", teamID: draftTeam))
    #expect(draftIdentity(path: "/opt/tool", cdhash: "abcdef").targetEntry == .path("/opt/tool", cdhash: nil))
    #expect(draftIdentity(signingID: "com.x.tool", teamID: "", path: "/opt/x/tool").targetEntry == .path("/opt/x/tool", cdhash: nil))
    #expect(draftIdentity(signingID: "com.x.tool").targetEntry == nil)
    #expect(draftIdentity(signingID: "", teamID: draftTeam).targetEntry == nil)
    #expect(ProcessIdentity.unknown(uid: 501).targetEntry == nil)
}

@Test func networkAndFileDraftsPickTheSameTargetEntry() throws {
    for (label, process, app) in sharedEntryIdentities() {
        let network = RuleDraft(key: draftKey("api.example.com", process: process, app: app))
        let file = FileRuleDraft(
            key: FileKey(origin: FlowOrigin(process: process, app: app), path: "/tmp/a", op: .read), home: nil)
        #expect(network?.targetEntry == file?.targetEntry, "\(label)")
        #expect(network?.targetEntry == (app ?? process).targetEntry, "\(label)")
        #expect(network?.appName == file?.appName, "\(label)")
    }
}
