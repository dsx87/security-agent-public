import Foundation
import PolicyModel
import Testing

// MARK: - Decoding the spec example

@Test func decodesBaseSpecExample() throws {
    let p = try PolicyCodec.decode(fixture("base-spec-example"))

    #expect(p.schemaVersion == 1)
    #expect(p.id == UUID(uuidString: "6f1c2e0a-5b3d-4e7a-9c11-2a8b7d4f0e33"))
    #expect(p.name == "Slack: no finance docs, no trackers")
    #expect(p.revision == 7)
    #expect(p.enabled)
    #expect(p.acknowledgePlatform)
    #expect(p.target.match == [
        .signed(signingID: "com.tinyspeck.slackmacgap", teamID: "BQR82RBBHL"),
        .platform(signingID: "com.apple.curl"),
        .path("/opt/tools/unsigned-bin", cdhash: "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"),
    ])
    #expect(p.target.match.contains(.platform(signingID: "com.apple.curl")))

    #expect(p.fileRules.count == 1)
    let f = p.fileRules[0]
    #expect(f.id == "r1")
    #expect(f.paths == ["~/Documents/finance/**"])
    #expect(f.except == ["~/Documents/finance/public/**"])
    #expect(f.ops == [.read, .write, .create, .delete, .rename])
    #expect(f.action == .block)
    #expect(f.audit)

    #expect(p.networkRules.count == 1)
    let n = p.networkRules[0]
    #expect(n.id == "r2")
    #expect(n.dest.hosts == ["*"])
    #expect(n.dest.cidrs.isEmpty)
    #expect(n.dest.ports.isEmpty)
    #expect(n.dest.transport == .any)
    #expect(n.except?.hosts == ["*.slack.com", "*.slack-edge.com"])
    #expect(n.except?.cidrs == [])
    #expect(n.except?.ports == [])
    #expect(n.direction == .outbound)
    #expect(n.action == .ask)
    #expect(n.ask == AskSettings(timeoutSeconds: 30, defaultAnswer: .block))
    #expect(!n.audit)
}

@Test func appliesDefaults() throws {
    let p = try PolicyCodec.decode(fixture("minimal"))

    #expect(p.enabled)
    #expect(!p.acknowledgePlatform)
    #expect(p.revision == 1)

    let f = p.fileRules[0]
    #expect(f.except == [])
    #expect(f.audit)

    let n = p.networkRules[0]
    #expect(!n.audit)
    #expect(n.direction == .outbound)
    #expect(n.dest.transport == .any)
    #expect(n.dest.ports == [])
    #expect(n.dest.cidrs == [])
    #expect(n.except == nil)
    #expect(n.ask == nil)

    let cidrOnly = p.networkRules[1]
    #expect(cidrOnly.dest.hosts == [])
    #expect(cidrOnly.dest.cidrs == ["10.0.0.0/8"])
}

@Test func fileRuleWithoutAuditKeyIsEnforcingAndRejected() {
    let data = PolicyJSON.policy(fileRules: [PolicyJSON.fileRule(audit: nil)])
    expectInvalid(data, [.fileRuleMustBeAudit(rule: "r1")])
}

@Test func decodesEveryEnumValue() throws {
    let data = PolicyJSON.policy(
        fileRules: [PolicyJSON.fileRule(ops: ["read", "write", "create", "delete", "rename", "exec"])],
        networkRules: [
            PolicyJSON.networkRule(id: "n1", dest: PolicyJSON.dest(proto: "tcp"), direction: "inbound"),
            PolicyJSON.networkRule(id: "n2", dest: PolicyJSON.dest(proto: "udp"), direction: "any"),
            PolicyJSON.networkRule(
                id: "n3", direction: "outbound", action: "ask", ask: PolicyJSON.ask(timeout: 10, default: "allow")),
        ])
    let p = try #require(expectAccepted(data))
    #expect(p.fileRules[0].ops == [.read, .write, .create, .delete, .rename, .exec])
    #expect(p.networkRules.map(\.dest.transport) == [.tcp, .udp, .any])
    #expect(p.networkRules.map(\.direction) == [.inbound, .any, .outbound])
    #expect(p.networkRules[2].ask == AskSettings(timeoutSeconds: 10, defaultAnswer: .allow))
}

@Test func decodesPathMatchWithAndWithoutCdhash() throws {
    let data = PolicyJSON.policy(matches: [
        #"{"path":"/usr/local/bin/tool"}"#,
        #"{"path":"/opt/x","cdhash":"0123456789abcdef0123456789abcdef01234567"}"#,
    ])
    let p = try #require(expectAccepted(data))
    #expect(p.target.match == [
        .path("/usr/local/bin/tool", cdhash: nil),
        .path("/opt/x", cdhash: "0123456789abcdef0123456789abcdef01234567"),
    ])
}

@Test func ignoresUnknownKeysAndLockedFalse() throws {
    let plain = PolicyJSON.policy()
    let noisy = Data(#"""
    {"schema_version":1,"id":"0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f","name":"Test policy",
     "future_top":{"a":[1,2,3]},"locked":false,"origin":"local",
     "target":{"future":1,"match":[{"signing_id":"com.example.app","team_id":"ABCDE12345","future":"x"}]},
     "file_rules":[{"id":"r1","paths":["~/Documents/**"],"ops":["read"],"action":"block","audit":true,
        "future":null,"user_note":{"mode":"silent"}}],
     "network_rules":[{"id":"r2","dest":{"hosts":["example.com"],"cidrs":[],"ports":[],"future":0},
        "action":"block","future":[],"user_note":{"mode":"banner","message":"hi"}}]}
    """#.utf8)
    let a = try #require(expectAccepted(plain))
    let b = try #require(expectAccepted(noisy))
    #expect(a == b)
}

// MARK: - Round trip and wire format

@Test(arguments: ["base-spec-example", "minimal", "rich"])
func roundTripsThroughEncode(name: String) throws {
    let data = try name == "rich" ? richPolicy : fixture(name)
    let first = try PolicyCodec.decode(data)
    let second = try PolicyCodec.decode(PolicyCodec.encode(first))
    #expect(second == first)
}

@Test func encodeIsDeterministicAndStable() throws {
    let p = try PolicyCodec.decode(fixture("base-spec-example"))
    let once = try PolicyCodec.encode(p)
    let twice = try PolicyCodec.encode(p)
    #expect(once == twice)
    let reencoded = try PolicyCodec.encode(PolicyCodec.decode(once))
    #expect(reencoded == once)
}

@Test func encodeEmitsPrettySortedSnakeCaseKeys() throws {
    let p = try PolicyCodec.decode(fixture("base-spec-example"))
    let data = try PolicyCodec.encode(p)
    let text = try #require(String(data: data, encoding: .utf8))

    #expect(text.contains("\n  \""), "output is not pretty-printed")
    let topLevel = ["acknowledge_platform", "enabled", "file_rules", "id", "name", "network_rules",
                    "revision", "schema_version", "target"]
    let positions = topLevel.map { key in text.range(of: "\n  \"\(key)\"")?.lowerBound }
    #expect(!positions.contains(where: { $0 == nil }), "a top-level key is missing: \(topLevel)")
    let ordered = positions.compactMap { $0 }
    #expect(ordered == ordered.sorted(), "top-level keys are not sorted")
}

@Test func encodeUsesSpecJSONShape() throws {
    let p = try PolicyCodec.decode(fixture("base-spec-example"))
    let object = try #require(
        try JSONSerialization.jsonObject(with: PolicyCodec.encode(p)) as? [String: Any])

    #expect(object["schema_version"] as? Int == 1)
    #expect(object["revision"] as? Int == 7)
    #expect(object["acknowledge_platform"] as? Bool == true)
    #expect((object["id"] as? String)?.lowercased() == "6f1c2e0a-5b3d-4e7a-9c11-2a8b7d4f0e33")

    let target = try #require(object["target"] as? [String: Any])
    let match = try #require(target["match"] as? [[String: Any]])
    #expect(match.count == 3)
    #expect(match[0]["signing_id"] as? String == "com.tinyspeck.slackmacgap")
    #expect(match[0]["team_id"] as? String == "BQR82RBBHL")
    #expect(match[1]["signing_id"] as? String == "com.apple.curl")
    #expect(match[1]["platform"] as? Bool == true)
    #expect(match[1]["team_id"] == nil)
    #expect(match[2]["path"] as? String == "/opt/tools/unsigned-bin")
    #expect(match[2]["cdhash"] as? String == "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678")

    let fileRules = try #require(object["file_rules"] as? [[String: Any]])
    #expect(fileRules[0]["ops"] as? [String] == ["read", "write", "create", "delete", "rename"])
    #expect(fileRules[0]["action"] as? String == "block")
    #expect(fileRules[0]["audit"] as? Bool == true)

    let networkRules = try #require(object["network_rules"] as? [[String: Any]])
    let rule = networkRules[0]
    let dest = try #require(rule["dest"] as? [String: Any])
    #expect(dest["protocol"] as? String == "any")
    #expect(dest["hosts"] as? [String] == ["*"])
    let ask = try #require(rule["ask"] as? [String: Any])
    #expect(ask["timeout_s"] as? Int == 30)
    #expect(ask["default"] as? String == "block")
    #expect(rule["direction"] as? String == "outbound")
    #expect(rule["action"] as? String == "ask")

    func collectKeys(_ value: Any) -> [String] {
        if let dict = value as? [String: Any] {
            return dict.keys.flatMap { [$0] + collectKeys(dict[$0] as Any) }
        }
        if let array = value as? [Any] { return array.flatMap(collectKeys) }
        return []
    }
    let camelCased = collectKeys(object).filter { $0.contains(where: \.isUppercase) }
    #expect(camelCased.isEmpty, "keys are not snake_case: \(camelCased)")
}

// MARK: - Memberwise initializers

@Test func memberwiseInitEncodesLikeDecoded() throws {
    let file = try JSONDecoder().decode(
        FileRule.self, from: Data(PolicyJSON.fileRule(id: "r1", paths: ["~/Documents/**"], ops: ["read"]).utf8))
    let built = Policy(
        id: UUID(uuidString: "0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f")!,
        name: "Test policy",
        target: Target(match: [.signed(signingID: "com.example.app", teamID: "ABCDE12345")]),
        fileRules: [file],
        networkRules: [NetworkRule(id: "r2", dest: Destination(hosts: ["example.com"]), action: .block)])

    let roundTripped = try PolicyCodec.decode(PolicyCodec.encode(built))
    #expect(roundTripped == built)
    #expect(try PolicyCodec.decode(PolicyJSON.policy()) == built, "memberwise defaults differ from decoding defaults")
}

@Test func memberwiseInitDefaultsMatchDecodingDefaults() throws {
    let p = Policy(
        id: UUID(uuidString: "0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f")!, name: "n",
        target: Target(match: [.signed(signingID: "a", teamID: "B")]))
    #expect(p.schemaVersion == 1)
    #expect(p.revision == 1)
    #expect(p.enabled)
    #expect(!p.acknowledgePlatform)
    #expect(p.fileRules.isEmpty)
    #expect(p.networkRules.isEmpty)

    let n = NetworkRule(id: "r", dest: Destination(), action: .block)
    #expect(n.direction == .outbound)
    #expect(!n.audit)
    #expect(n.except == nil)
    #expect(n.ask == nil)

    let d = Destination()
    #expect(d.hosts.isEmpty && d.cidrs.isEmpty && d.ports.isEmpty)
    #expect(d.transport == .any)

    let e = DestinationException()
    #expect(e.hosts.isEmpty && e.cidrs.isEmpty && e.ports.isEmpty)
}

@Test func memberwiseInitWithEveryFieldSetRoundTrips() throws {
    let file = try JSONDecoder().decode(
        FileRule.self, from: Data(PolicyJSON.fileRule(id: "f1", paths: ["~/a/**"], except: ["~/a/ok/**"], ops: ["read", "exec"]).utf8))
    let rule = NetworkRule(
        id: "n1",
        dest: Destination(hosts: ["*.example.com"], cidrs: ["10.0.0.0/8"], ports: [80, 443], transport: .udp),
        except: DestinationException(hosts: ["a.example.com"], cidrs: ["10.1.0.0/16"], ports: [8080]),
        direction: .inbound, action: .ask, ask: AskSettings(timeoutSeconds: 5, defaultAnswer: .allow), audit: true)
    let built = Policy(
        id: UUID(uuidString: "6f1c2e0a-5b3d-4e7a-9c11-2a8b7d4f0e33")!, name: "Full", revision: 42, enabled: false,
        acknowledgePlatform: true,
        target: Target(match: [.platform(signingID: "com.apple.curl"), .path("/opt/x", cdhash: nil)]),
        fileRules: [file], networkRules: [rule])
    #expect(try PolicyCodec.decode(PolicyCodec.encode(built)) == built)
}

// MARK: - Rejection table

@Test(arguments: [
    ("too-large", PolicyDecodeError.tooLarge),
    ("not-json", .malformed("")),
    ("invalid-utf8", .malformed("")),
    ("locked", .invalid([.unsupported("locked")])),
    ("fence-target", .invalid([.unsupported("fence target")])),
    ("alert-action", .invalid([.unsupported("alert action")])),
    ("file-rule-enforcing", .invalid([.fileRuleMustBeAudit(rule: "r1")])),
    ("ask-no-settings", .invalid([.askSettingsMissing(rule: "r2")])),
    ("ask-timeout-61", .invalid([.askTimeoutOutOfRange(rule: "r2", 61)])),
    ("ask-timeout-4", .invalid([.askTimeoutOutOfRange(rule: "r2", 4)])),
    ("duplicate-rule-id", .invalid([.duplicateRuleID("r1")])),
    ("platform-unacknowledged", .invalid([.platformNotAcknowledged])),
    ("bad-cidr", .invalid([.invalidCIDR(rule: "r2", "10.0.0.0/33")])),
    ("bad-port", .invalid([.invalidPort(rule: "r2", 70000)])),
    ("bad-host", .invalid([.invalidHostPattern(rule: "r2", "ex*ample.com")])),
    ("empty-except", .invalid([.emptyException(rule: "r2")])),
    ("bad-glob", .invalid([.invalidGlob(rule: "r1", "a/***/b")])),
    ("schema-2", .invalid([.unsupportedSchemaVersion(2)])),
])
func rejectsMalformedPolicies(name: String, expected: PolicyDecodeError) throws {
    let data = try fixture(name)
    switch decodeOutcome(data) {
    case .success:
        Issue.record("\(name): expected \(expected), but the policy was accepted")
    case .failure(let actual):
        #expect(sameCase(actual, expected), "\(name): expected \(expected), got \(actual)")
    }
}

// MARK: - Size limit

@Test func maxBytesIsOneMebibyte() {
    #expect(PolicyCodec.maxBytes == 1_048_576)
}

@Test func acceptsInputOfExactlyMaxBytes() throws {
    var data = PolicyJSON.policy()
    data.append(Data(repeating: 0x20, count: PolicyCodec.maxBytes - data.count))
    #expect(data.count == PolicyCodec.maxBytes)
    expectAccepted(data)
}

@Test func rejectsValidPolicyOneByteOverMaxBytesAsTooLarge() {
    var data = PolicyJSON.policy()
    data.append(Data(repeating: 0x20, count: PolicyCodec.maxBytes + 1 - data.count))
    #expect(data.count == PolicyCodec.maxBytes + 1)
    switch decodeOutcome(data) {
    case .success: Issue.record("an oversize policy was accepted")
    case .failure(let error): #expect(sameCase(error, .tooLarge), "got \(error)")
    }
}

// MARK: - Malformed shapes (always .malformed)

@Test(arguments: [
    "",
    "   ",
    "null",
    "42",
    "\"policy\"",
    "[]",
    "{}",
    "{",
    #"{"schema_version":1"#,
])
func rejectsNonPolicyDocumentsAsMalformed(text: String) {
    expectMalformed(Data(text.utf8))
}

@Test func rejectsDeeplyNestedInputWithoutCrashing() {
    let depth = 20_000
    let text = String(repeating: "[", count: depth) + String(repeating: "]", count: depth)
    expectMalformed(Data(text.utf8))
    let objects = String(repeating: #"{"a":"#, count: depth) + "1" + String(repeating: "}", count: depth)
    expectMalformed(Data(objects.utf8))
}

@Test(arguments: [
    #""enabled":"yes""#,
    #""revision":"3""#,
    #""revision":1.5"#,
    #""acknowledge_platform":"true""#,
])
func rejectsWrongTypedTopLevelFieldAsMalformed(extra: String) {
    expectMalformed(PolicyJSON.policy(extraTopLevel: extra))
}

@Test(arguments: [#""1""#, "1.5", "null", "[]"])
func rejectsWrongTypedSchemaVersionAsMalformed(schemaVersion: String) {
    expectMalformed(PolicyJSON.policy(schemaVersion: schemaVersion))
}

@Test func rejectsIDThatIsNotAUUIDAsMalformed() throws {
    let text = try #require(String(data: PolicyJSON.policy(), encoding: .utf8))
    let broken = text.replacingOccurrences(
        of: "0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f", with: "not-a-uuid")
    #expect(broken != text)
    expectMalformed(Data(broken.utf8))
}

@Test(arguments: [
    #""target":[]"#,
    #""target":{"match":"all"}"#,
    #""target":{"match":[1]}"#,
])
func rejectsWrongTypedTargetAsMalformed(target: String) throws {
    let text = try #require(String(data: PolicyJSON.policy(), encoding: .utf8))
    let original = #""target":{"match":[\#(PolicyJSON.signedMatch)]}"#
    let broken = text.replacingOccurrences(of: original, with: target)
    #expect(broken != text)
    expectMalformed(Data(broken.utf8))
}

@Test(arguments: [
    ("action", "teleport"),
    ("direction", "sideways"),
    ("protocol", "icmp"),
    ("default", "maybe"),
    ("op", "chmod"),
    ("file-action", "alert"),
])
func rejectsUnknownEnumValues(kind: String, value: String) {
    let ask = PolicyJSON.ask(timeout: 30, default: kind == "default" ? value : "block")
    let data = PolicyJSON.policy(
        fileRules: [PolicyJSON.fileRule(
            ops: [kind == "op" ? value : "read"], action: kind == "file-action" ? value : "block")],
        networkRules: [PolicyJSON.networkRule(
            dest: PolicyJSON.dest(proto: kind == "protocol" ? value : "tcp"),
            direction: kind == "direction" ? value : "outbound",
            action: kind == "action" ? value : "ask",
            ask: ask)])
    expectRejected(data)
}

@Test func rejectsPortThatOverflowsInt() {
    let data = Data(PolicyJSON.policy(
        networkRules: [PolicyJSON.networkRule(dest: #"{"hosts":["example.com"],"ports":[99999999999999999999]}"#)]
    ))
    expectMalformed(data)
}

@Test func rejectsPortsGivenAsStringsOrFractions() {
    for ports in [#"["443"]"#, "[443.5]", "[true]", "[null]"] {
        let data = PolicyJSON.policy(
            networkRules: [PolicyJSON.networkRule(dest: #"{"hosts":["example.com"],"ports":\#(ports)}"#)])
        expectMalformed(data)
    }
}

@Test func rejectsMissingRequiredFields() {
    let withoutID = #"{"schema_version":1,"name":"x","target":{"match":[{"signing_id":"a","team_id":"B"}]},"file_rules":[],"network_rules":[]}"#
    let withoutSchema = #"{"id":"0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f","name":"x","target":{"match":[{"signing_id":"a","team_id":"B"}]},"file_rules":[],"network_rules":[]}"#
    let withoutTarget = #"{"schema_version":1,"id":"0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f","name":"x","file_rules":[],"network_rules":[]}"#
    for text in [withoutID, withoutSchema, withoutTarget] {
        expectRejected(Data(text.utf8))
    }
}

@Test(arguments: [
    #"{"signing_id":"com.example.app"}"#,
    #"{"team_id":"ABCDE12345"}"#,
    #"{}"#,
    #"{"path":7}"#,
    #"{"cdhash":"abcd"}"#,
])
func rejectsMatchEntryThatIdentifiesNothing(entry: String) {
    let data = PolicyJSON.policy(matches: [PolicyJSON.signedMatch, entry])
    expectRejected(data)
}

// MARK: - Fuzz

@Test func mutatedInputNeverCrashes() throws {
    let seed: UInt64 = 0x5EC0_7E57_2026_1130
    let corpusNames = [
        "base-spec-example", "minimal", "locked", "fence-target", "alert-action",
        "file-rule-enforcing", "ask-no-settings", "ask-timeout-61", "ask-timeout-4",
        "duplicate-rule-id", "platform-unacknowledged", "bad-cidr", "bad-port", "bad-host",
        "empty-except", "bad-glob", "schema-2", "invalid-utf8",
    ]
    let corpus = try corpusNames.map { try fixture($0) }
    var rng = SeededGenerator(seed: seed)
    var accepted = 0
    var rejected = 0

    for iteration in 0..<10_000 {
        let base = corpus[Int.random(in: 0..<corpus.count, using: &rng)]
        let mutant = mutate(base, corpus: corpus, using: &rng)
        var label: String {
            "seed=\(seed) iteration=\(iteration) mutant=\(String(decoding: mutant, as: UTF8.self))"
        }

        switch decodeOutcome(mutant) {
        case .failure(let error):
            rejected += 1
            if case .invalid(let errors) = error, errors.isEmpty {
                Issue.record("`.invalid` with no errors. \(label)")
                return
            }
            if case .tooLarge = error, mutant.count <= PolicyCodec.maxBytes {
                Issue.record("`.tooLarge` for \(mutant.count) bytes. \(label)")
                return
            }
        case .success(let policy):
            accepted += 1
            if let problem = invariantViolation(in: policy) {
                Issue.record("accepted a policy that breaks the rules: \(problem). \(label)")
                return
            }
            do {
                let again = try PolicyCodec.decode(PolicyCodec.encode(policy))
                if again != policy {
                    Issue.record("encode/decode round trip changed the policy. \(label)")
                    return
                }
            } catch {
                Issue.record("accepted policy failed to round-trip: \(error). \(label)")
                return
            }
        }
    }
    #expect(accepted > 0, "seed=\(seed): no mutant was accepted, so the accept path is not fuzzed")
    #expect(rejected > 0, "seed=\(seed): no mutant was rejected, so the mutations are too weak")
}

// MARK: - Encode limits and slashes

/// A compact valid policy whose single file rule lists `count` 20-character paths.
/// Each path costs 23 bytes compact and about 10 more once pretty-printed.
private func policyWithManyPaths(_ count: Int) -> Data {
    let paths = (0..<count).map { String(format: "/tmp/p%014d", $0) }
    return PolicyJSON.policy(fileRules: [PolicyJSON.fileRule(paths: paths)], networkRules: [])
}

@Test func encodeThrowsTooLargeWhenPrettyOutputExceedsMaxBytes() throws {
    let compact = policyWithManyPaths(40_000)
    #expect(compact.count < PolicyCodec.maxBytes, "the compact input must itself be decodable")
    let policy = try PolicyCodec.decode(compact)
    #expect(throws: PolicyEncodeError.tooLarge) { try PolicyCodec.encode(policy) }
}

@Test func encodeNeverReturnsDataThatDecodeWouldRejectOrChange() throws {
    var succeeded = 0
    var failed = 0
    for count in [1_000, 20_000, 30_000, 32_000, 34_000, 40_000] {
        let policy = try PolicyCodec.decode(policyWithManyPaths(count))
        do {
            let encoded = try PolicyCodec.encode(policy)
            succeeded += 1
            #expect(encoded.count <= PolicyCodec.maxBytes, "paths=\(count): encode returned \(encoded.count) bytes")
            #expect(try PolicyCodec.decode(encoded) == policy, "paths=\(count): decode(encode(p)) != p")
        } catch let error as PolicyEncodeError {
            failed += 1
            #expect(error == .tooLarge, "paths=\(count)")
        }
    }
    #expect(succeeded > 0, "the sweep never produced an encodable policy")
    #expect(failed > 0, "the sweep never crossed the size cap")
}

@Test func encodeWritesSlashesUnescaped() throws {
    let data = PolicyJSON.policy(
        matches: [#"{"path":"/Users/x/bin/tool","cdhash":"0123456789abcdef0123456789abcdef01234567"}"#],
        fileRules: [PolicyJSON.fileRule(paths: ["/Users/x/**"], except: ["~/Library/a/b"])])
    let policy = try PolicyCodec.decode(data)
    let text = try #require(String(data: PolicyCodec.encode(policy), encoding: .utf8))
    #expect(text.contains(#""/Users/x/bin/tool""#))
    #expect(text.contains(#""/Users/x/**""#))
    #expect(text.contains(#""~/Library/a/b""#))
    #expect(!text.contains(#"\/"#), "slashes are escaped in: \(text)")
}

@Test func encodeEscapesBackslashesAndQuotesAndRoundTrips() throws {
    let data = Data(#"""
    {"schema_version":1,"id":"0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f","name":"a \"quoted\" back\\slash",
     "target":{"match":[{"signing_id":"a","team_id":"B"}]},"file_rules":[],"network_rules":[]}
    """#.utf8)
    let policy = try PolicyCodec.decode(data)
    #expect(policy.name == #"a "quoted" back\slash"#)
    let encoded = try PolicyCodec.encode(policy)
    #expect(try PolicyCodec.decode(encoded) == policy)
}
