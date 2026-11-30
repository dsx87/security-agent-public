import Foundation
import PolicyModel

// This file imports only PolicyModel on purpose: it can be compiled and checked without the engine.

/// A stable UUID per small integer, so a test can give the policy named "A" a larger id than "B".
func testUUID(_ n: Int) -> UUID {
    UUID(uuid: (
        0x5E, 0x57, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0,
        UInt8(truncatingIfNeeded: n >> 8), UInt8(truncatingIfNeeded: n)))
}

// MARK: - JSON builders

/// Builds policy JSON from string pieces; every policy built here is passed through `PolicyCodec.decode`,
/// because `Policy` has no public memberwise initialiser.
enum PolicyJSON {
    static let chromeMatch = #"{"signing_id":"com.google.Chrome","team_id":"EQHXZ8M8AV"}"#
    static let curlMatch = #"{"signing_id":"com.apple.curl","platform":true}"#

    /// Escapes like a JSON encoder, so NUL, quotes and control characters survive into the document.
    static func quoted(_ s: String) -> String {
        (try? JSONEncoder().encode(s)).flatMap { String(data: $0, encoding: .utf8) } ?? "\"\""
    }
    static func list(_ items: [String]) -> String { "[" + items.map(quoted).joined(separator: ",") + "]" }

    static func pathMatch(_ path: String, cdhash: String? = nil) -> String {
        guard let cdhash else { return #"{"path":\#(quoted(path))}"# }
        return #"{"path":\#(quoted(path)),"cdhash":\#(quoted(cdhash))}"#
    }

    static func policy(
        n: Int, name: String, enabled: Bool = true, acknowledgePlatform: Bool = false,
        matches: [String] = [chromeMatch], rules: [String]
    ) -> Data {
        let fields = [
            #""schema_version":1"#,
            #""id":\#(quoted(testUUID(n).uuidString))"#,
            #""name":\#(quoted(name))"#,
            #""enabled":\#(enabled)"#,
            #""acknowledge_platform":\#(acknowledgePlatform)"#,
            #""target":{"match":[\#(matches.joined(separator: ","))]}"#,
            #""file_rules":[]"#,
            #""network_rules":[\#(rules.joined(separator: ","))]"#,
        ]
        return Data(("{" + fields.joined(separator: ",") + "}").utf8)
    }

    static func except(hosts: [String] = [], cidrs: [String] = [], ports: [Int] = []) -> String {
        #"{"hosts":\#(list(hosts)),"cidrs":\#(list(cidrs)),"ports":[\#(ports.map(String.init).joined(separator: ","))]}"#
    }

    static func ask(timeout: Int = 30, default answer: String = "block") -> String {
        #"{"timeout_s":\#(timeout),"default":\#(quoted(answer))}"#
    }

    static func rule(
        id: String, hosts: [String] = [], cidrs: [String] = [], ports: [Int] = [], proto: String? = nil,
        except: String? = nil, direction: String? = nil, action: String = "block", ask: String? = nil,
        audit: Bool? = nil
    ) -> String {
        var dest = [
            #""hosts":\#(list(hosts))"#,
            #""cidrs":\#(list(cidrs))"#,
            #""ports":[\#(ports.map(String.init).joined(separator: ","))]"#,
        ]
        if let proto { dest.append(#""protocol":\#(quoted(proto))"#) }
        var fields = [
            #""id":\#(quoted(id))"#,
            #""dest":{\#(dest.joined(separator: ","))}"#,
            #""action":\#(quoted(action))"#,
        ]
        if let except { fields.append(#""except":\#(except)"#) }
        if let direction { fields.append(#""direction":\#(quoted(direction))"#) }
        if let ask { fields.append(#""ask":\#(ask)"#) }
        if let audit { fields.append(#""audit":\#(audit)"#) }
        return "{" + fields.joined(separator: ",") + "}"
    }
}

func makePolicy(
    n: Int, name: String, enabled: Bool = true, acknowledgePlatform: Bool = false,
    matches: [String] = [PolicyJSON.chromeMatch], rules: [String]
) throws -> Policy {
    try PolicyCodec.decode(PolicyJSON.policy(
        n: n, name: name, enabled: enabled, acknowledgePlatform: acknowledgePlatform, matches: matches, rules: rules))
}

// MARK: - Seeded randomness

/// SplitMix64: tiny and fully deterministic, so a failing seed replays exactly.
struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

extension SeededGenerator {
    mutating func pick<T>(_ items: [T]) -> T { items[Int.random(in: 0..<items.count, using: &self)] }
    mutating func subset<T>(_ items: [T], max: Int) -> [T] {
        Array(items.shuffled(using: &self).prefix(Int.random(in: 0...max, using: &self)))
    }
    mutating func chance(_ percent: Int) -> Bool { Int.random(in: 0..<100, using: &self) < percent }
}

// MARK: - Random policies

struct RuleSpec {
    var id: String
    var hosts: [String]
    var cidrs: [String]
    var ports: [Int]
    var proto: String?
    var direction: String?
    var except: String?
    var action: String
    var ask: String?
    var audit: Bool
}

struct PolicySpec {
    var n: Int
    var name: String
    var enabled: Bool
    var matches: [String]
    var rules: [RuleSpec]

    /// `forceAudit` overrides every rule's own flag, so the same random policy can be rendered enforcing or audit-only.
    func render(forceAudit: Bool? = nil) throws -> Policy {
        try makePolicy(
            n: n, name: name, enabled: enabled, acknowledgePlatform: true, matches: matches,
            rules: rules.map {
                PolicyJSON.rule(
                    id: $0.id, hosts: $0.hosts, cidrs: $0.cidrs, ports: $0.ports, proto: $0.proto,
                    except: $0.except, direction: $0.direction, action: $0.action, ask: $0.ask,
                    audit: forceAudit ?? $0.audit)
            })
    }
}

enum RandomPools {
    static let policyNames = ["Alpha", "Bravo", "Charlie", "Delta", "Echo"]
    static let hosts = ["*", "example.com", "*.example.com", "*.slack.com", "Other.org"]
    static let cidrs = ["0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "1.1.1.1/32", "2001:db8::/32", "::/0"]
    static let ports = [22, 53, 80, 443, 8080, 65535]
    static let matches = [
        PolicyJSON.chromeMatch,
        PolicyJSON.curlMatch,
        PolicyJSON.pathMatch("/opt/tool"),
        PolicyJSON.pathMatch("/opt/tool", cdhash: "0123456789abcdef0123456789abcdef01234567"),
    ]
}

/// One to four policies with distinct names and ids, up to four rules each, rule ids unique and declared in random order.
func randomPolicySpecs(using rng: inout SeededGenerator) -> [PolicySpec] {
    let names = RandomPools.policyNames.shuffled(using: &rng)
    return (0..<Int.random(in: 1...4, using: &rng)).map { index in
        let ruleIDs = (1...Int.random(in: 1...4, using: &rng)).map { "r\($0)" }.shuffled(using: &rng)
        let rules = ruleIDs.map { id -> RuleSpec in
            var except: String?
            if rng.chance(30) {
                let h = rng.subset(RandomPools.hosts, max: 1)
                let c = rng.subset(RandomPools.cidrs, max: 1)
                var p = rng.subset(RandomPools.ports, max: 1)
                if h.isEmpty && c.isEmpty && p.isEmpty { p = [rng.pick(RandomPools.ports)] }
                except = PolicyJSON.except(hosts: h, cidrs: c, ports: p)
            }
            let isAsk = rng.chance(40)
            return RuleSpec(
                id: id,
                hosts: rng.subset(RandomPools.hosts, max: 2),
                cidrs: rng.subset(RandomPools.cidrs, max: 2),
                ports: rng.subset(RandomPools.ports, max: 2),
                proto: rng.pick([nil, "tcp", "udp", "any"]),
                direction: rng.pick([nil, "outbound", "inbound", "any"]),
                except: except,
                action: isAsk ? "ask" : "block",
                ask: isAsk ? PolicyJSON.ask(timeout: Int.random(in: 5...60, using: &rng), default: rng.pick(["block", "allow"])) : nil,
                audit: rng.chance(50))
        }
        var matches = rng.subset(RandomPools.matches, max: 2)
        if matches.isEmpty { matches = [PolicyJSON.chromeMatch] }
        return PolicySpec(n: index + 1, name: names[index], enabled: rng.chance(85), matches: matches, rules: rules)
    }
}
