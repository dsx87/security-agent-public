import Foundation
import PolicyModel
import Testing

struct MissingFixture: Error { let name: String }

/// Loads `Fixtures/<name>.json`. `too-large` and `invalid-utf8` are built here:
/// one is 2 MiB of whitespace and the other needs bytes a text file cannot hold.
func fixture(_ name: String) throws -> Data {
    switch name {
    case "too-large":
        return Data(repeating: 0x20, count: 2 * 1024 * 1024)
    case "invalid-utf8":
        var data = Data(#"{"schema_version":1,"id":"0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f","name":""#.utf8)
        data.append(contentsOf: [0xFF, 0xFE, 0xC0, 0x80, 0xED, 0xA0, 0x80])
        data.append(Data(#"","target":{"match":[{"signing_id":"com.example.app","team_id":"ABCDE12345"}]},"file_rules":[],"network_rules":[]}"#.utf8))
        return data
    default:
        guard let url = Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures") else {
            throw MissingFixture(name: name)
        }
        return try Data(contentsOf: url)
    }
}

func decodeOutcome(_ data: Data) -> Result<Policy, PolicyDecodeError> {
    do {
        return .success(try PolicyCodec.decode(data))
    } catch {
        return .failure(error)
    }
}

/// `.malformed` compares by case only; `.invalid` compares its full error list.
func sameCase(_ a: PolicyDecodeError, _ b: PolicyDecodeError) -> Bool {
    switch (a, b) {
    case (.tooLarge, .tooLarge), (.malformed, .malformed): true
    case let (.invalid(x), .invalid(y)): x == y
    default: false
    }
}

@discardableResult
func expectAccepted(_ data: Data, sourceLocation: SourceLocation = #_sourceLocation) -> Policy? {
    switch decodeOutcome(data) {
    case .success(let policy): return policy
    case .failure(let error):
        Issue.record("expected the policy to be accepted, got \(error)", sourceLocation: sourceLocation)
        return nil
    }
}

func expectInvalid(
    _ data: Data, _ expected: [PolicyValidationError],
    sourceLocation: SourceLocation = #_sourceLocation
) {
    switch decodeOutcome(data) {
    case .success:
        Issue.record("expected .invalid(\(expected)), but the policy was accepted", sourceLocation: sourceLocation)
    case .failure(let error):
        #expect(sameCase(error, .invalid(expected)), "expected .invalid(\(expected)), got \(error)", sourceLocation: sourceLocation)
    }
}

func expectMalformed(_ data: Data, sourceLocation: SourceLocation = #_sourceLocation) {
    switch decodeOutcome(data) {
    case .success:
        Issue.record("expected .malformed, but the policy was accepted", sourceLocation: sourceLocation)
    case .failure(let error):
        #expect(sameCase(error, .malformed("")), "expected .malformed, got \(error)", sourceLocation: sourceLocation)
    }
}

/// Any rejection other than `.tooLarge` is fine; used where the spec does not say which case applies.
func expectRejected(_ data: Data, sourceLocation: SourceLocation = #_sourceLocation) {
    if case .success = decodeOutcome(data) {
        Issue.record("expected the input to be rejected, but the policy was accepted", sourceLocation: sourceLocation)
    }
}

// MARK: - JSON builders

/// Builds policy JSON from string pieces. Every default is a valid MVP policy, so a test
/// overrides exactly one thing and any resulting error is attributable to it.
enum PolicyJSON {
    static let signedMatch = #"{"signing_id":"com.example.app","team_id":"ABCDE12345"}"#

    static func quoted(_ s: String) -> String { "\"\(s)\"" }
    static func list(_ items: [String]) -> String { "[" + items.map(quoted).joined(separator: ",") + "]" }

    static func policy(
        schemaVersion: String = "1",
        name: String = "Test policy",
        acknowledgePlatform: Bool? = nil,
        matches: [String] = [signedMatch],
        fileRules: [String] = [fileRule()],
        networkRules: [String] = [networkRule()],
        extraTopLevel: String = ""
    ) -> Data {
        var fields = [
            #""schema_version":\#(schemaVersion)"#,
            #""id":"0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f""#,
            #""name":\#(quoted(name))"#,
            #""target":{"match":[\#(matches.joined(separator: ","))]}"#,
            #""file_rules":[\#(fileRules.joined(separator: ","))]"#,
            #""network_rules":[\#(networkRules.joined(separator: ","))]"#,
        ]
        if let acknowledgePlatform { fields.append(#""acknowledge_platform":\#(acknowledgePlatform)"#) }
        if !extraTopLevel.isEmpty { fields.append(extraTopLevel) }
        return Data(("{" + fields.joined(separator: ",") + "}").utf8)
    }

    static func fileRule(
        id: String = "r1",
        paths: [String] = ["~/Documents/**"],
        except: [String]? = nil,
        ops: [String] = ["read"],
        action: String = "block",
        audit: Bool? = true
    ) -> String {
        var fields = [
            #""id":\#(quoted(id))"#,
            #""paths":\#(list(paths))"#,
            #""ops":\#(list(ops))"#,
            #""action":\#(quoted(action))"#,
        ]
        if let except { fields.append(#""except":\#(list(except))"#) }
        if let audit { fields.append(#""audit":\#(audit)"#) }
        return "{" + fields.joined(separator: ",") + "}"
    }

    static func dest(
        hosts: [String] = ["example.com"], cidrs: [String] = [], ports: [Int] = [], proto: String? = nil
    ) -> String {
        var fields = [
            #""hosts":\#(list(hosts))"#,
            #""cidrs":\#(list(cidrs))"#,
            #""ports":[\#(ports.map(String.init).joined(separator: ","))]"#,
        ]
        if let proto { fields.append(#""protocol":\#(quoted(proto))"#) }
        return "{" + fields.joined(separator: ",") + "}"
    }

    static func ask(timeout: Int, default answer: String = "block") -> String {
        #"{"timeout_s":\#(timeout),"default":\#(quoted(answer))}"#
    }

    static func networkRule(
        id: String = "r2",
        dest: String = dest(),
        except: String? = nil,
        direction: String? = nil,
        action: String = "block",
        ask: String? = nil,
        audit: Bool? = nil
    ) -> String {
        var fields = [
            #""id":\#(quoted(id))"#,
            #""dest":\#(dest)"#,
            #""action":\#(quoted(action))"#,
        ]
        if let except { fields.append(#""except":\#(except)"#) }
        if let direction { fields.append(#""direction":\#(quoted(direction))"#) }
        if let ask { fields.append(#""ask":\#(ask)"#) }
        if let audit { fields.append(#""audit":\#(audit)"#) }
        return "{" + fields.joined(separator: ",") + "}"
    }
}

/// Exercises every target kind, every direction and protocol, ask settings, and non-default flags.
var richPolicy: Data {
    PolicyJSON.policy(
        acknowledgePlatform: true,
        matches: [
            PolicyJSON.signedMatch,
            #"{"signing_id":"com.apple.curl","platform":true}"#,
            #"{"path":"/usr/local/bin/tool"}"#,
            #"{"path":"/opt/x","cdhash":"0123456789abcdef0123456789abcdef01234567"}"#,
        ],
        fileRules: [PolicyJSON.fileRule(
            paths: ["~/a/**", "/b/*.txt"], except: ["~/a/ok/**"],
            ops: ["read", "write", "create", "delete", "rename", "exec"])],
        networkRules: [
            PolicyJSON.networkRule(
                id: "n1",
                dest: PolicyJSON.dest(
                    hosts: ["*.example.com", "Other.Example.org"], cidrs: ["10.0.0.0/8", "::1/128"],
                    ports: [80, 443], proto: "udp"),
                except: #"{"hosts":["a.example.com"],"cidrs":["10.1.0.0/16"],"ports":[8080]}"#,
                direction: "inbound", action: "ask",
                ask: PolicyJSON.ask(timeout: 5, default: "allow"), audit: true),
            PolicyJSON.networkRule(id: "n2", dest: PolicyJSON.dest(hosts: ["*"]), direction: "any"),
        ],
        extraTopLevel: #""enabled":false,"revision":42"#)
}

// MARK: - Fuzzing helpers

/// A byte-level mutation of `base`: replaced bytes, flipped bits, truncation, splice from another
/// document, deleted range, or a structural character dropped in.
func mutate(_ base: Data, corpus: [Data], using rng: inout SeededGenerator) -> Data {
    var bytes = [UInt8](base)
    let structural = Array(#"{}[]",:\-0123456789tfnul"#.utf8)
    switch Int.random(in: 0..<6, using: &rng) {
    case 0:
        for _ in 0..<Int.random(in: 1...4, using: &rng) where !bytes.isEmpty {
            let index = Int.random(in: 0..<bytes.count, using: &rng)
            bytes[index] = UInt8.random(in: 0...255, using: &rng)
        }
    case 1:
        for _ in 0..<Int.random(in: 1...4, using: &rng) where !bytes.isEmpty {
            let index = Int.random(in: 0..<bytes.count, using: &rng)
            bytes[index] ^= UInt8(1) << UInt8.random(in: 0...7, using: &rng)
        }
    case 2:
        if !bytes.isEmpty {
            let cut = Int.random(in: 0..<bytes.count, using: &rng)
            bytes.removeSubrange(cut...)
        }
    case 3:
        let other = [UInt8](corpus[Int.random(in: 0..<corpus.count, using: &rng)])
        if !other.isEmpty {
            let start = Int.random(in: 0..<other.count, using: &rng)
            let length = Int.random(in: 1...min(64, other.count - start), using: &rng)
            let at = Int.random(in: 0...bytes.count, using: &rng)
            bytes.insert(contentsOf: other[start..<(start + length)], at: at)
        }
    case 4:
        if !bytes.isEmpty {
            let start = Int.random(in: 0..<bytes.count, using: &rng)
            let length = Int.random(in: 1...min(32, bytes.count - start), using: &rng)
            bytes.removeSubrange(start..<(start + length))
        }
    default:
        if !bytes.isEmpty {
            let index = Int.random(in: 0..<bytes.count, using: &rng)
            bytes[index] = structural[Int.random(in: 0..<structural.count, using: &rng)]
        }
    }
    return Data(bytes)
}

/// The rules every accepted policy must satisfy, written independently of the validator.
func invariantViolation(in p: Policy) -> String? {
    if p.schemaVersion != 1 { return "schemaVersion \(p.schemaVersion)" }
    if p.name.isEmpty { return "empty name" }
    if p.target.match.isEmpty { return "empty target" }
    let usesPlatform = p.target.match.contains { if case .platform = $0 { true } else { false } }
    if usesPlatform && !p.acknowledgePlatform { return "platform target without acknowledgement" }
    if Set(p.fileRules.map(\.id)).count != p.fileRules.count { return "duplicate file rule id" }
    if Set(p.networkRules.map(\.id)).count != p.networkRules.count { return "duplicate network rule id" }
    for f in p.fileRules {
        if !f.audit { return "enforcing file rule \(f.id)" }
        if f.paths.isEmpty || f.ops.isEmpty { return "file rule \(f.id) without paths or ops" }
        if (f.paths + f.except).contains(where: { $0.isEmpty || $0.contains("***") }) { return "bad glob in \(f.id)" }
    }
    for n in p.networkRules {
        var ports = n.dest.ports
        if let e = n.except {
            ports += e.ports
            if e.hosts.isEmpty && e.cidrs.isEmpty && e.ports.isEmpty { return "empty except in \(n.id)" }
        }
        if ports.contains(where: { !(1...65535).contains($0) }) { return "port out of range in \(n.id)" }
        if n.action == .ask {
            guard let ask = n.ask else { return "ask rule \(n.id) without settings" }
            if !(5...60).contains(ask.timeoutSeconds) { return "ask timeout \(ask.timeoutSeconds) in \(n.id)" }
        }
        let cidrs = n.dest.cidrs + (n.except?.cidrs ?? [])
        for cidr in cidrs {
            let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count <= 2, !parts[0].isEmpty else { return "malformed CIDR \(cidr)" }
            if parts.count == 2, Int(parts[1]).map({ !(0...128).contains($0) }) ?? true {
                return "bad CIDR prefix \(cidr)"
            }
        }
        let hosts = n.dest.hosts + (n.except?.hosts ?? [])
        if hosts.contains(where: { $0.isEmpty || $0.count > 255 }) { return "bad host in \(n.id)" }
    }
    return nil
}

// MARK: - Seeded randomness

/// SplitMix64: tiny, fully deterministic, so a failing seed replays exactly.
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
