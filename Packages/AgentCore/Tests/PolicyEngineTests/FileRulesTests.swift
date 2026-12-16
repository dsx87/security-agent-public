import Foundation
import PolicyEngine
import PolicyModel
import Testing

private let home = "/Users/alice"

private struct FileRuleSpec {
    var id = "r1"
    var paths = ["~/Documents/**"]
    var except: [String] = []
    var ops = ["read"]
}

/// Decodes with `JSONDecoder`, which does no validation, so a rule with an invalid glob can be built.
private func filePolicy(
    n: Int = 1, name: String = "A", enabled: Bool = true,
    matches: [String] = [PolicyJSON.chromeMatch], rules: [FileRuleSpec] = [FileRuleSpec()]
) throws -> Policy {
    let fileRules = rules.map { rule in
        #"{"id":\#(PolicyJSON.quoted(rule.id)),"paths":\#(PolicyJSON.list(rule.paths)),"#
            + #""except":\#(PolicyJSON.list(rule.except)),"ops":\#(PolicyJSON.list(rule.ops)),"#
            + #""action":"block","audit":true}"#
    }
    let json = #"""
    {"schema_version":1,"id":\#(PolicyJSON.quoted(testUUID(n).uuidString)),"name":\#(PolicyJSON.quoted(name)),
     "enabled":\#(enabled),"acknowledge_platform":true,"target":{"match":[\#(matches.joined(separator: ","))]},
     "file_rules":[\#(fileRules.joined(separator: ","))],"network_rules":[]}
    """#
    return try JSONDecoder().decode(Policy.self, from: Data(json.utf8))
}

private func matches(
    _ policies: [Policy], process: ProcessIdentity = Who.chrome, app: ProcessIdentity? = nil,
    op: FileOp = .read, path: String, home: String? = home
) -> [RuleRef] {
    CompiledFileRules(policies: policies).matches(
        origin: FlowOrigin(process: process, app: app), op: op, path: path, home: home)
}

@Test func matchingRuleYieldsOneRef() throws {
    let policy = try filePolicy()
    #expect(matches([policy], path: "/Users/alice/Documents/a.txt") == [ref(1, "A", "r1")])
}

@Test func pathOutsideEveryGlobYieldsNothing() throws {
    let policy = try filePolicy()
    #expect(matches([policy], path: "/Users/alice/Other/a.txt").isEmpty)
    #expect(matches([policy], path: "/Users/bob/Documents/a.txt").isEmpty)
}

@Test func anyOfSeveralPathsMatches() throws {
    let policy = try filePolicy(rules: [FileRuleSpec(paths: ["/a/**", "/b/**"])])
    #expect(matches([policy], path: "/b/x") == [ref(1, "A", "r1")])
    #expect(matches([policy], path: "/c/x").isEmpty)
}

@Test func exceptWins() throws {
    let policy = try filePolicy(rules: [FileRuleSpec(paths: ["~/Documents/**"], except: ["~/Documents/Public/**", "/x/y"])])
    #expect(matches([policy], path: "/Users/alice/Documents/Private/a").count == 1)
    #expect(matches([policy], path: "/Users/alice/Documents/Public/a").isEmpty)
    #expect(matches([policy], path: "/Users/alice/Documents/Public").isEmpty)
}

@Test func exceptCoveringWholePathSetBlocksEverything() throws {
    let policy = try filePolicy(rules: [FileRuleSpec(paths: ["/a/**"], except: ["**"])])
    #expect(matches([policy], path: "/a/b").isEmpty)
}

@Test func exceptWithHomeAndNoHomeDoesNotExcept() throws {
    let policy = try filePolicy(rules: [FileRuleSpec(paths: ["/a/**"], except: ["~/**"])])
    #expect(matches([policy], path: "/a/b", home: nil) == [ref(1, "A", "r1")])
    #expect(matches([policy], path: "/Users/alice/x", home: home).isEmpty)
}

@Test func opMustBeListed() throws {
    let policy = try filePolicy(rules: [FileRuleSpec(ops: ["write", "delete"])])
    let path = "/Users/alice/Documents/a"
    #expect(matches([policy], op: .write, path: path) == [ref(1, "A", "r1")])
    #expect(matches([policy], op: .delete, path: path) == [ref(1, "A", "r1")])
    for op in [FileOp.read, .create, .rename, .exec] {
        #expect(matches([policy], op: op, path: path).isEmpty, "\(op) is not listed")
    }
}

@Test func targetMustMatchProcessOrApp() throws {
    let policy = try filePolicy()
    let path = "/Users/alice/Documents/a"
    #expect(matches([policy], process: Who.curl, path: path).isEmpty)
    #expect(matches([policy], process: Who.chrome, path: path).count == 1)
    #expect(matches([policy], process: Who.unknown, path: path).isEmpty)
}

@Test func appIdentityMatches() throws {
    let policy = try filePolicy()
    let path = "/Users/alice/Documents/a"
    #expect(matches([policy], process: Who.chromeHelper, app: Who.chrome, path: path) == [ref(1, "A", "r1")])
    #expect(matches([policy], process: Who.chromeHelper, app: nil, path: path).isEmpty)
    #expect(matches([policy], process: Who.chromeHelper, app: Who.curl, path: path).isEmpty)
}

@Test func pathTargetMatchesExecutablePath() throws {
    let policy = try filePolicy(matches: [PolicyJSON.pathMatch("/opt/tool")])
    let path = "/Users/alice/Documents/a"
    #expect(matches([policy], process: Who.identity(path: "/opt/tool"), path: path).count == 1)
    #expect(matches([policy], process: Who.identity(path: "/opt/other"), path: path).isEmpty)
    #expect(matches([policy], process: Who.identity(path: ""), path: path).isEmpty)
}

@Test func uppercaseTargetCDHashMatches() throws {
    let hash = "0123456789ABCDEF0123456789ABCDEF01234567"
    let policy = try filePolicy(matches: [PolicyJSON.pathMatch("/opt/tool", cdhash: hash)])
    let path = "/Users/alice/Documents/a"
    let lower = Who.identity(cdhash: hash.lowercased(), path: "/opt/tool")
    let upper = Who.identity(cdhash: hash, path: "/opt/tool")
    let other = Who.identity(cdhash: "ffffffffffffffffffffffffffffffffffffffff", path: "/opt/tool")
    let none = Who.identity(cdhash: nil, path: "/opt/tool")
    #expect(matches([policy], process: lower, path: path).count == 1)
    #expect(matches([policy], process: upper, path: path).count == 1)
    #expect(matches([policy], process: other, path: path).isEmpty)
    #expect(matches([policy], process: none, path: path).isEmpty)
}

@Test func disabledPolicyIgnoredForFileRules() throws {
    let off = try filePolicy(n: 1, name: "A", enabled: false)
    let on = try filePolicy(n: 2, name: "B", enabled: true)
    let path = "/Users/alice/Documents/a"
    #expect(matches([off], path: path).isEmpty)
    #expect(matches([off, on], path: path) == [ref(2, "B", "r1")])
}

@Test func everyMatchingRuleYieldsOneRef() throws {
    let first = try filePolicy(n: 1, name: "A", rules: [
        FileRuleSpec(id: "r1", paths: ["~/Documents/**"]),
        FileRuleSpec(id: "r2", paths: ["/Users/*/Documents/a"]),
        FileRuleSpec(id: "r3", paths: ["/elsewhere/**"]),
    ])
    let second = try filePolicy(n: 2, name: "B", matches: [PolicyJSON.curlMatch], rules: [FileRuleSpec(id: "r1")])
    let third = try filePolicy(n: 3, name: "C", rules: [FileRuleSpec(id: "x", paths: ["**"])])
    let refs = matches([first, second, third], path: "/Users/alice/Documents/a")
    #expect(Set(refs) == [ref(1, "A", "r1"), ref(1, "A", "r2"), ref(3, "C", "x")])
    #expect(refs.count == 3)
}

@Test func twoPathsOfOneRuleBothMatchingYieldOneRef() throws {
    let policy = try filePolicy(rules: [FileRuleSpec(paths: ["/a/**", "/a/b"])])
    #expect(matches([policy], path: "/a/b") == [ref(1, "A", "r1")])
}

@Test func ruleWithInvalidGlobIsSkippedOthersKept() throws {
    let policy = try filePolicy(rules: [
        FileRuleSpec(id: "bad", paths: ["/a/**", "a/b/c"]),
        FileRuleSpec(id: "badExcept", paths: ["/a/**"], except: ["***"]),
        FileRuleSpec(id: "good", paths: ["/a/**"]),
    ])
    #expect(matches([policy], path: "/a/x") == [ref(1, "A", "good")])
}

@Test func tildeRulesNeedHomeAndSeeRootAlias() throws {
    let policy = try filePolicy()
    #expect(matches([policy], path: "/Users/alice/Documents/a", home: nil).isEmpty)
    #expect(matches([policy], path: "/private/var/root/Documents/a", home: "/var/root").count == 1)
}

@Test func tmpRuleMatchesPrivateTmp() throws {
    let policy = try filePolicy(rules: [FileRuleSpec(paths: ["/tmp/secret/**"], ops: ["create"])])
    #expect(matches([policy], op: .create, path: "/private/tmp/secret/k") == [ref(1, "A", "r1")])
}

@Test func noPoliciesYieldsNothing() {
    #expect(matches([], path: "/anything").isEmpty)
}
