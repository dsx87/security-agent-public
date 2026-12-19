import Foundation
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing

private let draftTeam = "TEAM123456"

private func fileIdentity(
    signingID: String? = nil, teamID: String? = nil, platform: Bool = false, path: String = "", uid: UInt32 = 501
) -> ProcessIdentity {
    ProcessIdentity(
        signingID: signingID, teamID: teamID, cdhash: nil, isPlatform: platform, path: path, uid: uid)
}

private let fooApp = fileIdentity(
    signingID: "com.foo.app", teamID: draftTeam, path: "/Applications/Foo.app/Contents/MacOS/Foo")
private let fooHelper = fileIdentity(
    signingID: "com.foo.helper", teamID: draftTeam,
    path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper")

private func fileDraftKey(
    _ path: String, op: FileOp = .read, process: ProcessIdentity = fooApp, app: ProcessIdentity? = nil
) -> FileKey {
    FileKey(origin: FlowOrigin(process: process, app: app), path: path, op: op)
}

private func makeFileDraft(
    _ path: String, home: String? = nil, op: FileOp = .read, process: ProcessIdentity = fooApp,
    app: ProcessIdentity? = nil
) throws -> FileRuleDraft {
    try #require(FileRuleDraft(key: fileDraftKey(path, op: op, process: process, app: app), home: home))
}

private func described(_ draft: FileRuleDraft) -> [String] {
    draft.scopes.map { "\($0.kind):\($0.pattern)" }
}

private func fileRuleID(_ n: Int) -> UUID { flowID(n) }

private func existingFileRule(_ id: String) -> FileRule {
    FileRule(id: id, paths: ["/tmp/x"], ops: [.read], action: .block, audit: true)
}

private func networkRule(_ id: String) -> NetworkRule {
    NetworkRule(id: id, dest: Destination(hosts: ["x.test"]), action: .block)
}

// MARK: Draft and scopes

@Test func foldedFileRowHasNoDraft() {
    #expect(FileRuleDraft(key: fileDraftKey("/Users/alice/a.txt").folded, home: "/Users/alice") == nil)
    #expect(FileRuleDraft(key: fileDraftKey("(other)"), home: nil) == nil)
}

@Test func identityWithoutTargetEntryHasNoDraft() {
    #expect(FileRuleDraft(key: fileDraftKey("/tmp/a", process: .unknown(uid: 501)), home: nil) == nil)
    #expect(FileRuleDraft(key: fileDraftKey("/tmp/a", process: fileIdentity(signingID: "com.x.tool")), home: nil) == nil)
}

@Test func thisFileAndFolderScopes() throws {
    let draft = try makeFileDraft("/Volumes/Data/Clients/report.pdf", op: .write)
    #expect(
        described(draft) == [
            "file:/Volumes/Data/Clients/report.pdf", "folder:/Volumes/Data/Clients/**",
            "custom:/Volumes/Data/Clients/**",
        ])
    #expect(draft.scopes.map(\.kind) == [.file, .folder, .custom])
    #expect(draft.op == .write)
}

@Test func customScopeStartsWithTheFolderScope() throws {
    let draft = try makeFileDraft("/etc/hosts")
    #expect(described(draft) == ["file:/etc/hosts", "folder:/etc/**", "custom:/etc/**"])
}

@Test func rootFolderOmitted() throws {
    let draft = try makeFileDraft("/hosts")
    #expect(draft.scopes.map(\.kind) == [.file, .custom])
    #expect(described(draft) == ["file:/hosts", "custom:/hosts"])
}

@Test func noScopeCanReachBeyondTheRowsFolder() throws {
    for path in ["/hosts", "/etc/hosts", "/a/b/c/d.txt"] {
        let draft = try makeFileDraft(path)
        #expect(!draft.scopes.contains { $0.pattern == "/**" || $0.pattern == "**" }, "\(path)")
    }
}

// MARK: Home rewrite

@Test func homePathWrittenWithTilde() throws {
    let draft = try makeFileDraft("/Users/alice/Library/Keychains/login.keychain-db", home: "/Users/alice")
    #expect(
        described(draft) == [
            "file:~/Library/Keychains/login.keychain-db", "folder:~/Library/Keychains/**",
            "custom:~/Library/Keychains/**",
        ])
}

@Test func fileDirectlyInHomeGetsTheHomeFolderScope() throws {
    let draft = try makeFileDraft("/Users/alice/.zshrc", home: "/Users/alice")
    #expect(described(draft) == ["file:~/.zshrc", "folder:~/**", "custom:~/**"])
}

@Test func homeWithTrailingSlashStillRewrites() throws {
    let draft = try makeFileDraft("/Users/alice/Documents/a.txt", home: "/Users/alice/")
    #expect(described(draft).first == "file:~/Documents/a.txt")
}

@Test func otherUsersHomeUsesTheirHome() throws {
    let elsewhere = try makeFileDraft("/Users/bob/Documents/a.txt", home: "/Users/alice")
    #expect(
        described(elsewhere) == [
            "file:/Users/bob/Documents/a.txt", "folder:/Users/bob/Documents/**", "custom:/Users/bob/Documents/**",
        ])
    let theirs = try makeFileDraft("/Users/bob/Documents/a.txt", home: "/Users/bob")
    #expect(described(theirs).first == "file:~/Documents/a.txt")
}

@Test func homePrefixNeedsWholeComponent() throws {
    let draft = try makeFileDraft("/Users/alice/Documents/a.txt", home: "/Users/al")
    #expect(
        described(draft) == [
            "file:/Users/alice/Documents/a.txt", "folder:/Users/alice/Documents/**",
            "custom:/Users/alice/Documents/**",
        ])
    let sibling = try makeFileDraft("/Users/alice2/x", home: "/Users/alice")
    #expect(described(sibling).first == "file:/Users/alice2/x")
}

@Test(arguments: [nil, "/", "//", ""] as [String?])
func noHomeRewriteWithoutAUsableHome(home: String?) throws {
    let draft = try makeFileDraft("/Users/alice/Documents/a.txt", home: home)
    #expect(
        described(draft) == [
            "file:/Users/alice/Documents/a.txt", "folder:/Users/alice/Documents/**",
            "custom:/Users/alice/Documents/**",
        ], "home \(String(describing: home))")
}

@Test func rewrittenScopesMatchTheRowsPathForItsUser() throws {
    let home = "/Users/alice"
    let path = "/Users/alice/Library/Messages/chat.db"
    let draft = try makeFileDraft(path, home: home)
    for scope in draft.scopes {
        let glob = try #require(PathGlob(scope.pattern), "\(scope.pattern) is a valid glob")
        #expect(glob.matches(path, home: home), "\(scope.pattern)")
    }
    // The `~` scope follows the user: for another user it names that user's file, not alice's.
    let tilde = try #require(PathGlob(draft.scopes[0].pattern))
    #expect(!tilde.matches(path, home: "/Users/bob"))
    #expect(tilde.matches("/Users/bob/Library/Messages/chat.db", home: "/Users/bob"))
}

@Test func everyScopeIsAValidGlobThatMatchesItsPathProperty() throws {
    var rng = SeededGenerator(seed: 0xF11E)
    let names = ["a", "Docs", "al", "alice", "Users", "Ünï cödé", "with space", "x.y", "private", "tmp", "~tilde", "😀"]
    let homes: [String?] = [nil, "/", "/Users/al", "/Users/alice", "/Users/alice/", "/home/bob", "/Users/Ünï cödé"]
    for iteration in 0..<400 {
        var parts = (0..<Int.random(in: 1...6, using: &rng)).map { _ in rng.pick(names) }
        let home = rng.pick(homes)
        // Half the paths start under the home so the rewrite runs.
        if let home, home.count > 1, rng.chance(50) {
            parts = home.split(separator: "/").map(String.init) + parts
        }
        let path = "/" + parts.joined(separator: "/")
        guard let draft = FileRuleDraft(key: fileDraftKey(path), home: home) else {
            Issue.record("iteration \(iteration): no draft for \(path)")
            continue
        }
        let context = "seed 0xF11E iteration \(iteration): path \(path) home \(String(describing: home))"
        #expect(draft.scopes.first?.kind == .file, "\(context)")
        #expect(draft.scopes.last?.kind == .custom, "\(context)")
        #expect(draft.scopes.contains { $0.kind == .folder } == (path.split(separator: "/").count > 1), "\(context)")
        for scope in draft.scopes {
            guard let glob = PathGlob(scope.pattern) else {
                Issue.record("invalid glob \(scope.pattern): \(context)")
                continue
            }
            #expect(glob.matches(path, home: home), "\(scope.pattern): \(context)")
        }
        // Only the file scope is exact: a sibling file in the same folder is outside it.
        if let file = draft.scopes.first.flatMap({ PathGlob($0.pattern) }) {
            let sibling = (path as NSString).deletingLastPathComponent + "/zz-sibling"
            #expect(!file.matches(sibling, home: home), "\(context)")
        }
    }
}

// MARK: Target

@Test func rowOpIsTheDefaultOp() throws {
    for op in [FileOp.read, .write, .create, .delete, .rename, .exec] {
        #expect(try makeFileDraft("/tmp/a", op: op).op == op)
    }
}

@Test func helperRowTargetsApp() throws {
    let app = fileIdentity(
        signingID: "com.foo.main", teamID: draftTeam, path: "/Applications/Foo.app/Contents/MacOS/Foo")
    let draft = try makeFileDraft("/Users/alice/a", process: fooHelper, app: app)
    #expect(draft.targetEntry == .signed(signingID: "com.foo.main", teamID: draftTeam))
    #expect(draft.appName == "Foo")
    let rule = draft.rule(paths: ["/Users/alice/a"], ops: [.read], in: nil)
    let policy = draft.newPolicy(id: fileRuleID(3), name: draft.appName, rule: rule)
    #expect(policy.target.match == [.signed(signingID: "com.foo.main", teamID: draftTeam)])
}

@Test func fileHelperRowWithUnidentifiableAppHasNoDraft() {
    #expect(FileRuleDraft(key: fileDraftKey("/tmp/a", process: fooHelper, app: .unknown(uid: 501)), home: nil) == nil)
}

@Test func helperRowFallsBackToItsProcessWithoutAnApp() throws {
    let draft = try makeFileDraft("/tmp/a", process: fooHelper, app: nil)
    #expect(draft.targetEntry == .signed(signingID: "com.foo.helper", teamID: draftTeam))
    #expect(draft.appName == "Foo Helper")
}

@Test func unsignedProcessTargetsItsPath() throws {
    let draft = try makeFileDraft("/tmp/a", process: fileIdentity(path: "/usr/local/bin/tool"))
    #expect(draft.targetEntry == .path("/usr/local/bin/tool", cdhash: nil))
    #expect(!draft.isPlatform)
}

@Test func existingPoliciesAreThoseWhoseTargetContainsTheEntry() throws {
    let draft = try makeFileDraft("/tmp/a")
    let signed = TargetMatch.signed(signingID: "com.foo.app", teamID: draftTeam)
    let policies = [
        Policy(id: fileRuleID(10), name: "other", target: Target(match: [.signed(signingID: "com.bar", teamID: draftTeam)])),
        Policy(id: fileRuleID(11), name: "foo", target: Target(match: [signed])),
        Policy(id: fileRuleID(12), name: "both", target: Target(match: [.platform(signingID: "com.apple.x"), signed])),
    ]
    #expect(draft.existingPolicies(in: policies).map(\.id) == [fileRuleID(11), fileRuleID(12)])
}

// MARK: Rules

@Test func ruleIsAlwaysAudit() throws {
    let draft = try makeFileDraft("/Users/alice/a", home: "/Users/alice", op: .write)
    let rule = draft.rule(paths: ["~/a", "~/b/**"], ops: [.read, .delete], in: nil)
    #expect(rule.id == "sel-file")
    #expect(rule.action == .block)
    #expect(rule.audit)
    #expect(rule.paths == ["~/a", "~/b/**"])
    #expect(rule.ops == [.read, .delete])
    #expect(rule.except.isEmpty)
}

@Test func ruleIDUnique() throws {
    let draft = try makeFileDraft("/tmp/a")
    func policy(files: [String], networks: [String]) -> Policy {
        Policy(
            id: fileRuleID(4), name: "P", target: Target(match: [draft.targetEntry]),
            fileRules: files.map(existingFileRule), networkRules: networks.map(networkRule))
    }
    func id(_ policy: Policy?) -> String { draft.rule(paths: ["/tmp/a"], ops: [.read], in: policy).id }

    #expect(id(nil) == "sel-file")
    #expect(id(policy(files: [], networks: [])) == "sel-file")
    #expect(id(policy(files: ["other"], networks: ["sel-file-3"])) == "sel-file")
    #expect(id(policy(files: ["sel-file"], networks: [])) == "sel-file-2")
    #expect(id(policy(files: [], networks: ["sel-file"])) == "sel-file-2")
    #expect(id(policy(files: ["sel-file", "sel-file-2"], networks: [])) == "sel-file-3")
    #expect(id(policy(files: ["sel-file"], networks: ["sel-file-2"])) == "sel-file-3")
    #expect(id(policy(files: ["sel-file", "sel-file-3"], networks: [])) == "sel-file-2")
}

@Test func addingTheDraftRuleTwiceYieldsAValidPolicy() throws {
    let draft = try makeFileDraft("/Users/alice/a", home: "/Users/alice")
    var policy = draft.newPolicy(
        id: fileRuleID(40), name: "Foo", rule: draft.rule(paths: ["~/a"], ops: [.read], in: nil))
    policy.fileRules.append(draft.rule(paths: ["~/a"], ops: [.read], in: policy))
    policy.fileRules.append(draft.rule(paths: ["~/a"], ops: [.read], in: policy))
    #expect(policy.fileRules.map(\.id) == ["sel-file", "sel-file-2", "sel-file-3"])
    let decoded = try PolicyCodec.decode(try PolicyCodec.encode(policy))
    #expect(decoded.fileRules == policy.fileRules)
}

@Test func newFilePolicyForSignedTargetDoesNotAcknowledgePlatform() throws {
    let draft = try makeFileDraft("/tmp/a")
    let rule = draft.rule(paths: ["/tmp/a"], ops: [.read], in: nil)
    let policy = draft.newPolicy(id: fileRuleID(2), name: "Foo", rule: rule)
    #expect(!draft.isPlatform)
    #expect(!policy.acknowledgePlatform)
    #expect(policy.enabled)
    #expect(policy.id == fileRuleID(2))
    #expect(policy.name == "Foo")
    #expect(policy.target.match == [.signed(signingID: "com.foo.app", teamID: draftTeam)])
    #expect(policy.fileRules == [rule])
    #expect(policy.networkRules.isEmpty)
}

@Test func newPlatformPolicyAcknowledged() throws {
    let curl = fileIdentity(signingID: "com.apple.curl", platform: true, path: "/usr/bin/curl")
    let draft = try makeFileDraft("/tmp/out", process: curl)
    #expect(draft.targetEntry == .platform(signingID: "com.apple.curl"))
    #expect(draft.isPlatform)
    let rule = draft.rule(paths: ["/tmp/out"], ops: [.write], in: nil)
    var policy = draft.newPolicy(id: fileRuleID(1), name: draft.appName, rule: rule)
    #expect(policy.acknowledgePlatform)
    #expect(policy.target.match == [.platform(signingID: "com.apple.curl")])
    #expect(policy.fileRules == [rule])
    #expect(policy.name == "curl")

    let decoded = try PolicyCodec.decode(try PolicyCodec.encode(policy))
    #expect(decoded.fileRules == [rule])
    // Without the acknowledgement the saved policy would be rejected, so the flag is what makes it valid.
    #expect(throws: (any Error).self) {
        policy.acknowledgePlatform = false
        _ = try PolicyCodec.decode(try PolicyCodec.encode(policy))
    }
}

@Test func draftRuleForEveryScopePassesValidation() throws {
    let draft = try makeFileDraft("/Users/alice/Library/a.db", home: "/Users/alice")
    let rule = draft.rule(paths: draft.scopes.map(\.pattern), ops: [.read, .write, .create, .delete, .rename, .exec], in: nil)
    let decoded = try PolicyCodec.decode(
        try PolicyCodec.encode(draft.newPolicy(id: fileRuleID(41), name: "Foo", rule: rule)))
    #expect(decoded.fileRules == [rule])
}
