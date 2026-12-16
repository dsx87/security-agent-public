import Foundation
import PolicyModel
import Testing

private let home = "/Users/alice"

private func glob(_ pattern: String, sourceLocation: SourceLocation = #_sourceLocation) throws -> PathGlob {
    try #require(PathGlob(pattern), "pattern \(pattern.debugDescription) was rejected", sourceLocation: sourceLocation)
}

private func expectMatches(
    _ pattern: String, _ paths: [String], home: String? = nil, sourceLocation: SourceLocation = #_sourceLocation
) throws {
    let g = try glob(pattern, sourceLocation: sourceLocation)
    for path in paths {
        #expect(g.matches(path, home: home), "\(pattern) should match \(path)", sourceLocation: sourceLocation)
    }
}

private func expectNoMatch(
    _ pattern: String, _ paths: [String], home: String? = nil, sourceLocation: SourceLocation = #_sourceLocation
) throws {
    let g = try glob(pattern, sourceLocation: sourceLocation)
    for path in paths {
        #expect(!g.matches(path, home: home), "\(pattern) should not match \(path)", sourceLocation: sourceLocation)
    }
}

// MARK: - Wildcards

@Test func starWithinComponent() throws {
    try expectMatches("/tmp/*.log", ["/tmp/a.log", "/tmp/.log", "/tmp/x.y.log"])
    try expectNoMatch("/tmp/*.log", ["/tmp/a/b.log", "/tmp/a.logx", "/tmp/a.txt", "/tmp"])
    try expectMatches("/a/*/c", ["/a/b/c"])
    try expectNoMatch("/a/*/c", ["/a/c", "/a/b/x/c"])
    try expectMatches("/a/b*", ["/a/b", "/a/bcd"])
    try expectNoMatch("/a/b*", ["/a/b/c", "/a"])
    try expectMatches("/f/a*b*c", ["/f/abc", "/f/aXXbYYc", "/f/abbc", "/f/abcbc"])
    try expectNoMatch("/f/a*b*c", ["/f/ac", "/f/aXXbYY", "/f/bac"])
    try expectMatches("/f/*ab", ["/f/aab", "/f/ab", "/f/xabab"])
    try expectNoMatch("/f/a*a", ["/f/a"])
}

@Test func doubleStarZeroOrMore() throws {
    try expectMatches("/a/**/b", ["/a/b", "/a/x/b", "/a/x/y/z/b"])
    try expectNoMatch("/a/**/b", ["/a", "/a/b/c", "/a/x", "/b"])
    try expectMatches("**/secret", ["/secret", "/x/secret", "/x/y/secret", "secret"])
    try expectNoMatch("**/secret", ["/x/secrets", "/secret/x", "/x/notsecret"])
    try expectMatches("/a/**/**/b", ["/a/b", "/a/x/b", "/a/x/y/b"])
    try expectMatches("**", ["/", "/a", "/a/b/c"])
}

@Test func doubleStarMatchesFolderItself() throws {
    try expectMatches("/a/**", ["/a", "/a/b", "/a/b/c/d"])
    try expectNoMatch("/a/**", ["/ab", "/b/a", "/"])
    try expectMatches("~/Documents/**", ["/Users/alice/Documents", "/Users/alice/Documents/x/y"], home: home)
    try expectNoMatch("~/Documents/**", ["/Users/alice/Documentsx", "/Users/alice", "/Users/alice/Other/x"], home: home)
}

@Test func otherCharactersAreLiteral() throws {
    try expectMatches("/a.b", ["/a.b"])
    try expectNoMatch("/a.b", ["/aXb"])
    try expectMatches("/a?b", ["/a?b"])
    try expectNoMatch("/a?b", ["/axb", "/ab"])
    try expectMatches("/a[bc]", ["/a[bc]"])
    try expectNoMatch("/a[bc]", ["/ab", "/ac"])
    try expectMatches("/a+b(c)", ["/a+b(c)"])
    try expectNoMatch("/a+b", ["/aab", "/ab"])
}

@Test func caseInsensitive() throws {
    try expectMatches("/Users/*/LIBRARY/**", ["/users/bob/library/Caches", "/USERS/Bob/Library"])
    try expectMatches("/etc/hosts", ["/ETC/Hosts"])
    try expectMatches("/Café/*", ["/CAFÉ/x"])
    try expectMatches("~/Documents/**", ["/users/ALICE/documents/X"], home: home)
    try expectMatches("~/Documents/**", ["/Users/alice/Documents/x"], home: "/USERS/ALICE")
}

// MARK: - Home

@Test func tildeIsProcessHome() throws {
    try expectMatches("~/x", ["/Users/alice/x"], home: home)
    try expectNoMatch("~/x", ["/Users/bob/x", "/x", "/Users/alice/y", "/Users/alice/sub/x"], home: home)
    try expectMatches("~/x", ["/Users/bob/x"], home: "/Users/bob")
    try expectMatches("~", ["/Users/alice"], home: home)
    try expectNoMatch("~", ["/Users/alice/x", "/Users"], home: home)
    try expectMatches("~/*/x", ["/Users/alice/a/x"], home: home)
    try expectMatches("~/x", ["/Users/alice/x"], home: "/Users/alice/")
}

@Test func tildeWithoutHomeNeverMatches() throws {
    try expectNoMatch("~", ["/Users/alice", "/", "~"], home: nil)
    try expectNoMatch("~/x", ["/Users/alice/x", "/x", "~/x"], home: nil)
    try expectNoMatch("~/**", ["/Users/alice", "/Users/alice/x", "/"], home: nil)
    try expectMatches("**", ["/Users/alice/x"], home: nil)
    try expectMatches("**/x", ["/Users/alice/x"], home: nil)
    try expectMatches("/Users/alice/x", ["/Users/alice/x"], home: nil)
}

@Test func starInsideHomeIsLiteral() throws {
    try expectMatches("~/x", ["/Users/a*/x"], home: "/Users/a*")
    try expectNoMatch("~/x", ["/Users/abc/x", "/Users/a/x"], home: "/Users/a*")
    try expectMatches("~/x", ["/weird/**/x"], home: "/weird/**")
    try expectNoMatch("~/x", ["/weird/a/b/x", "/weird/x"], home: "/weird/**")
}

// MARK: - /private aliasing

@Test func privateAliasForTmpVarEtc() throws {
    try expectMatches("/tmp/x", ["/tmp/x", "/private/tmp/x", "/PRIVATE/TMP/x"])
    try expectMatches("/var/log/*", ["/var/log/a", "/private/var/log/a"])
    try expectMatches("/etc/hosts", ["/etc/hosts", "/private/etc/hosts"])
    try expectMatches("/tmp/**", ["/private/tmp", "/private/tmp/a/b"])
    try expectNoMatch("/tmp/x", ["/private/tmp/y", "/private/x", "/private", "/private/private/tmp/x", "/other/private/tmp/x"])
    try expectNoMatch("/etc/hosts", ["/private/etc/hostsx", "/private/var/hosts"])
}

@Test func privateAliasAfterTildeForRoot() throws {
    try expectMatches("~/x", ["/var/root/x", "/private/var/root/x"], home: "/var/root")
    try expectMatches("~", ["/private/var/root"], home: "/var/root")
    try expectMatches("~/**", ["/private/var/root", "/private/var/root/a/b"], home: "/var/root")
    try expectNoMatch("~/x", ["/private/var/root/y", "/private/var/other/x"], home: "/var/root")
    try expectMatches("~/x", ["/private/tmp/h/x"], home: "/tmp/h")
    try expectNoMatch("~/x", ["/private/Users/alice/x"], home: home)
}

@Test func noPrivateAliasForOtherRoots() throws {
    try expectNoMatch("/usr/x", ["/private/usr/x"])
    try expectNoMatch("/Users/alice/x", ["/private/Users/alice/x"])
    try expectNoMatch("/tmpx/x", ["/private/tmpx/x"])
    try expectNoMatch("/*/x", ["/private/tmp/x", "/private/x/y"])
}

@Test func globbedFirstComponentGetsNoPrivateAlias() throws {
    try expectMatches("/t*p/x", ["/tmp/x", "/tp/x"])
    try expectNoMatch("/t*p/x", ["/private/tmp/x", "/private/tp/x"])
    try expectNoMatch("/v*r/x", ["/private/var/x"])
}

// MARK: - Bounded cost

@Test(.timeLimit(.minutes(1)))
func pathologicalPatternIsBounded() throws {
    let manyStars = "/" + Array(repeating: "**", count: 40).joined(separator: "/") + "/z"
    let deepPath = "/" + Array(repeating: "a", count: 400).joined(separator: "/")
    try expectNoMatch(manyStars, [deepPath])
    try expectMatches(manyStars, [deepPath + "/z"])

    let starsInComponent = "/" + Array(repeating: "*a", count: 40).joined() + "b"
    let longName = "/" + String(repeating: "a", count: 4000)
    try expectNoMatch(starsInComponent, [longName])
    try expectMatches(starsInComponent, [longName + "b"])

    let mixed = "/" + Array(repeating: "*a*", count: 20).joined(separator: "/**/") + "/q"
    try expectNoMatch(mixed, [deepPath])
}

// MARK: - Construction

@Test(arguments: ["", "a/b", "a/**/b", "a/b*c/d", "***", "a**b", "/x/****", "*.log", "~x", "./x"])
func initReturnsNilForRejectedPatterns(pattern: String) {
    #expect(PathGlob(pattern) == nil, "accepted \(pattern.debugDescription)")
}

@Test(arguments: ["~", "**", "~/x", "**/x", "/x", "/a/**/b"])
func initAcceptsAnchoredPatterns(pattern: String) {
    #expect(PathGlob(pattern) != nil, "rejected \(pattern.debugDescription)")
}

// MARK: - Properties

/// Comparison: `PathGlob.init?` must agree with whole-policy validation on every generated pattern.
@Test func initAgreesWithPolicyValidation() {
    let seed: UInt64 = 0x61_0B_2026
    var rng = SeededGenerator(seed: seed)
    let pieces = ["a", "b", "*", "**", "***", "~", "", ".", "a*", "*b", "x**", "**y", "~x"]
    for iteration in 0..<400 {
        let count = Int.random(in: 0...4, using: &rng)
        var parts = (0..<count).map { _ in pieces[Int.random(in: 0..<pieces.count, using: &rng)] }
        if Bool.random(using: &rng) { parts.insert("", at: 0) }
        let pattern = parts.joined(separator: "/")
        let accepted: Bool
        if case .success = decodeOutcome(PolicyJSON.policy(fileRules: [PolicyJSON.fileRule(paths: [pattern])])) {
            accepted = true
        } else {
            accepted = false
        }
        #expect(
            (PathGlob(pattern) != nil) == accepted,
            "seed=\(seed) iteration=\(iteration) pattern=\(pattern.debugDescription) validationAccepts=\(accepted)")
    }
}

/// Comparison against a plain recursive reading of the spec, on small alphabets so both outcomes are common.
@Test func matchingAgreesWithRecursiveReferenceOnGeneratedInputs() throws {
    let seed: UInt64 = 0xD0_57_A2
    var rng = SeededGenerator(seed: seed)
    let patternParts = ["a", "b", "ab", "*", "a*", "*b", "a*b", "**", "*a*"]
    let pathParts = ["a", "b", "ab", "aab", "ba", "abb"]
    var matched = 0
    for iteration in 0..<600 {
        let pattern = (0..<Int.random(in: 1...5, using: &rng)).map { _ in
            patternParts[Int.random(in: 0..<patternParts.count, using: &rng)]
        }
        let path = (0..<Int.random(in: 0...5, using: &rng)).map { _ in
            pathParts[Int.random(in: 0..<pathParts.count, using: &rng)]
        }
        let expected = referenceMatch(pattern[...], path[...])
        if expected { matched += 1 }
        let text = "/" + pattern.joined(separator: "/")
        let actual = try glob(text).matches("/" + path.joined(separator: "/"), home: nil)
        #expect(
            actual == expected,
            "seed=\(seed) iteration=\(iteration) pattern=\(text) path=/\(path.joined(separator: "/")) expected=\(expected)")
    }
    #expect(matched > 30, "generator produced too few matching cases (\(matched)) to be a useful check")
}

private func referenceMatch(_ pattern: ArraySlice<String>, _ path: ArraySlice<String>) -> Bool {
    guard let head = pattern.first else { return path.isEmpty }
    if head == "**" {
        return referenceMatch(pattern.dropFirst(), path)
            || (!path.isEmpty && referenceMatch(pattern, path.dropFirst()))
    }
    guard let name = path.first else { return false }
    return referenceName(Substring(head), Substring(name)) && referenceMatch(pattern.dropFirst(), path.dropFirst())
}

private func referenceName(_ pattern: Substring, _ name: Substring) -> Bool {
    guard let head = pattern.first else { return name.isEmpty }
    if head == "*" {
        return referenceName(pattern.dropFirst(), name) || (!name.isEmpty && referenceName(pattern, name.dropFirst()))
    }
    return name.first == head && referenceName(pattern.dropFirst(), name.dropFirst())
}
