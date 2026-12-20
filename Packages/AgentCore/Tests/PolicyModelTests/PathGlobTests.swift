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

// MARK: - Prepared overload and pre-check

private typealias Row = (pattern: String, path: String, home: String?, matches: Bool)

private func yes(_ pattern: String, _ path: String, home: String? = nil) -> Row { (pattern, path, home, true) }
private func no(_ pattern: String, _ path: String, home: String? = nil) -> Row { (pattern, path, home, false) }

/// Checks the expected value through both the String API and the Prepared overload.
private func expectRows(_ rows: [Row], sourceLocation: SourceLocation = #_sourceLocation) throws {
    for row in rows {
        let g = try glob(row.pattern, sourceLocation: sourceLocation)
        let context = "pattern=\(row.pattern.debugDescription) path=\(row.path.debugDescription) home=\(String(describing: row.home)) expected=\(row.matches)"
        #expect(g.matches(row.path, home: row.home) == row.matches, "String API: \(context)", sourceLocation: sourceLocation)
        let prepared = g.matches(PathGlob.Prepared(row.path), home: row.home.map(PathGlob.Prepared.init))
        #expect(prepared == row.matches, "Prepared API: \(context)", sourceLocation: sourceLocation)
    }
}

@Test func doubleStarAtStartIsNotRejectedByPreCheck() throws {
    try expectRows([
        yes("**/secret", "/secret"), yes("**/secret", "/a/b/secret"), no("**/secret", "/secret/a"),
        no("**/secret", "/a/secrets"), no("**/secret", ""),
        yes("**/a/b", "/a/b"), yes("**/a/b", "/x/y/a/b"), yes("**/a/b", "/a/a/b"),
        no("**/a/b", "/x/a/c"), no("**/a/b", "/b"),
        yes("**/*.log", "/c.log"), yes("**/*.log", "/a/b/c.log"), no("**/*.log", "/c.log/x"),
    ])
}

@Test func doubleStarInMiddleIsNotRejectedByPreCheck() throws {
    try expectRows([
        yes("/a/**/b/*/c", "/a/b/x/c"), yes("/a/**/b/*/c", "/a/q/r/b/x/c"), yes("/a/**/b/*/c", "/a/x/b/y/c"),
        no("/a/**/b/*/c", "/a/b/c"), no("/a/**/b/*/c", "/a/b/x/c/d"), no("/a/**/b/*/c", "/b/b/x/c"),
        no("/a/**/a", "/a"), yes("/a/**/a", "/a/a"), yes("/a/**/a", "/a/x/a"), no("/a/**/a", "/a/x"),
    ])
}

@Test func doubleStarAtEndIsNotRejectedByPreCheck() throws {
    try expectRows([
        yes("/a/**", "/a"), yes("/a/**", "/a/b/c"), no("/a/**", "/b/a"), no("/a/**", "/"),
        no("/a/b/**", "/a"), yes("/a/b/**", "/a/b"), no("/a/b/**", "/a/c/b"),
        no("/a/*/**", "/a"), yes("/a/*/**", "/a/b"), yes("/a/*/**", "/a/b/c/d"),
    ])
}

@Test func severalDoubleStarsAreNotRejectedByPreCheck() throws {
    try expectRows([
        yes("/a/**/b/**/c/**", "/a/b/c"), yes("/a/**/b/**/c/**", "/a/x/b/y/z/c/w"),
        no("/a/**/b/**/c/**", "/a/c/b"), no("/a/**/b/**/c/**", "/a/b"),
        yes("**/a/**/b/**", "/x/a/y/b/z"), no("**/a/**/b/**", "/b/a"),
        yes("**/a/**", "/a"), yes("**/a/**", "/x/a/y"), no("**/a/**", "/x/y"),
        no("**/a/b/**", "/a"), yes("**/a/b/**", "/a/b"),
        yes("**/**", ""), yes("**/**", "/a/b"), yes("**", ""), yes("**", "//"),
    ])
}

@Test func patternsWithoutDoubleStarNeedExactComponentCount() throws {
    try expectRows([
        no("/a/b/c", "/a/b"), no("/a/b/c", "/a/b/c/d"), yes("/a/b/c", "/a/b/c"), no("/a/b/c", "/a/b/x"),
        no("/*/*", "/a"), yes("/*/*", "/a/b"), no("/*/*", "/a/b/c"),
        no("/a", ""), no("/a/b", "/"), no("/a/*/b", "/a/b"), yes("/a/*/b", "/a/b/b"), no("/a/b*", "/a"),
        no("/tmp/x", "/private/tmp/x/y"), no("/tmp/x", "/private/tmp"), no("/tmp/x", "/tmp"),
        yes("/", ""), yes("/", "/"), no("/", "/a"),
    ])
}

@Test func starInsideHomePathActsAsWildcard() throws {
    try expectRows([
        yes("~/x", "/users/alice/x", home: "/Users/a*"), yes("~/x", "/Users/a/x", home: "/Users/a*"),
        no("~/x", "/users/bob/x", home: "/Users/a*"), no("~/x", "/users/alice", home: "/Users/a*"),
        yes("~", "/users/abc", home: "/Users/a*"), no("~", "/users/abc/x", home: "/Users/a*"),
        yes("~/**", "/users/abc", home: "/Users/a*"), no("~/**", "/users/b/x", home: "/Users/a*"),
        yes("~/x", "/Users/zed/x", home: "/Users/*"), no("~/x", "/Users/x", home: "/Users/*"),
        yes("~/x", "/private/tmp/h/x", home: "/tmp/*"), yes("~/x", "/tmp/h/x", home: "/tmp/*"),
        no("~/x", "/private/tmp/h/y", home: "/tmp/*"), no("~/x", "/private/tmp/x", home: "/tmp/*"),
    ])
}

@Test func tildePatternsAreNotRejectedByPreCheck() throws {
    try expectRows([
        yes("~/a/**/b", "/Users/alice/a/b", home: home), yes("~/a/**/b", "/Users/alice/a/x/b", home: home),
        no("~/a/**/b", "/Users/alice/b", home: home), no("~/a/**/b", "/Users/bob/a/b", home: home),
        no("~/a/**/b", "/Users/alice/a/b/c", home: home), no("~/a/**/b", "/Users/alice", home: home),
        yes("~/**/b", "/Users/alice/b", home: home), yes("~/**/b", "/Users/alice/x/y/b", home: home),
        no("~/**/b", "/Users/alice", home: home), no("~/**/b", "/Users/b", home: home),
        yes("~/Documents/**/*.txt", "/Users/alice/Documents/a.txt", home: home),
        yes("~/Documents/**/*.txt", "/Users/alice/Documents/x/y/a.txt", home: home),
        no("~/Documents/**/*.txt", "/Users/alice/Documents", home: home),
        no("~/Documents/**/*.txt", "/Users/alice/a.txt", home: home),
        yes("~/", "/Users/alice", home: home),
        yes("~/x", "/x", home: "/"), yes("~", "/", home: "/"), no("~", "/a", home: "/"),
        yes("~/**", "/", home: "/"), yes("~/**", "/a/b", home: "/"),
        yes("~/tmp/x", "/private/tmp/x", home: "/"), no("~/x", "/private/x", home: "/"),
        yes("~/x", "/Users/alice/x", home: "/Users//alice/"), yes("~/x", "/x", home: ""),
        no("~/**", "/a", home: nil), no("~", "", home: nil), no("~/x", "/x", home: nil), yes("**/x", "/a/x", home: nil),
    ])
}

@Test func privateAliasIsNotRejectedByPreCheck() throws {
    try expectRows([
        yes("/tmp/**", "/private/tmp"), yes("/tmp/**", "/private/tmp/a/b"), yes("/var/log/*", "/private/var/log/a"),
        yes("/etc/hosts", "/PRIVATE/ETC/Hosts"), yes("/tmp", "/private/tmp/"),
        yes("/tmp/a/**/c", "/private/tmp/a/b/c"), yes("/tmp/a/**/c", "/private/tmp/a/c"),
        no("/tmp/a/**/c", "/private/tmp/a/b"), no("/tmp/*/c", "/private/tmp/c"), yes("/tmp/*/c", "/private/tmp/x/c"),
        no("/etc/*", "/private/etc"), yes("/var/**", "/private/var"), no("/var/**", "/private"),
        no("/tmp/x", "/private/private/tmp/x"), no("/tmp/x", "/private/tmp/y"), no("/tmp/x", "/private/etc/x"),
        no("/etc/x", "/private/tmp/x"), yes("/tmp/x/**/y/z", "/private/tmp/x/y/z"),
        no("/tmp/x/**/y/z", "/private/tmp/y/z"), no("/tmp/**/z", "/private/z"),
        no("/usr/x", "/private/usr/x"), no("/*/x", "/private/tmp/x"), yes("**/x/y", "/private/x/y"),
        yes("/private/tmp/x", "/private/tmp/x"), no("/private/tmp/x", "/tmp/x"),
        no("/private/tmp/x", "/private/private/tmp/x"),
        yes("/Tmp/X", "/PRIVATE/tmp/x"),
    ])
}

@Test func privateAliasWithHomeUnderTmpIsNotRejectedByPreCheck() throws {
    try expectRows([
        yes("~/**/x", "/private/tmp/h/a/x", home: "/tmp/h"), yes("~/**/x", "/private/tmp/H/x", home: "/tmp/h"),
        no("~/**/x", "/private/tmp/g/x", home: "/tmp/h"), no("~/**/x", "/private/tmp/h", home: "/tmp/h"),
        yes("~", "/private/tmp/h", home: "/tmp/h"), no("~", "/private/tmp", home: "/tmp/h"),
        yes("~/x", "/tmp/h/x", home: "/tmp/h"), no("~/x", "/private/private/tmp/h/x", home: "/tmp/h"),
        yes("~/c", "/private/etc/app/c", home: "/etc/app"),
        no("~/x", "/private/Users/alice/x", home: home), no("~/tmp", "/private/tmp", home: home),
        no("~/tmp", "/private/users/alice/tmp", home: home),
    ])
}

@Test func caseAndUnicodeNormalisationAreNotRejectedByPreCheck() throws {
    let decomposedE = "e\u{301}"
    try expectRows([
        yes("/Café/**", "/CAF\(decomposedE.uppercased())/x"), yes("/Caf\(decomposedE)/*", "/café/X"),
        yes("/caf*", "/caf\(decomposedE)"), no("/cafe*", "/café"), no("/cafe*", "/caf\(decomposedE)"),
        yes("/*é", "/caf\(decomposedE)"), no("/*e", "/caf\(decomposedE)"),
        yes("**/é", "/a/\(decomposedE)"), yes("**/É*", "/x/ébc"),
        yes("/A/**/B", "/a/x/b"), yes("/A/**/B", "/A/X/B"), yes("/Users/*/LIBRARY", "/USERS/Bob/library"),
        yes("~/X", "/users/alice/x", home: "/USERS/Alice"),
        yes("~/x", "/users/zo\(decomposedE)/x", home: "/Users/Zoé"),
        yes("~/x", "/users/zoé/x", home: "/Users/Zo\(decomposedE)"),
    ])
}

@Test func emptyComponentsAndTrailingSlashesAreNotRejectedByPreCheck() throws {
    try expectRows([
        yes("//a//b/", "/a/b"), yes("/a/b/", "/a/b"), yes("/a/b/", "//a///b//"), yes("/a/b", "a/b"),
        yes("/a/**/", "/a"), no("/a/*", "/a/"), yes("/a/*", "/a//b"), yes("/a//b", "/a/b"), yes("/a/b", "/a/b/"),
        yes("**", "/"), yes("**/b", "/b/"), no("**/b", "/b//x"), yes("/a/**/b", "/a//x///b/"),
    ])
}

@Test func preparedPathIsReusableAcrossGlobsAndHomes() throws {
    let patterns = ["/tmp/**", "**/x", "~/x", "~/**/b", "/a/**/b/**", "/Users/*/x", "/etc/hosts", "**", "~"]
    let paths = ["/private/tmp/a", "/x", "/Users/alice/x", "/Users/alice/a/b", "/a/b", "/private/etc/hosts", "", "/"]
    let homes: [String?] = [nil, home, "/tmp", "/"]
    for path in paths {
        let prepared = PathGlob.Prepared(path)
        for h in homes {
            let preparedHome = h.map(PathGlob.Prepared.init)
            for pattern in patterns {
                let g = try glob(pattern)
                #expect(
                    g.matches(prepared, home: preparedHome) == g.matches(path, home: h),
                    "pattern=\(pattern) path=\(path.debugDescription) home=\(String(describing: h))")
            }
        }
    }
}

/// Comparison against an independent reading of the spec (expand `~`, compare lowercased components, strip a
/// leading `private` when the first pattern component is exactly tmp, var or etc), on inputs built to match often.
@Test func preparedAndStringAPIsAgreeWithReferenceOnGeneratedInputs() {
    let seed: UInt64 = 0x9A7B_6107
    var rng = SeededGenerator(seed: seed)
    let patternPool = ["tmp", "var", "etc", "private", "a", "B", "*", "**", "t*", "*p", "Café", "Cafe\u{301}", "x", "log", "*.log"]
    let pathPool = ["tmp", "var", "etc", "private", "a", "b", "café", "x", "log", "h", "root", "t", "p"]
    let homes: [String?] = [nil, "/Users/alice", "/tmp/h", "/var/root", "/", "/Users/a*", "/tmp/*", "/Tmp//H/", "/etc", ""]

    func pick<T>(_ array: [T], _ rng: inout SeededGenerator) -> T { array[Int.random(in: 0..<array.count, using: &rng)] }

    var accepted = 0, matched = 0, aliased = 0, homeMatched = 0
    for iteration in 0..<4000 {
        var parts = (0..<Int.random(in: 0...5, using: &rng)).map { _ in pick(patternPool, &rng) }
        let pattern: String
        switch Int.random(in: 0..<4, using: &rng) {
        case 0: pattern = "/" + parts.joined(separator: Bool.random(using: &rng) ? "/" : "//")
        case 1: pattern = "~/" + parts.joined(separator: "/")
        case 2: pattern = "**/" + parts.joined(separator: "/")
        default:
            parts = Array(parts.prefix(2))
            pattern = "~" + (parts.isEmpty ? "" : "/" + parts.joined(separator: "/"))
        }
        let patternText = Int.random(in: 0..<4, using: &rng) == 0 ? pattern + "/" : pattern
        guard let g = PathGlob(patternText) else { continue }
        accepted += 1
        let home = pick(homes, &rng)

        var components: [String]
        if Int.random(in: 0..<10, using: &rng) < 7, let expanded = referenceExpand(patternText, home: home) {
            components = expanded.flatMap { part -> [String] in
                if part == "**" { return (0..<Int.random(in: 0...2, using: &rng)).map { _ in pick(pathPool, &rng) } }
                return [part.replacingOccurrences(of: "*", with: pick(["", "q", "zz"], &rng))]
            }
            if Int.random(in: 0..<7, using: &rng) == 0, !components.isEmpty {
                components[Int.random(in: 0..<components.count, using: &rng)] += "x"
            }
        } else {
            components = (0..<Int.random(in: 0...5, using: &rng)).map { _ in pick(pathPool, &rng) }
        }
        if Int.random(in: 0..<3, using: &rng) == 0 { components.insert("private", at: 0) }
        if Int.random(in: 0..<8, using: &rng) == 0, !components.isEmpty {
            components[0] = components[0].uppercased()
        }
        let path = (Bool.random(using: &rng) ? "/" : "") + components.joined(separator: "/")
            + (Int.random(in: 0..<5, using: &rng) == 0 ? "/" : "")

        let expected = referenceGlobMatch(patternText, path, home: home)
        let direct = referenceExpand(patternText, home: home).map {
            referenceMatch($0[...], referenceComponents(path)[...])
        } ?? false
        if expected { matched += 1 }
        if expected && !direct { aliased += 1 }
        if expected && patternText.hasPrefix("~") { homeMatched += 1 }

        let context = "seed=\(seed) iteration=\(iteration) pattern=\(patternText.debugDescription) path=\(path.debugDescription) home=\(String(describing: home)) expected=\(expected)"
        #expect(g.matches(path, home: home) == expected, "String API: \(context)")
        #expect(
            g.matches(PathGlob.Prepared(path), home: home.map(PathGlob.Prepared.init)) == expected,
            "Prepared API: \(context)")
    }
    #expect(accepted > 2500, "too few valid patterns generated (\(accepted))")
    #expect(matched > 400, "too few matching cases (\(matched)) to be a useful check")
    #expect(aliased > 40, "too few /private alias matches (\(aliased)) to be a useful check")
    #expect(homeMatched > 100, "too few ~ matches (\(homeMatched)) to be a useful check")
}

private func referenceComponents(_ text: String) -> [String] {
    text.lowercased().split(separator: "/").map(String.init)
}

/// The pattern's components with a leading `~` replaced by the home's; nil when `~` has no home.
private func referenceExpand(_ pattern: String, home: String?) -> [String]? {
    let parts = referenceComponents(pattern)
    guard parts.first == "~" else { return parts }
    guard let home else { return nil }
    return referenceComponents(home) + parts.dropFirst()
}

private func referenceGlobMatch(_ pattern: String, _ path: String, home: String?) -> Bool {
    guard let expanded = referenceExpand(pattern, home: home) else { return false }
    let parts = referenceComponents(path)
    if referenceMatch(expanded[...], parts[...]) { return true }
    guard parts.first == "private", let first = expanded.first, ["tmp", "var", "etc"].contains(first) else {
        return false
    }
    return referenceMatch(expanded[...], parts.dropFirst())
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
