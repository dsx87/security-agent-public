import Foundation
import AgentIPC
import DaemonCore
import PolicyEngine
import PolicyModel
import Testing

private func process(_ signingID: String?, platform: Bool) -> ProcessIdentity {
    ProcessIdentity(
        signingID: signingID, teamID: platform ? nil : "ABCDE12345", cdhash: nil, isPlatform: platform,
        path: "/usr/libexec/test", uid: 501)
}

private func event(_ identity: ProcessIdentity, op: FileOp = .read, _ paths: [String]) -> FileEvent {
    FileEvent(
        process: ProcKey(pid: 100, pidversion: 1), parent: ProcKey(pid: 1, pidversion: 1), identity: identity, op: op,
        paths: paths, execTarget: nil,
        processStart: Date(timeIntervalSince1970: 1_799_999_000))
}

private let ordinaryFile = "/Users/admin/Documents/notes.txt"

@Test(arguments: [
    "com.apple.mds", "com.apple.mds_stores", "com.apple.mdworker_shared", "com.apple.mdsync",
    "com.apple.mdbulkimport", "com.apple.backupd",
    "com.apple.XProtectFramework.AnalysisService", "com.apple.XProtectFramework.PluginService",
    "com.apple.XProtectFramework.x", "com.apple.XprotectFramework.AnalysisService",
])
func builtInMuteMatchesSigningIDAndPath(signingID: String) {
    let muted = process(signingID, platform: true)
    #expect(MuteList.builtIn.mutes(event(muted, [ordinaryFile])), "\(signingID)")
    #expect(MuteList.builtIn.mutes(muted))
    for op in [FileOp.read, .write, .create, .delete, .exec] {
        #expect(MuteList.builtIn.mutes(event(muted, op: op, [ordinaryFile])), "\(signingID) \(op)")
    }
}

@Test(arguments: [
    "/dev/null", "/dev/ttys001", "/dev/fd/3", "/private/var/db/uuidtext/AB/CDEF0123456789",
    "/private/var/db/uuidtext/dsc/0123", "/private/var/db/uuidtext/x",
])
func builtInMuteMatchesPathForAnyProcess(path: String) {
    let ordinary = process("com.apple.cfprefsd", platform: true)
    let thirdParty = process("com.example.app", platform: false)
    #expect(MuteList.builtIn.mutes(event(ordinary, [path])), "\(path)")
    #expect(MuteList.builtIn.mutes(event(thirdParty, [path])), "\(path)")
    #expect(MuteList.builtIn.mutes(path: path))
}

@Test(arguments: [
    "/devices/x", "/developer/file", "/Users/admin/dev/null", "/private/var/db/uuidtext2/x",
    "/private/var/db/uuid", "/private/var/db/other/file", "/private/var/db", "/tmp/dev/x", ordinaryFile,
    "/private/var/db/dev/null",
])
func builtInMuteDoesNotMatchLookalikePaths(path: String) {
    #expect(!MuteList.builtIn.mutes(event(process("com.apple.cfprefsd", platform: true), [path])), "\(path)")
    #expect(!MuteList.builtIn.mutes(path: path))
}

@Test(arguments: [
    "com.apple.mds", "com.apple.mds_stores", "com.apple.mdworker_shared", "com.apple.mdsync",
    "com.apple.mdbulkimport", "com.apple.backupd", "com.apple.XProtectFramework.AnalysisService",
])
func nonPlatformBinaryWithAMutedSigningIDIsNotMuted(signingID: String) {
    let impostor = process(signingID, platform: false)
    #expect(!MuteList.builtIn.mutes(event(impostor, [ordinaryFile])), "\(signingID)")
    #expect(!MuteList.builtIn.mutes(impostor))
}

@Test(arguments: [
    "com.apple.cfprefsd", "com.apple.mds2", "com.apple.mds_stores2", "com.apple.mdworker", "com.apple.backupd.helper",
    "com.apple.XProtectFramework", "com.apple.XProtectFrameworkX", "mds", "backupd",
    "mds_stores", "mdworker_shared", "com.example.mds", "",
])
func builtInMuteDoesNotMatchOtherSigningIDs(signingID: String) {
    let other = process(signingID, platform: true)
    #expect(!MuteList.builtIn.mutes(event(other, [ordinaryFile])), "\(signingID)")
    #expect(!MuteList.builtIn.mutes(other))
}

@Test func platformBinaryWithoutSigningIDIsNotMuted() {
    #expect(!MuteList.builtIn.mutes(event(process(nil, platform: true), [ordinaryFile])))
}

@Test func renameIsMutedOnlyWhenEveryPathIsMuted() {
    let ordinary = process("com.apple.cfprefsd", platform: true)
    let mutedPath = "/dev/null"
    let otherMutedPath = "/private/var/db/uuidtext/AB/cd"
    func rename(_ paths: [String]) -> FileEvent { event(ordinary, op: .rename, paths) }

    #expect(MuteList.builtIn.mutes(rename([mutedPath, otherMutedPath])))
    #expect(!MuteList.builtIn.mutes(rename([mutedPath, ordinaryFile])))
    #expect(!MuteList.builtIn.mutes(rename([ordinaryFile, mutedPath])))
    #expect(!MuteList.builtIn.mutes(rename([ordinaryFile, "/Users/admin/other"])))
}

@Test func renameByAMutedIdentityIsMutedWhateverTheTargetPaths() {
    let spotlight = process("com.apple.mds", platform: true)
    #expect(MuteList.builtIn.mutes(event(spotlight, op: .rename, [ordinaryFile, "/Users/admin/other"])))
    let impostor = process("com.apple.mds", platform: false)
    #expect(!MuteList.builtIn.mutes(event(impostor, op: .rename, [ordinaryFile, "/Users/admin/other"])))
}

@Test func emptyMuteListMutesNothing() {
    let list = MuteList()
    #expect(!list.mutes(event(process("com.apple.mds", platform: true), ["/dev/null"])))
    #expect(!list.mutes(path: "/dev/null"))
}

@Test func customEntriesMuteBesideTheBuiltInOnes() throws {
    let glob = try #require(PathGlob("/Users/admin/Library/Caches/**"))
    let list = MuteList(signingIDs: ["com.apple.photoanalysisd"], signingIDPrefixes: ["com.apple.Spotlight."], paths: [glob])
    #expect(list.mutes(event(process("com.apple.photoanalysisd", platform: true), [ordinaryFile])))
    #expect(list.mutes(event(process("com.apple.Spotlight.Helper", platform: true), [ordinaryFile])))
    #expect(!list.mutes(event(process("com.apple.photoanalysisd", platform: false), [ordinaryFile])))
    #expect(list.mutes(event(process("com.example.app", platform: false), ["/Users/admin/Library/Caches/x/y"])))
    #expect(!list.mutes(event(process("com.example.app", platform: false), [ordinaryFile])))
    #expect(!list.mutes(event(process("com.apple.mds", platform: true), [ordinaryFile])))
}

// MARK: - User entries

private func identity(
    _ signingID: String?, team: String? = "TEAM123456", platform: Bool = false, path: String, cdhash: String? = nil
) -> ProcessIdentity {
    ProcessIdentity(
        signingID: signingID, teamID: platform ? nil : team, cdhash: cdhash, isPlatform: platform, path: path, uid: 501)
}

private let fooApp = identity("com.example.foo", team: "FOOTEAM123", path: "/Applications/Foo.app")
private let fooHelper = identity(
    "com.example.foo.helper", team: "FOOTEAM123", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app")
private let strangerTool = identity("com.example.tool", path: "/opt/tool/tool")
private let fooEntry = MuteEntry.app(.signed(signingID: "com.example.foo", teamID: "FOOTEAM123"), name: "Foo")

@Test func userPathEntryMutes() {
    let base = MuteList()
    let list = base.adding([.path("/Users/admin/Library/Caches/**")])
    let tool = strangerTool
    #expect(list.mutes(event(tool, ["/Users/admin/Library/Caches/com.x/y"])), "any process")
    #expect(list.mutes(event(process("com.apple.cfprefsd", platform: true), ["/Users/admin/Library/Caches/z"])))
    #expect(!list.mutes(event(tool, [ordinaryFile])))
    #expect(!list.mutes(event(tool, [])), "an event without paths is never muted by a path")
    #expect(list.mutes(event(tool, op: .rename, ["/Users/admin/Library/Caches/a", "/Users/admin/Library/Caches/b"])))
    #expect(!list.mutes(event(tool, op: .rename, ["/Users/admin/Library/Caches/a", ordinaryFile])))
    #expect(list.mutes(path: "/Users/admin/Library/Caches/a"))
    #expect(!base.mutes(event(tool, ["/Users/admin/Library/Caches/a"])), "adding returns a new list")
}

@Test func addingSkipsAnInvalidPathAndKeepsEarlierEntries() {
    let list = MuteList(signingIDs: ["x"]).adding([.path("relative/path"), .path("/ok/**")])
    #expect(list.paths.count == 1)
    #expect(list.signingIDs == ["x"])
    #expect(list.mutes(path: "/ok/a"))
    #expect(!list.mutes(path: "relative/path"))
}

@Test func tildeEntryUsesEventHome() {
    let list = MuteList().adding([.path("~/Documents/**")])
    let tool = strangerTool
    let inAlice = "/Users/alice/Documents/a"
    #expect(list.mutes(event(tool, [inAlice]), home: "/Users/alice"))
    #expect(!list.mutes(event(tool, [inAlice]), home: nil), "no home: a ~ pattern never matches")
    #expect(!list.mutes(event(tool, [inAlice]), home: "/Users/bob"), "another user's home")
    #expect(!list.mutes(event(tool, ["/Users/alice/Desktop/a"]), home: "/Users/alice"))
    #expect(list.mutes(path: inAlice, home: "/Users/alice"))
    #expect(!list.mutes(path: inAlice), "the default home is none")
    #expect(list.mutes(
        event(tool, op: .rename, [inAlice, "/Users/alice/Documents/b"]), home: "/Users/alice"))
    #expect(!list.mutes(
        event(tool, op: .rename, [inAlice, "/Users/alice/Desktop/b"]), home: "/Users/alice"),
        "a rename with one side outside the entry is not muted")
}

@Test func appEntryMatchesEnclosingApp() {
    let list = MuteList().adding([fooEntry])
    #expect(list.mutes(event(fooHelper, [ordinaryFile]), app: fooApp), "a helper through its enclosing app")
    #expect(!list.mutes(event(fooHelper, [ordinaryFile]), app: nil), "the helper alone does not carry the app's id")
    #expect(list.mutes(event(fooApp, [ordinaryFile])), "the app's own process")
    #expect(!list.mutes(event(strangerTool, [ordinaryFile]), app: nil))
    #expect(!list.mutes(event(strangerTool, [ordinaryFile]), app: identity("com.example.other", path: "/Applications/Other.app")))
    #expect(
        !list.mutes(event(fooHelper, [ordinaryFile]), app: identity("com.example.foo", team: "OTHERTEAM1", path: "/Applications/Foo.app")),
        "same signing id under another team is a different app")
    #expect(list.mutes(event(fooHelper, op: .rename, [ordinaryFile, "/Users/admin/other"]), app: fooApp), "whatever the paths")
}

@Test func pathTargetAppEntryMatchesTheEnclosingAppByPath() {
    let list = MuteList().adding([.app(.path("/Applications/Foo.app", cdhash: nil), name: "Foo")])
    #expect(list.mutes(event(fooHelper, [ordinaryFile]), app: fooApp))
    #expect(!list.mutes(event(fooHelper, [ordinaryFile]), app: nil))
    #expect(!list.mutes(event(strangerTool, [ordinaryFile]), app: identity("com.example.o", path: "/Applications/Other.app")))
}

@Test func platformEntryIgnoresNonPlatformClaim() {
    let list = MuteList().adding([.app(.platform(signingID: "com.apple.Safari"), name: "Safari")])
    let safari = identity("com.apple.Safari", platform: true, path: "/Applications/Safari.app")
    let webContent = identity(
        "com.apple.WebKit.WebContent", platform: true, path: "/Applications/Safari.app/Contents/XPCServices/WebContent")
    #expect(list.mutes(event(safari, [ordinaryFile])))
    #expect(!list.mutes(event(webContent, [ordinaryFile]), app: safari), "a platform helper is not muted via its app")
    let impostor = identity("com.apple.Safari", path: "/tmp/Safari.app")
    #expect(!list.mutes(event(impostor, [ordinaryFile])), "a non-platform binary claiming the signing id")
    #expect(!list.mutes(event(strangerTool, [ordinaryFile]), app: impostor), "a non-platform enclosing app claiming it")
    #expect(!list.mutes(event(impostor, [ordinaryFile]), app: impostor))
}

@Test func platformAppEntryMutesTheProcessItselfButNotItsHelpers() {
    let list = MuteList().adding([.app(.platform(signingID: "com.apple.Safari"), name: "Safari")])
    let copiedSafari = identity("com.apple.Safari", platform: true, path: "/Users/a/x/Safari.app")
    let evil = identity("com.example.evil", team: "EVILTEAM12", path: "/Users/a/x/Safari.app/Contents/MacOS/evil")
    let platformHelper = identity(
        "com.apple.WebKit.WebContent", platform: true, path: "/Users/a/x/Safari.app/Contents/XPCServices/WebContent")
    #expect(!list.mutes(event(evil, [ordinaryFile]), app: copiedSafari), "a non-platform process in a copied platform app")
    #expect(!list.mutes(event(platformHelper, [ordinaryFile]), app: copiedSafari), "a platform helper in a platform app")
    #expect(list.mutes(event(copiedSafari, [ordinaryFile])), "a direct process match")
    let platformNoID = identity(nil, platform: true, path: "/Users/a/x/Safari.app/Contents/MacOS/p")
    #expect(!list.mutes(event(platformNoID, [ordinaryFile]), app: copiedSafari))
    #expect(list.mutes(event(copiedSafari, [ordinaryFile]), app: copiedSafari), "the app process itself, with its app")
}

@Test func signedAppEntryNeedsTheSameTeamInsideTheApp() {
    let list = MuteList().adding([fooEntry])
    let copiedFoo = identity("com.example.foo", team: "FOOTEAM123", path: "/Users/a/x/Foo.app")
    let otherTeam = identity("com.example.evil", team: "EVILTEAM12", path: "/Users/a/x/Foo.app/Contents/MacOS/evil")
    let sameTeam = identity("com.example.foo.helper", team: "FOOTEAM123", path: "/Users/a/x/Foo.app/Contents/MacOS/helper")
    let platformInside = identity("com.apple.x", platform: true, path: "/Users/a/x/Foo.app/Contents/MacOS/x")
    let unsigned = identity(nil, team: nil, path: "/Users/a/x/Foo.app/Contents/MacOS/u")
    #expect(!list.mutes(event(otherTeam, [ordinaryFile]), app: copiedFoo), "another team inside a copied app")
    #expect(!list.mutes(event(platformInside, [ordinaryFile]), app: copiedFoo), "no team id")
    #expect(!list.mutes(event(unsigned, [ordinaryFile]), app: copiedFoo))
    #expect(list.mutes(event(sameTeam, [ordinaryFile]), app: copiedFoo), "a same-team helper")
    #expect(list.mutes(event(copiedFoo, [ordinaryFile])), "a direct process match")
    let directOtherPath = identity("com.example.foo", team: "FOOTEAM123", path: "/elsewhere/foo")
    #expect(list.mutes(event(directOtherPath, [ordinaryFile])), "direct matches ignore the path")
}

@Test func pathAppEntryDoesNotNeedTheProcessToAgree() {
    let list = MuteList().adding([.app(.path("/Applications/Foo.app", cdhash: nil), name: "Foo")])
    let anyHelper = identity("com.other.helper", team: "OTHERTEAM1", path: "/Applications/Foo.app/Contents/MacOS/h")
    #expect(list.mutes(event(anyHelper, [ordinaryFile]), app: fooApp))
}

@Test func appEntriesEqualByTarget() {
    let signed = MuteEntry.app(.signed(signingID: "a", teamID: "T"), name: "One")
    #expect(signed == .app(.signed(signingID: "a", teamID: "T"), name: "Two"), "the name is display only")
    #expect(signed != .app(.signed(signingID: "b", teamID: "T"), name: "One"))
    #expect(signed != .app(.signed(signingID: "a", teamID: "U"), name: "One"))
    #expect(signed != .app(.platform(signingID: "a"), name: "One"), "platform and signed are different targets")
    #expect(MuteEntry.app(.path("/A.app", cdhash: nil), name: "x") != .app(.path("/B.app", cdhash: nil), name: "x"))
    #expect(MuteEntry.path("/a/**") == .path("/a/**"))
    #expect(MuteEntry.path("/a/**") != .path("/A/**"), "path entries compare as written")
    #expect(MuteEntry.path("/a/**") != .app(.path("/a/**", cdhash: nil), name: ""))
    #expect([signed].contains(.app(.signed(signingID: "a", teamID: "T"), name: "Renamed")))
}

@Test func entryJSONShapeIsFixed() throws {
    let cases: [(MuteEntry, String)] = [
        (.path("~/Library/Caches/**"), #"{"path":"~\/Library\/Caches\/**"}"#),
        (.app(.signed(signingID: "com.example.foo", teamID: "ABCDE12345"), name: "Foo"),
         #"{"app":{"signing_id":"com.example.foo","team_id":"ABCDE12345"},"name":"Foo"}"#),
        (.app(.platform(signingID: "com.apple.Safari"), name: "Safari"),
         #"{"app":{"platform":true,"signing_id":"com.apple.Safari"},"name":"Safari"}"#),
        (.app(.path("/Applications/Foo.app", cdhash: nil), name: ""),
         #"{"app":{"path":"\/Applications\/Foo.app"},"name":""}"#),
    ]
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    for (entry, json) in cases {
        #expect(String(decoding: try encoder.encode(entry), as: UTF8.self) == json)
        let decoded = try JSONDecoder().decode(MuteEntry.self, from: Data(json.utf8))
        #expect(described([decoded]) == described([entry]), "\(json)")
    }
    #expect(throws: DecodingError.self) { try JSONDecoder().decode(MuteEntry.self, from: Data(#"{"path":{"_0":"/a"}}"#.utf8)) }
}

/// `count` bytes of a name or path field made of two-byte characters plus, when odd, one ASCII character.
private func sized(_ count: Int, prefix: String = "") -> String {
    let rest = count - prefix.utf8.count
    return prefix + String(repeating: "é", count: rest / 2) + String(repeating: "a", count: rest % 2)
}

@Test func invalidAppEntryRejected() {
    func app(_ target: TargetMatch, name: String = "Foo") -> MuteEntry { .app(target, name: name) }
    let valid: [MuteEntry] = [
        app(.signed(signingID: "com.example.foo", teamID: "FOOTEAM123")), app(.platform(signingID: "com.apple.Safari")),
        app(.path("/Applications/Foo.app", cdhash: nil)), app(.platform(signingID: "x"), name: ""),
        app(.platform(signingID: "x"), name: sized(256)), app(.platform(signingID: sized(1_024))),
        app(.signed(signingID: sized(1_024), teamID: sized(1_024))), app(.path(sized(1_024, prefix: "/"), cdhash: nil)),
    ]
    for entry in valid { #expect(entry.isValid, "\(entry)") }

    let invalid: [MuteEntry] = [
        app(.path("/Applications/Foo.app", cdhash: "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678")),
        app(.path("/Applications/Foo.app", cdhash: "")),
        app(.signed(signingID: "", teamID: "FOOTEAM123")), app(.signed(signingID: "x", teamID: "")),
        app(.platform(signingID: "")), app(.path("", cdhash: nil)), app(.path("Applications/Foo.app", cdhash: nil)),
        app(.platform(signingID: "x"), name: sized(257)), app(.platform(signingID: sized(1_025))),
        app(.signed(signingID: "x", teamID: sized(1_025))), app(.path(sized(1_025, prefix: "/"), cdhash: nil)),
    ]
    for entry in invalid { #expect(!entry.isValid, "\(entry)") }
}

@Test func pathEntryValidity() {
    for pattern in ["/Users/admin/**", "~/Documents/**", "**/node_modules/**", "/", "~", "/a/*.log", sized(1_024, prefix: "/")] {
        #expect(MuteEntry.path(pattern).isValid, "\(pattern.prefix(40))")
    }
    for pattern in ["", "relative/path", "a/b", "/a/**b", "/a/b**/c", "/**x", sized(1_025, prefix: "/")] {
        #expect(!MuteEntry.path(pattern).isValid, "\(pattern.prefix(40))")
    }
}

@Test func builtInStillApplies() {
    let list = MuteList.builtIn.adding([.path("/Users/admin/Library/Caches/**"), fooEntry])
    #expect(list.signingIDs == MuteList.builtIn.signingIDs)
    #expect(list.signingIDPrefixes == MuteList.builtIn.signingIDPrefixes)
    #expect(list.mutes(event(process("com.apple.mds", platform: true), [ordinaryFile])))
    #expect(list.mutes(event(process("com.apple.XProtectFramework.X", platform: true), [ordinaryFile])))
    #expect(!list.mutes(event(process("com.apple.mds", platform: false), [ordinaryFile])), "still platform only")
    #expect(list.mutes(event(strangerTool, ["/dev/null"])))
    #expect(list.mutes(event(strangerTool, ["/private/var/db/uuidtext/AB/cd"])))
    #expect(list.mutes(event(strangerTool, ["/Users/admin/Library/Caches/a"])), "the user's entry beside them")
    #expect(!list.mutes(event(strangerTool, [ordinaryFile])))
    let none = MuteList.builtIn.adding([])
    #expect(none.paths.count == MuteList.builtIn.paths.count && none.apps.isEmpty)
}

@Test func addingAccumulatesAcrossCalls() {
    let list = MuteList().adding([.path("/a/**")]).adding([fooEntry, .path("/b/**")])
    #expect(list.paths.count == 2)
    #expect(list.apps.count == 1)
    #expect(list.mutes(path: "/a/x") && list.mutes(path: "/b/x"))
}
