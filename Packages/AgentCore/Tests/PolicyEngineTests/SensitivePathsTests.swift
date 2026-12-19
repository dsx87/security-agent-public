import Foundation
import PolicyEngine
import PolicyModel
import Testing

// Expectations come from the M3B plan's "Ops per entry", "Owners" and "The built-in list" decisions.

private let home = "/Users/alice"
private let allOps: [FileOp] = [.read, .write, .create, .delete, .rename, .exec]
private let changeOps: [FileOp] = [.write, .create, .delete, .rename]

private func program(
    _ signingID: String? = "com.example.tool", team: String? = "TEAM000001", platform: Bool = false,
    path: String = "/opt/tool/tool"
) -> ProcessIdentity {
    ProcessIdentity(signingID: signingID, teamID: team, cdhash: nil, isPlatform: platform, path: path, uid: 501)
}

private func origin(_ process: ProcessIdentity = program(), app: ProcessIdentity? = nil) -> FlowOrigin {
    FlowOrigin(process: process, app: app)
}

private func list(_ entries: SensitivePaths.Entry...) -> SensitivePaths { SensitivePaths(entries: entries) }

private func isSensitive(
    _ list: SensitivePaths, _ path: String, _ op: FileOp = .read, by who: FlowOrigin = origin(), home: String? = home
) -> Bool {
    list.isSensitive(origin: who, op: op, path: path, home: home)
}

private let builtIn = SensitivePaths.builtIn

// MARK: - Ops

@Test func writeOnlyEntryIgnoresReads() {
    let zshrc = list(.init("~/.zshrc", ops: [.write]))
    #expect(isSensitive(zshrc, "/Users/alice/.zshrc", .write))
    for op in allOps where op != .write {
        #expect(!isSensitive(zshrc, "/Users/alice/.zshrc", op), "\(op) is not in the entry's ops")
    }
}

@Test func persistenceLocationsCountChangesButNotReads() {
    let paths = [
        "/Users/alice/.zshrc", "/Users/alice/.zshenv", "/Users/alice/.zprofile", "/Users/alice/.bashrc",
        "/Users/alice/.bash_profile", "/Users/alice/.profile", "/Users/alice/.gitconfig",
        "/Users/alice/.cargo/config.toml", "/Users/alice/.claude/settings.json", "/Users/alice/.claude.json",
        "/Users/alice/Library/Application Support/Code/User/settings.json",
        "/Users/alice/Library/LaunchAgents/com.evil.plist", "/Library/LaunchAgents/com.evil.plist",
        "/Library/LaunchDaemons/com.evil.plist", "/private/var/at/jobs/job",
    ]
    for path in paths {
        for op in changeOps { #expect(isSensitive(builtIn, path, op), "\(op) \(path)") }
        for op in [FileOp.read, .exec] { #expect(!isSensitive(builtIn, path, op), "\(op) \(path) is routine") }
    }
}

@Test func allOpsEntryCountsEveryOp() {
    let secret = list(.init("~/.ssh/**", ops: Set(allOps)))
    for op in allOps { #expect(isSensitive(secret, "/Users/alice/.ssh/id_ed25519", op), "\(op)") }
}

@Test func secretLocationsCountEveryOp() {
    let paths = [
        "/Users/alice/.ssh/id_ed25519", "/Users/alice/.ssh/config", "/Users/alice/.aws/credentials",
        "/Users/alice/.config/gcloud/credentials.db", "/Users/alice/.kube/config", "/Users/alice/.docker/config.json",
        "/Users/alice/.npmrc", "/Users/alice/.pypirc", "/Users/alice/.netrc", "/Users/alice/.cargo/credentials.toml",
    ]
    for path in paths {
        for op in allOps { #expect(isSensitive(builtIn, path, op), "\(op) \(path)") }
    }
}

@Test func unlistedPathsAndOpsAreNotSensitive() {
    for path in ["/Users/alice/notes.txt", "/tmp/a", "/Users/alice/.sshx/key", "/Users/alice/.zshrc.bak"] {
        for op in allOps { #expect(!isSensitive(builtIn, path, op), "\(op) \(path)") }
    }
}

@Test func emptyListIsNeverSensitive() {
    let none = SensitivePaths(entries: [])
    for op in allOps { #expect(!isSensitive(none, "/Users/alice/.ssh/id", op)) }
}

// MARK: - Owners

@Test func ownerIsNotSensitive() {
    let owner = TargetMatch.signed(signingID: "com.example.owner", teamID: "OWNERTEAM1")
    let other = TargetMatch.signed(signingID: "com.example.other", teamID: "OTHERTEAM1")
    let entry = list(.init("~/Secret/**", ops: Set(allOps), owners: [owner, other]))
    let path = "/Users/alice/Secret/data"
    #expect(!isSensitive(entry, path, by: origin(program("com.example.owner", team: "OWNERTEAM1"))))
    #expect(!isSensitive(entry, path, by: origin(program("com.example.other", team: "OTHERTEAM1"))), "any owner suffices")
    #expect(isSensitive(entry, path, by: origin(program("com.example.owner", team: "OTHERTEAM1"))), "same id, other team")
    #expect(isSensitive(entry, path, by: origin(program("com.example.stranger", team: "OWNERTEAM1"))), "same team, other id")
    #expect(isSensitive(entry, path, by: origin(program(nil, team: nil))), "an identity with no signing data")
}

@Test func ownerIsExemptForEveryOp() {
    let owner = TargetMatch.signed(signingID: "com.example.owner", teamID: "OWNERTEAM1")
    let entry = list(.init("~/Secret/**", ops: Set(allOps), owners: [owner]))
    for op in allOps {
        #expect(!isSensitive(entry, "/Users/alice/Secret/x", op, by: origin(program("com.example.owner", team: "OWNERTEAM1"))))
    }
}

@Test func pathOwnerMatchesByExecutablePath() {
    let entry = list(.init("~/Secret/**", ops: Set(allOps), owners: [.path("/opt/owner/owner", cdhash: nil)]))
    #expect(!isSensitive(entry, "/Users/alice/Secret/x", by: origin(program(path: "/opt/owner/owner"))))
    #expect(isSensitive(entry, "/Users/alice/Secret/x", by: origin(program(path: "/opt/impostor/owner"))))
}

@Test func platformOwnerNeedsPlatformBinary() {
    let entry = list(.init("~/Library/Safari/**", ops: Set(allOps), owners: [.platform(signingID: "com.apple.Safari")]))
    let path = "/Users/alice/Library/Safari/History.db"
    #expect(!isSensitive(entry, path, by: origin(program("com.apple.Safari", team: nil, platform: true))))
    #expect(
        isSensitive(entry, path, by: origin(program("com.apple.Safari", team: "TEAM000001", platform: false))),
        "a binary that only claims the signing id")
    #expect(isSensitive(entry, path, by: origin(program("com.apple.Safari", team: nil, platform: false))))
}

@Test func ownerMatchesEnclosingApp() {
    let owner = TargetMatch.signed(signingID: "com.example.owner", teamID: "OWNERTEAM1")
    let entry = list(.init("~/Secret/**", ops: Set(allOps), owners: [owner]))
    let ownerApp = program("com.example.owner", team: "OWNERTEAM1", path: "/Applications/Owner.app")
    let helper = program("com.example.owner.helper", team: "OWNERTEAM1", path: "/Applications/Owner.app/Contents/Helper")
    let strangerApp = program("com.example.stranger", team: "OWNERTEAM1", path: "/Applications/Stranger.app")
    let path = "/Users/alice/Secret/x"
    #expect(!isSensitive(entry, path, by: origin(helper, app: ownerApp)), "a helper inside the owner's app")
    #expect(isSensitive(entry, path, by: origin(helper, app: strangerApp)))
    #expect(isSensitive(entry, path, by: origin(helper, app: nil)))
}

@Test func launcherDoesNotMakeAnOwner() {
    let owner = TargetMatch.signed(signingID: "com.example.owner", teamID: "OWNERTEAM1")
    let entry = list(.init("~/Secret/**", ops: Set(allOps), owners: [owner]))
    let launcher = program("com.example.owner", team: "OWNERTEAM1")
    let who = FlowOrigin(process: program(), app: nil, launchedBy: launcher)
    #expect(isSensitive(entry, "/Users/alice/Secret/x", by: who), "a process the owner launched is still a stranger")
}

@Test func anotherEntryStillCountsWhenAnOwnerIsExemptFromOne() {
    let owner = TargetMatch.signed(signingID: "com.example.owner", teamID: "OWNERTEAM1")
    let entries = list(
        .init("~/Secret/**", ops: Set(allOps), owners: [owner]), .init("**/token", ops: Set(allOps)))
    #expect(isSensitive(entries, "/Users/alice/Secret/token", by: origin(program("com.example.owner", team: "OWNERTEAM1"))))
}

@Test func builtInOwnersAreExemptOnTheirOwnLocation() {
    let securityd = origin(program("com.apple.securityd", team: nil, platform: true, path: "/usr/sbin/securityd"))
    let safari = origin(program("com.apple.Safari", team: nil, platform: true, path: "/Applications/Safari.app"))
    let chrome = origin(
        program("com.google.Chrome", team: "EQHXZ8M8AV", path: "/Applications/Google Chrome.app"))
    let keychains = "/Users/alice/Library/Keychains/login.keychain-db"
    let safariData = "/Users/alice/Library/Safari/History.db"
    let chromeData = "/Users/alice/Library/Application Support/Google/Chrome/Default/Cookies"
    #expect(!isSensitive(builtIn, keychains, by: securityd))
    #expect(!isSensitive(builtIn, safariData, by: safari))
    #expect(!isSensitive(builtIn, chromeData, by: chrome))
    // Not wanted: an owner's exemption stops at its own location, and strangers are flagged.
    #expect(isSensitive(builtIn, chromeData, by: safari))
    #expect(isSensitive(builtIn, safariData, by: chrome))
    #expect(isSensitive(builtIn, keychains, by: safari))
    #expect(isSensitive(builtIn, keychains, by: origin()))
    #expect(isSensitive(builtIn, "/Users/alice/.ssh/id_ed25519", by: securityd), "ssh keys have no owner")
}

// MARK: - Patterns and home

@Test func dotEnvAnywhere() {
    for path in [
        "/.env", "/work/.env", "/Users/alice/proj/deep/er/.env", "/work/.env.local", "/work/.env.production",
        "/Users/alice/.env",
    ] {
        for op in allOps { #expect(isSensitive(builtIn, path, op), "\(op) \(path)") }
        #expect(isSensitive(builtIn, path, .read, home: nil), "no home needed: \(path)")
    }
    for path in ["/work/.envrc", "/work/env", "/work/dotenv", "/work/.env/readme", "/work/a.env"] {
        #expect(!isSensitive(builtIn, path, .read), "\(path)")
    }
}

@Test func tildeUsesGivenHome() {
    let ssh = "/Users/bob/.ssh/id_ed25519"
    #expect(!isSensitive(builtIn, ssh, home: "/Users/alice"), "another user's home is not this user's ~")
    #expect(isSensitive(builtIn, ssh, home: "/Users/bob"))
    #expect(isSensitive(builtIn, "/Users/alice/.ssh/id_ed25519", home: "/Users/alice"))
    #expect(isSensitive(builtIn, "/var/root/.ssh/id_rsa", home: "/var/root"))
    #expect(isSensitive(builtIn, "/Users/bob/.zshrc", .write, home: "/Users/bob"))
    #expect(!isSensitive(builtIn, "/Users/bob/.zshrc", .write, home: "/Users/alice"))
}

@Test func noHomeNoTildeMatch() {
    for path in ["/Users/alice/.ssh/id_ed25519", "/Users/alice/.aws/credentials", "/Users/alice/.npmrc"] {
        #expect(!isSensitive(builtIn, path, home: nil), "\(path)")
    }
    #expect(!isSensitive(builtIn, "/Users/alice/.zshrc", .write, home: nil))
    #expect(
        isSensitive(builtIn, "/Library/LaunchDaemons/com.evil.plist", .create, home: nil),
        "a location with no ~ still matches without a home")
    #expect(isSensitive(builtIn, "/Library/LaunchAgents/com.evil.plist", .write, home: nil))
    #expect(isSensitive(builtIn, "/private/var/at/jobs/j", .write, home: nil))
}

@Test func invalidPatternNeverMatches() {
    let bad = list(.init("~/a/***/b[", ops: Set(allOps)))
    #expect(!isSensitive(bad, "/Users/alice/a/x/b["))
    let mixed = list(.init("[bad", ops: Set(allOps)), .init("~/ok", ops: [.read]))
    #expect(isSensitive(mixed, "/Users/alice/ok"), "a bad entry does not stop the others")
}

// MARK: - Built-in list

@Test func everyBuiltInPatternCompiles() throws {
    let other = origin(program("com.example.unrelated", team: "UNRELATED1"))
    #expect(builtIn.entries.count >= 30)
    for entry in builtIn.entries {
        #expect(PathGlob(entry.pattern) != nil, "\(entry.pattern) does not compile")
        #expect(!entry.ops.isEmpty, "\(entry.pattern) counts no op")
        // A concrete path made by plain substitution, so a private compile failure shows as "never matches".
        let sample = entry.pattern
            .replacingOccurrences(of: "~", with: home)
            .replacingOccurrences(of: "**/", with: "/work/proj/")
            .replacingOccurrences(of: "/**", with: "/deep/file")
            .replacingOccurrences(of: "*", with: "local")
        for op in entry.ops {
            #expect(isSensitive(builtIn, sample, op, by: other), "\(op) \(sample) from \(entry.pattern)")
        }
    }
}

@Test func builtInListCoversThePlannedLocations() {
    let patterns = Set(builtIn.entries.map(\.pattern))
    let planned = [
        "~/.zshrc", "~/.zshenv", "~/.zprofile", "~/.bashrc", "~/.bash_profile", "~/.profile", "~/.gitconfig",
        "~/.cargo/config.toml", "~/.claude/settings.json", "~/.claude.json",
        "~/Library/Application Support/Code/User/settings.json", "~/Library/LaunchAgents/**", "/Library/LaunchAgents/**",
        "/Library/LaunchDaemons/**", "/private/var/at/**", "~/.ssh/**", "~/.aws/**", "~/.config/gcloud/**", "~/.kube/**",
        "~/.docker/config.json", "~/.npmrc", "~/.pypirc", "~/.netrc", "~/.cargo/credentials.toml", "**/.env",
        "**/.env.*", "~/Library/Keychains/**", "~/Library/Safari/**", "~/Library/Application Support/Google/Chrome/**",
        "~/Library/Application Support/Firefox/Profiles/**", "~/Library/Application Support/Arc/**",
        "~/Library/Application Support/BraveSoftware/**",
    ]
    for pattern in planned { #expect(patterns.contains(pattern), "\(pattern) is missing from the built-in list") }
}

@Test func browserProfilesAreSensitiveToOtherApps() {
    let stranger = origin()
    for path in [
        "/Users/alice/Library/Safari/Cookies.binarycookies",
        "/Users/alice/Library/Containers/com.apple.Safari/Data/x",
        "/Users/alice/Library/Application Support/Google/Chrome/Default/Login Data",
        "/Users/alice/Library/Application Support/Firefox/Profiles/abc.default/logins.json",
        "/Users/alice/Library/Application Support/Arc/User Data/Default/Cookies",
        "/Users/alice/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies",
    ] {
        for op in allOps { #expect(isSensitive(builtIn, path, op, by: stranger), "\(op) \(path)") }
    }
}
