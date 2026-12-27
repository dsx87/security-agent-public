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

@Test func anotherEntryStillCountsWhenAnOwnerIsExemptFromOne() {
    let owner = TargetMatch.signed(signingID: "com.example.owner", teamID: "OWNERTEAM1")
    let entries = list(
        .init("~/Secret/**", ops: Set(allOps), owners: [owner]), .init("**/token", ops: Set(allOps)))
    #expect(isSensitive(entries, "/Users/alice/Secret/token", by: origin(program("com.example.owner", team: "OWNERTEAM1"))))
}

@Test func builtInOwnersAreExemptOnTheirOwnLocation() {
    let chrome = origin(
        program("com.google.Chrome", team: "EQHXZ8M8AV", path: "/Applications/Google Chrome.app"))
    let stranger = origin()
    let keychains = "/Users/alice/Library/Keychains/login.keychain-db"
    let safariData = "/Users/alice/Library/Safari/History.db"
    let chromeData = "/Users/alice/Library/Application Support/Google/Chrome/Default/Cookies"
    #expect(!isSensitive(builtIn, chromeData, by: chrome))
    // Not wanted: an owner's exemption stops at its own location, and strangers are flagged.
    #expect(isSensitive(builtIn, safariData, by: chrome))
    #expect(isSensitive(builtIn, keychains, by: chrome))
    #expect(isSensitive(builtIn, "/Users/alice/.ssh/id_ed25519", by: chrome))
    #expect(isSensitive(builtIn, chromeData, by: stranger))
    #expect(isSensitive(builtIn, safariData, by: stranger))
    #expect(isSensitive(builtIn, keychains, by: stranger))
    #expect(isSensitive(builtIn, "/Users/alice/.ssh/id_ed25519", by: stranger))
}

// MARK: - System services

private let keychains = "/Users/alice/Library/Keychains/login.keychain-db"
private let safariData = "/Users/alice/Library/Safari/History.db"
private let safariContainer =
    "/Users/alice/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"
private let appleLocations = [keychains, safariData, safariContainer]
private let otherLocations = [
    "/Users/alice/Library/Application Support/Google/Chrome/Default/Cookies",
    "/Users/alice/Library/Application Support/Firefox/Profiles/abc.default/logins.json",
    "/Users/alice/Library/Application Support/Arc/User Data/Default/Cookies",
    "/Users/alice/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies",
    "/Users/alice/.ssh/id_ed25519",
]
private let allLocations = appleLocations + otherLocations

private let keychainDaemons = [
    "com.apple.securityd", "com.apple.secd", "com.apple.trustd", "com.apple.networkserviceproxy",
    "com.apple.identityservicesd", "com.apple.accountsd", "com.apple.sharingd", "com.apple.talagent",
    "com.apple.assistantd", "com.apple.dataaccess.dataaccessd", "com.apple.security.XPCKeychainSandboxCheck",
    "com.apple.Spotlight", "com.apple.Safari", "com.apple.ScopedBookmarkAgent", "com.apple.studentd",
]
private let safariDaemons = [
    "com.apple.Safari", "com.apple.Safari.History", "com.apple.Safari.PasswordBreachAgent",
    "com.apple.SafariBookmarksSyncAgent", "com.apple.WebKit.Networking", "com.apple.WebKit.GPU",
    "com.apple.WebKit.WebContent", "com.apple.cfprefsd", "com.apple.containermanagerd", "com.apple.cloudd",
    "com.apple.deleted", "com.apple.syncdefaultsd", "com.apple.UserEventAgent", "com.apple.localizationswitcherd",
    "com.apple.ScopedBookmarkAgent", "com.apple.appkit.xpc.openAndSavePanelService", "com.apple.runningboardd",
    "com.apple.Safari.SafariLinkExtension", "com.apple.Safari.SafariWidgetExtension", "com.apple.Safari.SearchHelper",
    "com.apple.AuthenticationServicesCore.AuthenticationServicesAgent",
]
private let keychainOnly = keychainDaemons.filter { !safariDaemons.contains($0) }
private let safariOnly = safariDaemons.filter { !keychainDaemons.contains($0) }

private let aimableTools: [(signingID: String, path: String)] = [
    ("com.apple.cat", "/bin/cat"),
    ("com.apple.security", "/usr/bin/security"),
    ("com.apple.sqlite3", "/usr/bin/sqlite3"),
    ("com.apple.python3", "/usr/bin/python3"),
    ("com.apple.git", "/Library/Developer/CommandLineTools/usr/bin/git"),
    (
        "com.apple.python3",
        "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python"
    ),
    ("com.tcltk.tclsh", "/System/Library/Frameworks/Tcl.framework/Versions/8.5/tclsh8.5"),
    ("com.apple.sftp-server", "/usr/libexec/sftp-server"),
    ("com.apple.PlistBuddy", "/usr/libexec/PlistBuddy"),
    ("com.apple.jsc", "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc"),
]

private func platformOrigin(_ signingID: String, path: String = "/usr/libexec/daemon", app: ProcessIdentity? = nil)
    -> FlowOrigin
{
    origin(program(signingID, team: nil, platform: true, path: path), app: app)
}

@Test func listedDaemonsAreNotSensitiveOnTheirLocations() {
    let paths = ["/usr/libexec/d", "/usr/sbin/d", "/System/Library/CoreServices/d", "/Applications/Safari.app/d", "/tmp/d"]
    for (ids, locations) in [(keychainDaemons, [keychains]), (safariDaemons, [safariData, safariContainer])] {
        for id in ids {
            for path in paths {
                for location in locations {
                    for op in allOps {
                        #expect(!isSensitive(builtIn, location, op, by: platformOrigin(id, path: path)), "\(id) \(path) \(op) \(location)")
                    }
                }
            }
        }
    }
}

@Test func theSameSigningIDsAsNonPlatformBinariesAreSensitive() {
    for (ids, locations) in [(keychainDaemons, [keychains]), (safariDaemons, [safariData, safariContainer])] {
        for id in ids {
            for team in [nil, "TEAM000001"] {
                let who = origin(program(id, team: team, platform: false, path: "/usr/libexec/d"))
                for location in locations { #expect(isSensitive(builtIn, location, by: who), "\(id) team \(team ?? "nil") \(location)") }
            }
        }
    }
}

@Test func aimablePlatformToolsAreSensitiveEverywhere() {
    for tool in aimableTools {
        for path in allLocations {
            for op in allOps {
                #expect(
                    isSensitive(builtIn, path, op, by: platformOrigin(tool.signingID, path: tool.path)),
                    "\(tool.path) \(op) \(path)")
            }
        }
    }
}

@Test func anUnlistedPlatformDaemonIsSensitiveEverywhere() {
    let newd = platformOrigin("com.apple.newd", path: "/usr/libexec/newd")
    for path in allLocations {
        for op in allOps { #expect(isSensitive(builtIn, path, op, by: newd), "\(op) \(path)") }
    }
}

@Test func keychainDaemonsAreSensitiveOnSafariDataUnlessAlsoSafariOwners() {
    #expect(!keychainOnly.isEmpty && !safariOnly.isEmpty)
    for id in keychainOnly {
        for path in [safariData, safariContainer] {
            #expect(isSensitive(builtIn, path, by: platformOrigin(id)), "\(id) \(path)")
        }
    }
    for id in safariOnly { #expect(isSensitive(builtIn, keychains, by: platformOrigin(id)), "\(id)") }
}

@Test func safariIsAnOwnerOfBothKeychainsAndSafariData() {
    for path in appleLocations {
        for op in allOps {
            #expect(!isSensitive(builtIn, path, op, by: platformOrigin("com.apple.Safari", path: "/Applications/Safari.app/Contents/MacOS/Safari")), "\(op) \(path)")
        }
    }
}

@Test func listedDaemonsAreSensitiveOnLocationsWithoutAnAppleOwner() {
    for id in Set(keychainDaemons + safariDaemons) {
        for path in otherLocations {
            #expect(isSensitive(builtIn, path, by: platformOrigin(id)), "\(id) \(path)")
        }
    }
}

private let scanners = [
    ("com.apple.StorageManagement.Service", "/System/Library/PrivateFrameworks/StorageManagement.framework/Versions/A/XPCServices/StorageManagementService.xpc/Contents/MacOS/StorageManagementService"),
    ("com.apple.apfsd", "/usr/libexec/apfsd"),
]

@Test func diskScannersAreNotSensitiveAnywhere() {
    let everyPath = allLocations + [
        "/Users/alice/.zshrc", "/Users/alice/.aws/credentials", "/Users/alice/project/.env", "/Library/LaunchDaemons/x.plist",
    ]
    for (id, binary) in scanners {
        for path in everyPath {
            for op in allOps { #expect(!isSensitive(builtIn, path, op, by: platformOrigin(id, path: binary)), "\(id) \(op) \(path)") }
            let copy = origin(program(id, team: nil, platform: false, path: binary))
            #expect(isSensitive(builtIn, path, .write, by: copy), "non-platform \(id) \(path)")
        }
    }
}

@Test func sshdSessionIsSensitiveOnSsh() {
    let sshd = platformOrigin("com.apple.sshd-session", path: "/usr/libexec/sshd-session")
    for op in allOps { #expect(isSensitive(builtIn, "/Users/alice/.ssh/authorized_keys", op, by: sshd), "\(op)") }
}

@Test func platformOwnerNeverMatchesThroughTheEnclosingApp() {
    let safariApp = program("com.apple.Safari", team: nil, platform: true, path: "/Applications/Safari.app")
    for tool in aimableTools + [("com.apple.newd", "/usr/libexec/newd"), ("com.apple.Safari.helper", "/Applications/Safari.app/h")] {
        for path in appleLocations {
            #expect(isSensitive(builtIn, path, by: platformOrigin(tool.0, path: tool.1, app: safariApp)), "\(tool.1) \(path)")
        }
    }
}

@Test func nonPlatformBinariesStaySensitiveWhereverTheyLive() {
    let paths = [
        "/usr/libexec/x", "/usr/sbin/x", "/System/Library/CoreServices/x", "/usr/bin/x", "/bin/x", "/tmp/x",
        "/Applications/Safari.app/Contents/MacOS/Safari",
    ]
    for binary in paths {
        let who = origin(program("com.apple.securityd", team: nil, platform: false, path: binary))
        for path in allLocations {
            #expect(isSensitive(builtIn, path, .read, by: who), "\(binary) \(path)")
        }
    }
}

@Test func platformEnclosingAppDoesNotExemptANonPlatformProcess() {
    let safariApp = program("com.apple.Safari", team: nil, platform: true, path: "/Applications/Safari.app")
    let plugin = program("com.evil.plugin", team: "EVILTEAM01", platform: false, path: "/Applications/Safari.app/x")
    for path in allLocations {
        #expect(isSensitive(builtIn, path, .read, by: origin(plugin, app: safariApp)), "\(path)")
    }
}

@Test func listedDaemonIsExemptRegardlessOfItsEnclosingApp() {
    let thirdParty = program("com.example.host", team: "TEAM000001", path: "/Applications/Host.app")
    #expect(!isSensitive(builtIn, keychains, by: platformOrigin("com.apple.securityd", app: thirdParty)))
    #expect(!isSensitive(builtIn, safariData, by: platformOrigin("com.apple.cfprefsd", app: thirdParty)))
}

@Test func platformDaemonsAreStillFlaggedOnOtherSensitiveLocations() {
    let daemon = platformOrigin("com.apple.securityd", path: "/usr/libexec/securityd")
    #expect(isSensitive(builtIn, "/Users/alice/.aws/credentials", .read, by: daemon))
    #expect(isSensitive(builtIn, "/Users/alice/.zshrc", .write, by: daemon))
    #expect(isSensitive(builtIn, "/Users/alice/.zshrc", .rename, by: daemon))
    #expect(isSensitive(builtIn, "/work/.env", .read, by: daemon))
    #expect(isSensitive(builtIn, "/Users/alice/Library/LaunchAgents/com.evil.plist", .create, by: daemon))
}

@Test func thirdPartyBrowserOwnerStillNeedsProcessAgreementOnItsProfile() {
    let chromeApp = program("com.google.Chrome", team: "EQHXZ8M8AV", path: "/Applications/Google Chrome.app")
    let planted = program("com.evil.x", team: "EVILTEAM01", path: "/Applications/Google Chrome.app/x")
    let cookies = "/Users/alice/Library/Application Support/Google/Chrome/Default/Cookies"
    #expect(isSensitive(builtIn, cookies, by: origin(planted, app: chromeApp)))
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

// MARK: - Process agreement

@Test func chromeProfileIsSensitiveToABinaryPlantedInACopiedChromeBundle() {
    let chromeApp = program("com.google.Chrome", team: "EQHXZ8M8AV", path: "/tmp/Google Chrome.app")
    let planted = program("com.evil.x", team: "EVILTEAM01", path: "/tmp/Google Chrome.app/x")
    let cookies = "/Users/alice/Library/Application Support/Google/Chrome/Default/Cookies"
    #expect(isSensitive(builtIn, cookies, by: origin(planted, app: chromeApp)))
}

@Test func chromeProfileIsNotSensitiveToItsOwnSameTeamHelper() {
    let chromeApp = program("com.google.Chrome", team: "EQHXZ8M8AV", path: "/Applications/Google Chrome.app")
    let helper = program(
        "com.google.Chrome.helper", team: "EQHXZ8M8AV", path: "/Applications/Google Chrome.app/Contents/Helper")
    let cookies = "/Users/alice/Library/Application Support/Google/Chrome/Default/Cookies"
    #expect(!isSensitive(builtIn, cookies, by: origin(helper, app: chromeApp)))
}

@Test func googleUpdaterOwnsTheChromeProfileOnly() {
    let path = "/Users/alice/Library/Application Support/Google/Chrome/Crashpad/settings.dat"
    let updater = origin(program("com.google.GoogleUpdater", team: "EQHXZ8M8AV"))
    #expect(!isSensitive(builtIn, path, by: updater))
    #expect(isSensitive(builtIn, "/Users/alice/.ssh/id_ed25519", by: updater))
    #expect(isSensitive(builtIn, path, by: origin(program("com.google.GoogleUpdater", team: "TEAM000001"))))
}
