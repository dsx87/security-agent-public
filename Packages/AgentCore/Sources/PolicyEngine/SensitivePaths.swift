import PolicyModel

/// Locations where file activity is shown as sensitive. Display only: it never changes recording or rule matching.
public struct SensitivePaths: Sendable {
    public struct Entry: Sendable {
        public let pattern: String
        public let ops: Set<FileOp>
        /// Apps whose access to the location is normal.
        public let owners: [TargetMatch]
        private let glob: PathGlob?

        /// A pattern `PathGlob` rejects never matches.
        public init(_ pattern: String, ops: Set<FileOp>, owners: [TargetMatch] = []) {
            self.pattern = pattern
            self.ops = ops
            self.owners = owners
            glob = PathGlob(pattern)
        }

        func matches(origin: FlowOrigin, op: FileOp, path: PathGlob.Prepared, home: PathGlob.Prepared?) -> Bool {
            ops.contains(op) && glob?.matches(path, home: home) == true
                && !owners.contains { $0.matchesWithProcessAgreement(origin) }
        }
    }

    public let entries: [Entry]

    public init(entries: [Entry]) {
        self.entries = entries
    }

    public func isSensitive(origin: FlowOrigin, op: FileOp, path: String, home: String?) -> Bool {
        let path = PathGlob.Prepared(path)
        let home = home.map(PathGlob.Prepared.init)
        return entries.contains { $0.matches(origin: origin, op: op, path: path, home: home) }
    }

    public static let builtIn: SensitivePaths = {
        // Reading these is routine (every shell reads ~/.zshrc); changing them is the risk.
        let change: Set<FileOp> = [.write, .create, .delete, .rename]
        let every: Set<FileOp> = [.read, .write, .create, .delete, .rename, .exec]
        // Apple daemons seen reading these on a macOS 15 VM (2026-12-19) and on macOS 26 (2026-12-20). A platform entry matches the process only,
        // so a copied tool in a fake bundle can't claim one. Command-line tools that can be aimed at a file (security,
        // cat, sqlite3, tclsh, PlistBuddy, sftp-server) are deliberately absent. An unlisted daemon shows as sensitive.
        let keychain: [TargetMatch] = [
            "com.apple.securityd", "com.apple.secd", "com.apple.trustd", "com.apple.networkserviceproxy",
            "com.apple.identityservicesd", "com.apple.accountsd", "com.apple.sharingd", "com.apple.talagent",
            "com.apple.assistantd", "com.apple.dataaccess.dataaccessd", "com.apple.security.XPCKeychainSandboxCheck",
            "com.apple.Spotlight", "com.apple.Safari", "com.apple.ScopedBookmarkAgent",
            "com.apple.studentd",  // macOS 26: read the login keychain once (sa-26, 2026-12-20)
        ].map { .platform(signingID: $0) }
        // Daemons that walk the whole disk, owners of every entry: storage sizes for System Settings, and APFS
        // maintenance (macOS 26, 43,838 reads in 9 s on sa-26).
        let scanners: [TargetMatch] = ["com.apple.StorageManagement.Service", "com.apple.apfsd"]
            .map { .platform(signingID: $0) }
        let safari: [TargetMatch] = [
            "com.apple.Safari", "com.apple.Safari.History", "com.apple.Safari.PasswordBreachAgent",
            "com.apple.SafariBookmarksSyncAgent", "com.apple.WebKit.Networking", "com.apple.WebKit.GPU",
            "com.apple.WebKit.WebContent", "com.apple.cfprefsd", "com.apple.containermanagerd", "com.apple.cloudd",
            "com.apple.deleted", "com.apple.syncdefaultsd", "com.apple.UserEventAgent", "com.apple.localizationswitcherd",
            "com.apple.ScopedBookmarkAgent", "com.apple.appkit.xpc.openAndSavePanelService", "com.apple.runningboardd",
            "com.apple.Safari.SafariLinkExtension", "com.apple.Safari.SafariWidgetExtension", "com.apple.Safari.SearchHelper",
            "com.apple.AuthenticationServicesCore.AuthenticationServicesAgent",
        ].map { .platform(signingID: $0) }
        // Third-party signing and team ids. Chrome, Firefox and Brave were checked on macOS 26 (2026-12-27); Arc comes
        // from the vendor's published signature and is not checked on a VM.
        // The updater runs from ~/Library/Application Support/Google, outside the Chrome app.
        let chrome: [TargetMatch] = [
            .signed(signingID: "com.google.Chrome", teamID: "EQHXZ8M8AV"),
            .signed(signingID: "com.google.GoogleUpdater", teamID: "EQHXZ8M8AV"),
        ]
        let firefox: [TargetMatch] = [.signed(signingID: "org.mozilla.firefox", teamID: "43AQ936H96")]
        let arc: [TargetMatch] = [.signed(signingID: "company.thebrowser.Browser", teamID: "S6N382Y83G")]
        let brave: [TargetMatch] = [.signed(signingID: "com.brave.Browser", teamID: "KL8N8XSYF4")]
        let entries: [Entry] = [
            // Persistence
            Entry("~/.zshrc", ops: change),
            Entry("~/.zshenv", ops: change),
            Entry("~/.zprofile", ops: change),
            Entry("~/.bashrc", ops: change),
            Entry("~/.bash_profile", ops: change),
            Entry("~/.profile", ops: change),
            Entry("~/.gitconfig", ops: change),
            Entry("~/.cargo/config.toml", ops: change),
            Entry("~/.claude/settings.json", ops: change),
            Entry("~/.claude.json", ops: change),
            Entry("~/Library/Application Support/Code/User/settings.json", ops: change),
            Entry("~/Library/LaunchAgents/**", ops: change),
            Entry("/Library/LaunchAgents/**", ops: change),
            Entry("/Library/LaunchDaemons/**", ops: change),
            Entry("/private/var/at/**", ops: change),
            // Secrets
            Entry("~/.ssh/**", ops: every),
            Entry("~/.aws/**", ops: every),
            Entry("~/.config/gcloud/**", ops: every),
            Entry("~/.kube/**", ops: every),
            Entry("~/.docker/config.json", ops: every),
            Entry("~/.npmrc", ops: every),
            Entry("~/.pypirc", ops: every),
            Entry("~/.netrc", ops: every),
            Entry("~/.cargo/credentials.toml", ops: every),
            Entry("**/.env", ops: every),
            Entry("**/.env.*", ops: every),
            Entry("~/Library/Keychains/**", ops: every, owners: keychain),
            Entry("~/Library/Safari/**", ops: every, owners: safari),
            Entry("~/Library/Containers/com.apple.Safari/**", ops: every, owners: safari),
            Entry("~/Library/Application Support/Google/Chrome/**", ops: every, owners: chrome),
            Entry("~/Library/Application Support/Firefox/Profiles/**", ops: every, owners: firefox),
            Entry("~/Library/Application Support/Arc/**", ops: every, owners: arc),
            Entry("~/Library/Application Support/BraveSoftware/**", ops: every, owners: brave),
        ]
        return SensitivePaths(entries: entries.map { Entry($0.pattern, ops: $0.ops, owners: $0.owners + scanners) })
    }()
}
