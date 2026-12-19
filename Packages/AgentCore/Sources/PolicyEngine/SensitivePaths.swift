import PolicyModel

/// Locations where file activity is shown as sensitive. Display only: it never changes recording or rule matching.
public struct SensitivePaths: Sendable {
    public struct Entry: Sendable {
        public let pattern: String
        public let ops: Set<FileOp>
        /// Apps whose access to the location is normal.
        public let owners: [TargetMatch]
        /// System services count as owners: the origin's process is a platform binary under /System, /usr/libexec or
        /// /usr/sbin.
        public let systemOwned: Bool
        private let glob: PathGlob?

        /// A pattern `PathGlob` rejects never matches.
        public init(_ pattern: String, ops: Set<FileOp>, owners: [TargetMatch] = [], systemOwned: Bool = false) {
            self.pattern = pattern
            self.ops = ops
            self.owners = owners
            self.systemOwned = systemOwned
            glob = PathGlob(pattern)
        }

        func matches(origin: FlowOrigin, op: FileOp, path: PathGlob.Prepared, home: PathGlob.Prepared?) -> Bool {
            ops.contains(op) && glob?.matches(path, home: home) == true
                && !(systemOwned && Self.isSystemService(origin.process))
                && !owners.contains { $0.matchesWithProcessAgreement(origin) }
        }

        // Daemons live under /System, /usr/libexec and /usr/sbin and can't be aimed at a file. Command-line tools
        // that can (/bin, /usr/bin, Command Line Tools under /Library/Developer) are platform too, so they stay
        // sensitive. Non-platform binaries can't claim platform. Only the process counts, never the enclosing app.
        private static func isSystemService(_ process: ProcessIdentity) -> Bool {
            process.isPlatform
                && ["/System/", "/usr/libexec/", "/usr/sbin/"].contains { process.path.hasPrefix($0) }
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
        // Safari runs from the App cryptex under /System on macOS 15; the owner also covers /Applications/Safari.app.
        let safari: [TargetMatch] = [.platform(signingID: "com.apple.Safari")]
        // Unverified: third-party signing and team ids from each vendor's published signature, not checked on a VM.
        let chrome: [TargetMatch] = [.signed(signingID: "com.google.Chrome", teamID: "EQHXZ8M8AV")]
        let firefox: [TargetMatch] = [.signed(signingID: "org.mozilla.firefox", teamID: "43AQ936H96")]
        let arc: [TargetMatch] = [.signed(signingID: "company.thebrowser.Browser", teamID: "S6N382Y83G")]
        let brave: [TargetMatch] = [.signed(signingID: "com.brave.Browser", teamID: "KL8N8XSYF4")]
        return SensitivePaths(entries: [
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
            Entry("~/Library/Keychains/**", ops: every, systemOwned: true),
            Entry("~/Library/Safari/**", ops: every, owners: safari, systemOwned: true),
            Entry("~/Library/Containers/com.apple.Safari/**", ops: every, owners: safari, systemOwned: true),
            Entry("~/Library/Application Support/Google/Chrome/**", ops: every, owners: chrome),
            Entry("~/Library/Application Support/Firefox/Profiles/**", ops: every, owners: firefox),
            Entry("~/Library/Application Support/Arc/**", ops: every, owners: arc),
            Entry("~/Library/Application Support/BraveSoftware/**", ops: every, owners: brave),
        ])
    }()
}
