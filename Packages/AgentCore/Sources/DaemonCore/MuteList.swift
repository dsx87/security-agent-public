import AgentIPC
import PolicyEngine
import PolicyModel

/// File activity that is never recorded or evaluated. Signing ids match only platform binaries, since any other
/// binary can claim any signing id.
public struct MuteList: Sendable {
    public var signingIDs: Set<String>
    public var signingIDPrefixes: [String]
    public var paths: [PathGlob]
    /// Matched against the process, or its enclosing app when the process agrees.
    public var apps: [TargetMatch]

    public init(
        signingIDs: Set<String> = [], signingIDPrefixes: [String] = [], paths: [PathGlob] = [], apps: [TargetMatch] = []
    ) {
        self.signingIDs = signingIDs
        self.signingIDPrefixes = signingIDPrefixes
        self.paths = paths
        self.apps = apps
    }

    public static let builtIn = MuteList(
        signingIDs: [
            "com.apple.mds", "com.apple.mds_stores", "com.apple.mdworker_shared", "com.apple.mdsync",
            "com.apple.mdbulkimport", "com.apple.backupd",
        ],
        // Both spellings ship: macOS 15 plugins use XProtect, macOS 26 services Xprotect.
        signingIDPrefixes: ["com.apple.XProtectFramework.", "com.apple.XprotectFramework."],
        paths: ["/dev/**", "/private/var/db/uuidtext/**"].compactMap(PathGlob.init))

    /// This list with the user's entries; an invalid path entry is skipped.
    public func adding(_ entries: [MuteEntry]) -> MuteList {
        var list = self
        for entry in entries {
            switch entry {
            case .path(let pattern): if let glob = PathGlob(pattern) { list.paths.append(glob) }
            case .app(let target, _): list.apps.append(target)
            }
        }
        return list
    }

    /// Muted by the process identity, by its enclosing `app`, or when every path of the event is muted (both sides of
    /// a rename). `~` patterns match under `home`, the process user's home.
    public func mutes(_ event: FileEvent, app: ProcessIdentity? = nil, home: String? = nil) -> Bool {
        if mutes(event.identity) { return true }
        let origin = FlowOrigin(process: event.identity, app: app)
        if apps.contains(where: { $0.matchesWithProcessAgreement(origin) }) { return true }
        return !event.paths.isEmpty && event.paths.allSatisfy { mutes(path: $0, home: home) }
    }

    public func mutes(_ identity: ProcessIdentity) -> Bool {
        guard identity.isPlatform, let signingID = identity.signingID else { return false }
        return signingIDs.contains(signingID) || signingIDPrefixes.contains { signingID.hasPrefix($0) }
    }

    public func mutes(path: String, home: String? = nil) -> Bool {
        paths.contains { $0.matches(path, home: home) }
    }
}
