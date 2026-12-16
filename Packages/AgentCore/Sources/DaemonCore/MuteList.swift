import PolicyEngine
import PolicyModel

/// File activity that is never recorded or evaluated. Signing ids match only platform binaries, since any other
/// binary can claim any signing id.
public struct MuteList: Sendable {
    public var signingIDs: Set<String>
    public var signingIDPrefixes: [String]
    public var paths: [PathGlob]

    public init(signingIDs: Set<String> = [], signingIDPrefixes: [String] = [], paths: [PathGlob] = []) {
        self.signingIDs = signingIDs
        self.signingIDPrefixes = signingIDPrefixes
        self.paths = paths
    }

    public static let builtIn = MuteList(
        signingIDs: [
            "com.apple.mds", "com.apple.mds_stores", "com.apple.mdworker_shared", "com.apple.mdsync",
            "com.apple.mdbulkimport", "com.apple.backupd",
        ],
        // Both spellings ship: macOS 15 plugins use XProtect, macOS 26 services Xprotect.
        signingIDPrefixes: ["com.apple.XProtectFramework.", "com.apple.XprotectFramework."],
        paths: ["/dev/**", "/private/var/db/uuidtext/**"].compactMap(PathGlob.init))

    /// Muted by the process identity, or when every path of the event is muted (both sides of a rename).
    public func mutes(_ event: FileEvent) -> Bool {
        mutes(event.identity) || (!event.paths.isEmpty && event.paths.allSatisfy(mutes(path:)))
    }

    public func mutes(_ identity: ProcessIdentity) -> Bool {
        guard identity.isPlatform, let signingID = identity.signingID else { return false }
        return signingIDs.contains(signingID) || signingIDPrefixes.contains { signingID.hasPrefix($0) }
    }

    public func mutes(path: String) -> Bool {
        paths.contains { $0.matches(path, home: nil) }
    }
}
