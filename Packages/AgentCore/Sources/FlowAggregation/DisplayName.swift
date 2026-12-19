import Foundation
import PolicyEngine

public enum DisplayName {
    /// The innermost enclosing ".app" bundle name without its extension, else the last path component, else the
    /// signing id, else "unknown".
    public static func forIdentity(_ id: ProcessIdentity) -> String {
        let components = id.path.split(separator: "/")
        for component in components.reversed() where component.suffix(4).lowercased() == ".app" {
            let stem = component.dropLast(4)
            if !stem.isEmpty { return String(stem) }
        }
        if let last = components.last { return String(last) }
        if let signingID = id.signingID, !signingID.isEmpty { return signingID }
        return "unknown"
    }

    /// `name` followed by the account that ran the process, for lists that mix users. A uid without an account
    /// shows as "uid <n>".
    public static func withUser(_ name: String, uid: UInt32, userName: String?) -> String {
        "\(name) — \(userName ?? "uid \(uid)")"
    }

    /// The account name for `uid`, or nil when the system has none.
    public static func userName(uid: UInt32) -> String? {
        var entry = passwd()
        var result: UnsafeMutablePointer<passwd>?
        var buffer = [CChar](repeating: 0, count: max(sysconf(_SC_GETPW_R_SIZE_MAX), 1024))
        // `entry`'s strings point into `buffer`, so they are read while the buffer is pinned.
        return buffer.withUnsafeMutableBufferPointer { storage in
            guard getpwuid_r(uid, &entry, storage.baseAddress, storage.count, &result) == 0, result != nil,
                  let name = entry.pw_name
            else { return nil }
            return String(cString: name)
        }
    }
}
