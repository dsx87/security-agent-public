import Darwin
import Synchronization

public enum UserDirectory {
    private static let limit = 64
    private static let cache = Mutex([UInt32: String?]())

    /// The home directory of `uid`, or nil if it has none. Results, including failures, are cached per UID.
    public static func home(uid: UInt32) -> String? {
        if let cached = cache.withLock({ $0[uid] }) { return cached }
        let home = lookUp(uid: uid)
        cache.withLock { entries in
            if entries.count >= limit { entries.remove(at: entries.startIndex) }
            entries.updateValue(home, forKey: uid)
        }
        return home
    }

    /// A passwd entry larger than the buffer gives a nil home, so `~` patterns don't match it (audit only).
    private static func lookUp(uid: UInt32) -> String? {
        var entry = passwd()
        var result: UnsafeMutablePointer<passwd>?
        var buffer = [CChar](repeating: 0, count: 16 * 1024)
        // `pw_dir` points into `buffer`, so it is read inside the closure that keeps `buffer` alive.
        let home = buffer.withUnsafeMutableBufferPointer { buffer -> String? in
            guard getpwuid_r(uid, &entry, buffer.baseAddress, buffer.count, &result) == 0, result != nil,
                  let dir = entry.pw_dir
            else { return nil }
            return String(cString: dir)
        }
        guard let home, !home.isEmpty else { return nil }
        return home
    }
}
