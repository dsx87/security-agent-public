import Darwin
import Foundation
import PolicyEngine
import Synchronization

public enum CodePath {
    // The NE (SecCodeCopyPath) reports OS-cryptex code such as WebKit under `/System/Library/...`; eslogger reports
    // the same binary under its cryptex path. The App cryptex (Safari) is identical on both sides, so it stays.
    private static let cryptexPrefixes = [
        "/System/Volumes/Preboot/Cryptexes/OS/",
        "/System/Volumes/Preboot/Cryptexes/Incoming/OS/",
    ]

    /// The path the NE reports for this executable: OS-cryptex paths mapped to `/`, and `<B>/Contents/MacOS/<exe>`
    /// shortened to the bundle `<B>` when `<B>`'s name has an extension. Anything else is unchanged.
    public static func normalized(executable path: String) -> String {
        var path = path
        if let prefix = cryptexPrefixes.first(where: { path.hasPrefix($0) }) {
            path = "/" + path.dropFirst(prefix.count)
        }
        var components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard components.count >= 4,
              components[components.count - 3] == "Contents", components[components.count - 2] == "MacOS",
              !components[components.count - 1].isEmpty
        else { return path }
        let bundle = components[components.count - 4]
        guard let dot = bundle.lastIndex(of: "."), dot != bundle.startIndex, bundle.index(after: dot) != bundle.endIndex
        else { return path }
        components.removeLast(3)
        return components.joined(separator: "/")
    }
}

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

/// The enclosing `.app` identity of a process, cached per bundle path for `ttl` seconds so an in-place app update
/// is picked up. A failed lookup is cached too.
public final class EnclosingAppCache: Sendable {
    private struct Entry {
        var app: ProcessIdentity?
        var expiry: Date
    }

    private struct State {
        var entries: [String: Entry] = [:]
        var order: [String] = []
    }

    private let limit: Int
    private let ttl: TimeInterval
    private let now: @Sendable () -> Date
    private let lookup: @Sendable (String, UInt32) -> ProcessIdentity?
    private let state = Mutex(State())

    public init(
        limit: Int = 1024, ttl: TimeInterval = 600, now: @Sendable @escaping () -> Date = { Date() },
        lookup: @Sendable @escaping (String, UInt32) -> ProcessIdentity?
    ) {
        self.limit = max(1, limit)
        self.ttl = ttl
        self.now = now
        self.lookup = lookup
    }

    /// Nil when the process is not inside an `.app` other than itself, or the bundle's code cannot be read. The
    /// returned identity carries the process's `uid`, whichever user's process filled the cache.
    public func app(of process: ProcessIdentity) -> ProcessIdentity? {
        guard let bundle = AppBundle.outermost(containing: process.path), bundle != process.path else { return nil }
        let time = now()
        let cached = state.withLock { state -> Entry? in
            guard let entry = state.entries[bundle] else { return nil }
            guard entry.expiry <= time else { return entry }
            state.entries.removeValue(forKey: bundle)
            state.order.removeAll { $0 == bundle }
            return nil
        }
        let app: ProcessIdentity?
        if let cached {
            app = cached.app
        } else {
            app = lookup(bundle, process.uid)
            let expiry = now() + ttl
            state.withLock { state in
                guard state.entries.index(forKey: bundle) == nil else { return }
                if state.order.count >= limit { state.entries.removeValue(forKey: state.order.removeFirst()) }
                state.entries.updateValue(Entry(app: app, expiry: expiry), forKey: bundle)
                state.order.append(bundle)
            }
        }
        guard var app else { return nil }
        app.uid = process.uid
        return app
    }
}
