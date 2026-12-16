import Darwin
import Foundation
import PolicyEngine
import Synchronization

/// A running process as `sysctl` and `proc_pidpath` see it.
public struct LiveProcess: Equatable, Sendable {
    public var ppid: Int32
    public var started: Date
    public var path: String
    /// Effective UID, as the decoder's `audit_token.euid`.
    public var uid: UInt32

    public init(ppid: Int32, started: Date, path: String, uid: UInt32) {
        self.ppid = ppid
        self.started = started
        self.path = path
        self.uid = uid
    }

    /// Nil when `pid` is not running or its path cannot be read.
    public static func lookUp(pid: Int32) -> LiveProcess? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        // A pid that is not running succeeds with size 0.
        guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0, size > 0, info.kp_proc.p_pid == pid
        else { return nil }
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        let start = info.kp_proc.p_un.__p_starttime
        return LiveProcess(
            ppid: info.kp_eproc.e_ppid,
            // Built as the decoder builds `start_time`, so equal start times compare equal.
            started: Date(
                timeIntervalSinceReferenceDate: Double(start.tv_sec - 978_307_200) + Double(start.tv_usec) / 1_000_000),
            path: String(decoding: buffer.prefix(Int(length)), as: UTF8.self), uid: info.kp_eproc.e_ucred.cr_uid)
    }
}

/// Process keys to their nearest non-platform ancestor ("launched by"), filled from file events and, for a parent
/// not seen yet, from `sysctl`. Entries are written once; the least recently recorded is evicted past `limit`.
public final class ProcessLineage: Sendable {
    private struct Entry {
        var launchedBy: ProcessIdentity?
        /// What children inherit: the process itself when not a platform binary, else its `launchedBy`.
        var inherit: ProcessIdentity?
        var sequence: UInt64
    }

    private struct Values {
        var launchedBy: ProcessIdentity?
        var inherit: ProcessIdentity?
    }

    private struct State {
        var entries: [ProcKey: Entry] = [:]
        var order: [UInt64: ProcKey] = [:]
        var nextSequence: UInt64 = 0
        var oldestSequence: UInt64 = 0

        mutating func touch(_ key: ProcKey) {
            guard let sequence = entries[key]?.sequence else { return }
            order[sequence] = nil
            entries[key]?.sequence = nextSequence
            order[nextSequence] = key
            nextSequence += 1
        }

        mutating func insertIfAbsent(_ key: ProcKey, _ values: Values, limit: Int) {
            guard entries[key] == nil else { return touch(key) }
            entries[key] = Entry(launchedBy: values.launchedBy, inherit: values.inherit, sequence: nextSequence)
            order[nextSequence] = key
            nextSequence += 1
            while entries.count > limit {
                while oldestSequence < nextSequence, order[oldestSequence] == nil { oldestSequence += 1 }
                guard let oldest = order.removeValue(forKey: oldestSequence) else { break }
                entries[oldest] = nil
            }
        }
    }

    private static let maxAncestors = 8

    private let limit: Int
    private let apps: EnclosingAppCache
    private let lookup: @Sendable (Int32) -> LiveProcess?
    private let identity: @Sendable (String, UInt32) -> ProcessIdentity?
    private let state = Mutex(State())

    public init(
        limit: Int = 8192, apps: EnclosingAppCache, lookup: @Sendable @escaping (Int32) -> LiveProcess?,
        identity: @Sendable @escaping (String, UInt32) -> ProcessIdentity?
    ) {
        self.limit = max(1, limit)
        self.apps = apps
        self.lookup = lookup
        self.identity = identity
    }

    public func record(_ event: FileEvent) {
        let known = state.withLock { state -> (process: Values?, parent: Values?) in
            if let process = state.entries[event.process] {
                state.touch(event.process)
                return (Values(launchedBy: process.launchedBy, inherit: process.inherit), nil)
            }
            guard let parent = state.entries[event.parent] else { return (nil, nil) }
            state.touch(event.parent)
            return (nil, Values(launchedBy: parent.launchedBy, inherit: parent.inherit))
        }
        let process: Values
        if let known = known.process {
            process = known
        } else {
            let parent = known.parent ?? resolveParent(of: event)
            process = values(of: event.identity, launchedBy: parent.inherit)
            state.withLock { state in
                if known.parent == nil { state.insertIfAbsent(event.parent, parent, limit: limit) }
                state.insertIfAbsent(event.process, process, limit: limit)
            }
        }
        guard let target = event.execTarget else { return }
        let targetValues = values(of: target.identity, launchedBy: process.inherit)
        state.withLock { $0.insertIfAbsent(target.process, targetValues, limit: limit) }
    }

    public func launchedBy(_ key: ProcKey) -> ProcessIdentity? {
        state.withLock { $0.entries[key]?.launchedBy }
    }

    private func values(of identity: ProcessIdentity, launchedBy: ProcessIdentity?) -> Values {
        Values(launchedBy: launchedBy, inherit: identity.isPlatform ? launchedBy : itself(identity))
    }

    private func itself(_ identity: ProcessIdentity) -> ProcessIdentity {
        apps.app(of: identity) ?? identity
    }

    /// The `sysctl` fallback for a parent the table does not know. Nil values when it cannot be resolved or started
    /// after the event's process (its pid was reused).
    private func resolveParent(of event: FileEvent) -> Values {
        guard let live = lookup(event.parent.pid), live.started <= event.processStart,
              let parent = identity(live.path, live.uid)
        else { return Values() }
        return values(of: parent, launchedBy: firstNonPlatformAncestor(from: live))
    }

    private func firstNonPlatformAncestor(from process: LiveProcess) -> ProcessIdentity? {
        var pid = process.ppid
        var below = process.started
        for _ in 0..<Self.maxAncestors {
            guard pid > 1, let live = lookup(pid), live.started <= below, let ancestor = identity(live.path, live.uid)
            else { return nil }
            if !ancestor.isPlatform { return itself(ancestor) }
            pid = live.ppid
            below = live.started
        }
        return nil
    }
}
