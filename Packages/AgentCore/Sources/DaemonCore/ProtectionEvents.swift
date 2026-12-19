import AgentIPC
import Foundation

/// Records the daemon's start and stop, the filter's stop and restart, and Full Disk Access loss and restore as system
/// entries in the audit log. Errors are only logged: a log that cannot take them never stops the daemon.
///
/// No lock of its own: `daemonStarted` runs before anything else starts, `daemonStopping` is an unconditional append,
/// every filter call runs on `ExtensionLink`'s queue and every Full Disk Access call on the activity source's queue,
/// so the read-then-append pairs never interleave.
public final class ProtectionEvents: Sendable {
    private let log: any AuditRecording
    private let now: @Sendable () -> Date

    public init(log: any AuditRecording, now: @escaping @Sendable () -> Date) {
        self.log = log
        self.now = now
    }

    /// A previous `daemonStart` with no `daemonStop` after it means the last run ended without a clean stop.
    public func daemonStarted(version: String) {
        do {
            if let previous = try log.last("daemonStart", "daemonStop"), previous.action == "daemonStart" {
                append("daemonUncleanStop", detail: UncleanStop(startSeq: previous.seq, startAt: previous.at))
            }
        } catch {
            failed("read the last daemon start", error)
        }
        append("daemonStart", detail: ["version": version])
    }

    public func daemonStopping() {
        append("daemonStop", detail: [String: String]())
    }

    /// Written only when the last filter entry is not already a stop, so a stop followed by a lost connection is one
    /// entry.
    public func filterStopped(reason: String) {
        do {
            guard try log.last("filterStopped", "filterStarted")?.action != "filterStopped" else { return }
        } catch {
            failed("read the last filter entry", error)
            return
        }
        append("filterStopped", detail: ["reason": reason])
    }

    /// Written only after a recorded stop, so an empty log or a daemon restart while the filter ran writes nothing.
    public func filterStarted() {
        do {
            guard try log.last("filterStopped", "filterStarted")?.action == "filterStopped" else { return }
        } catch {
            failed("read the last filter entry", error)
            return
        }
        append("filterStarted", detail: [String: String]())
    }

    /// A register reply says whether the filter runs; a stop or start that happened while the daemon was away is
    /// recorded now. Nil (an older extension) records nothing.
    public func filterConnected(running: Bool?) {
        switch running {
        case true?: filterStarted()
        case false?: filterStopped(reason: "not running at connect")
        case nil: break
        }
    }

    /// Written only on a change from the last Full Disk Access entry; with none yet, only a loss is written, so a
    /// first install without access records one entry and a first grant records nothing.
    public func fullDiskAccess(granted: Bool) {
        let last: String?
        do {
            last = try log.last("fullDiskAccessLost", "fullDiskAccessRestored")?.action
        } catch {
            failed("read the last Full Disk Access entry", error)
            return
        }
        if granted {
            guard last == "fullDiskAccessLost" else { return }
            append("fullDiskAccessRestored", detail: [String: String]())
        } else {
            guard last != "fullDiskAccessLost" else { return }
            append("fullDiskAccessLost", detail: [String: String]())
        }
    }

    private struct UncleanStop: Encodable {
        var startSeq: Int64
        var startAt: Date
    }

    private func append(_ action: String, detail: some Encodable) {
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            try log.append(
                AuditDraft(
                    actor: AuditActor(uid: nil, name: nil, authenticatedAs: nil), action: action, target: nil,
                    revBefore: nil, revAfter: nil, result: .ok, detail: encoder.encode(detail)),
                at: now())
        } catch {
            failed("record \(action)", error)
        }
    }

    private func failed(_ operation: String, _ error: any Error) {
        daemonLog.error("could not \(operation, privacy: .public) in the audit log")
        daemonLog.debug("protection entry failure: \(String(describing: error), privacy: .private)")
    }
}
