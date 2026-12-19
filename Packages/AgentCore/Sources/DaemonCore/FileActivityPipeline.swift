import AgentIPC
import FlowAggregation
import Foundation
import PolicyEngine
import Synchronization

/// Decoded file events to pending file rows and per-rule audit counts: lineage, enclosing app and home, mute, origin,
/// file rules, sensitive counts, aggregation.
/// `handle` must be called from one serial queue in stream order, since lineage needs an exec before its target's events.
public final class FileActivityPipeline: Sendable {
    private struct State {
        var rules: CompiledFileRules
        var mute: MuteList
        var pending: KeyTable<FileKey, FileStats>
        /// Bounded by the number of file rules.
        var auditCounts: [RuleRef: UInt64] = [:]
    }

    private let sensitive: SensitivePaths
    private let apps: EnclosingAppCache
    private let lineage: ProcessLineage
    private let home: @Sendable (UInt32) -> String?
    private let ownPID: Int32
    private let state: Mutex<State>

    public init(
        rules: CompiledFileRules, mute: MuteList, sensitive: SensitivePaths = .builtIn, apps: EnclosingAppCache,
        lineage: ProcessLineage, home: @Sendable @escaping (UInt32) -> String?, ownPID: Int32 = getpid()
    ) {
        self.sensitive = sensitive
        self.apps = apps
        self.lineage = lineage
        self.home = home
        self.ownPID = ownPID
        state = Mutex(State(rules: rules, mute: mute, pending: KeyTable(perOriginLimit: 200, globalLimit: 20_000)))
    }

    public func handle(_ events: [FileEvent], now: Date) {
        let (rules, mute) = state.withLock { ($0.rules, $0.mute) }
        var rows: [(key: FileKey, wouldBlock: Bool, sensitive: Bool)] = []
        var hits: [RuleRef: UInt64] = [:]
        for event in events {
            lineage.record(event)
            // eslogger only suppresses its own process group, which is not the daemon's.
            guard event.process.pid != ownPID else { continue }
            let app = apps.app(of: event.identity)
            let home = home(event.identity.uid)
            guard !mute.mutes(event, app: app, home: home) else { continue }
            var launchedBy = lineage.launchedBy(event.process)
            if launchedBy == (app ?? event.identity) { launchedBy = nil }
            let origin = FlowOrigin(process: event.identity, app: app, launchedBy: launchedBy)
            // A rename matches if either path does and counts once, on the source row if the source matched.
            var refs: Set<RuleRef> = []
            var marked = false
            for path in event.paths {
                let matched = rules.matches(origin: origin, op: event.op, path: path, home: home)
                rows.append((
                    FileKey(origin: origin, path: path, op: event.op), !marked && !matched.isEmpty,
                    sensitive.isSensitive(origin: origin, op: event.op, path: path, home: home)))
                marked = marked || !matched.isEmpty
                refs.formUnion(matched)
            }
            for ref in refs {
                let (sum, overflow) = hits[ref, default: 0].addingReportingOverflow(1)
                hits[ref] = overflow ? .max : sum
            }
        }
        guard !rows.isEmpty || !hits.isEmpty else { return }
        state.withLock { state in
            for row in rows {
                state.pending.add(
                    FileStats(
                        count: 1, wouldBlock: row.wouldBlock ? 1 : 0, sensitive: row.sensitive ? 1 : 0, firstSeen: now,
                        lastSeen: now),
                    to: row.key)
            }
            for (ref, count) in hits {
                let (sum, overflow) = state.auditCounts[ref, default: 0].addingReportingOverflow(count)
                state.auditCounts[ref] = overflow ? .max : sum
            }
        }
    }

    /// Replaces the file rules for events handled from now on.
    public func apply(_ snapshot: PolicySnapshot) {
        let rules = CompiledFileRules(policies: snapshot.policies)
        state.withLock { $0.rules = rules }
    }

    /// Replaces the mute list for events handled from now on.
    public func apply(mute: MuteList) {
        state.withLock { $0.mute = mute }
    }

    /// Drains the pending rows and audit counts.
    public func flush() -> (rows: [FileRow], auditCounts: [AuditCount]) {
        let (rows, audits) = state.withLock { state -> ([FileRow], [RuleRef: UInt64]) in
            defer { state.auditCounts = [:] }
            return (state.pending.drain(), state.auditCounts)
        }
        return (rows, audits.map { AuditCount(rule: $0.key, count: $0.value) })
    }
}
