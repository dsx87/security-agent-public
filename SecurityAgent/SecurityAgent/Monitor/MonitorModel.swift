import AgentIPC
import FlowAggregation
import Foundation
import Observation
import PolicyEngine

struct AppSummary: Identifiable {
    let id: ProcessIdentity
    let name: String
    let bytesOut: UInt64
    let bytesIn: UInt64
    let destinations: Int
    let blocked: UInt64
    let wouldBlock: UInt64
}

enum MonitorRange: Hashable {
    case live, history(HistoryRange)

    static let all: [MonitorRange] = [.live] + HistoryRange.allCases.map(MonitorRange.history)
}

/// Per-app network activity from the daemon, live or from history, for the Monitor window.
@MainActor @Observable final class MonitorModel {
    var allUsers = false {
        didSet {
            // Skips the resets in `load()` and `stop()`, which handle the subscription themselves.
            guard allUsers != oldValue, isActive, !isSubscribing else { return }
            Task { await load() }
        }
    }
    /// The view restarts `start()` when this changes.
    var range = MonitorRange.live
    var outcome = OutcomeFilter.all
    var filter = ""
    var selection: AppSummary.ID?
    var networkSelection: FlowKey?
    /// Also set while a history fetch runs.
    private(set) var isSubscribing = false
    private(set) var errorMessage: String?

    private var rows: [FlowKey: LiveRow] = [:]

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private var isActive = false
    /// Bumped by `start()` and `stop()`, so a subscribe that outlives its window session is detected.
    @ObservationIgnored private var session = 0
    /// In Live, the last update from the daemon; in a history range, the last fetch.
    @ObservationIgnored private var lastActivity: SuspendingClock.Instant?

    /// The daemon pushes a full snapshot every 30 s, so a longer silence means the subscription was lost.
    private static let staleAfter = Duration.seconds(45)

    init(client: DaemonClient) {
        self.client = client
    }

    var apps: [AppSummary] {
        let needle = filter.trimmingCharacters(in: .whitespaces)
        return Dictionary(grouping: outcomeRows, by: Self.appIdentity)
            .compactMap { identity, rows -> AppSummary? in
                let name = DisplayName.forIdentity(identity)
                if !needle.isEmpty, !name.localizedCaseInsensitiveContains(needle),
                    !rows.contains(where: { $0.key.endpoint.localizedCaseInsensitiveContains(needle) })
                {
                    return nil
                }
                guard var total = rows.first?.stats else { return nil }
                for row in rows.dropFirst() { total.merge(row.stats) }
                return AppSummary(
                    id: identity, name: name, bytesOut: total.bytesOut, bytesIn: total.bytesIn,
                    destinations: Set(rows.map(\.key.endpoint)).count, blocked: total.blockedFlows,
                    wouldBlock: total.wouldBlockFlows)
            }
            .sorted {
                switch $0.name.localizedStandardCompare($1.name) {
                case .orderedSame: ($0.id.uid, $0.id.path) < ($1.id.uid, $1.id.path)
                case let order: order == .orderedAscending
                }
            }
    }

    var networkRows: [LiveRow] {
        guard let selection = visibleSelection else { return [] }
        return outcomeRows
            .filter { Self.appIdentity($0) == selection }
            .sorted {
                $0.stats.lastSeen != $1.stats.lastSeen
                    ? $0.stats.lastSeen > $1.stats.lastSeen
                    : $0.key.endpoint < $1.key.endpoint
            }
    }

    /// The selected Network row's draft, when a rule can be made from it.
    var ruleDraft: RuleDraft? {
        guard let key = networkSelection, networkRows.contains(where: { $0.key == key }),
              let draft = RuleDraft(key: key), !draft.destinations.isEmpty
        else { return nil }
        return draft
    }

    /// Same history scope as the Monitor.
    func ruleSheet(_ draft: RuleDraft) -> RuleFromSelectionModel {
        RuleFromSelectionModel(client: client, draft: draft, allUsers: allUsers)
    }

    /// The selected app's identity followed by each distinct process folded into it.
    var selectedIdentities: [ProcessIdentity] {
        guard let selection = visibleSelection else { return [] }
        var seen: Set<ProcessIdentity> = [selection]
        var identities = [selection]
        for row in networkRows where seen.insert(row.key.origin.process).inserted {
            identities.append(row.key.origin.process)
        }
        return identities
    }

    private var outcomeRows: [LiveRow] {
        let now = Date.now
        return rows.values.filter { outcome.matches($0.stats, now: now) }
    }

    /// The selection, unless the filter hides it.
    private var visibleSelection: AppSummary.ID? {
        guard let selection, apps.contains(where: { $0.id == selection }) else { return nil }
        return selection
    }

    /// Live: subscribes, then resubscribes whenever the daemon has been silent for `staleAfter`. A history range:
    /// fetches at once, then every `refreshInterval`. Runs until cancelled.
    func start() async {
        isActive = true
        session += 1
        lastActivity = nil
        rows.removeAll()
        let interval: Duration
        switch range {
        case .live:
            interval = Self.staleAfter
        case .history(let history):
            interval = Self.refreshInterval(history)
            client.unsubscribeLive()
        }
        while !Task.isCancelled {
            if !isSubscribing, lastActivity.map({ .now - $0 >= interval }) ?? true {
                await load()
            }
            let deadline = (lastActivity ?? .now) + interval
            try? await Task.sleep(until: max(deadline, .now + .seconds(1)), clock: .suspending)
        }
    }

    /// Also drops all-users scope, so reopening the window never prompts for admin.
    func stop() {
        isActive = false
        session += 1
        rows.removeAll()
        selection = nil
        networkSelection = nil
        allUsers = false
        client.unsubscribeLive()
    }

    /// Runs one subscribe or history fetch at a time and repeats it until it matches the current session and scope.
    private func load() async {
        guard !isSubscribing else { return }
        isSubscribing = true
        defer {
            isSubscribing = false
            lastActivity = .now
        }
        var keepError = false
        var again = true
        while again {
            let started = session
            lastActivity = .now
            again = false
            do {
                switch range {
                case .live:
                    try await client.subscribeLive(allUsers: allUsers) { [weak self] update in
                        self?.apply(update, session: started)
                    }
                    // The range left Live while subscribing.
                    if range != .live { client.unsubscribeLive() }
                case .history(let history):
                    let fetched = try await client.history(history, allUsers: allUsers)
                    if started == session {
                        rows = Dictionary(fetched.map { ($0.key, $0) }) { first, other in
                            var merged = first
                            merged.stats.merge(other.stats)
                            return merged
                        }
                    }
                }
                if !keepError { errorMessage = nil }
            } catch {
                errorMessage = error.message
                // Nothing may be live (reopen, watchdog), so fall back to the caller's own scope at once.
                if error.code == .notAuthorized, allUsers {
                    allUsers = false
                    keepError = true
                    again = true
                }
            }
            guard isActive else {
                client.unsubscribeLive()
                return
            }
            // A restart meanwhile: the old session's unsubscribe may have reached the daemon after this subscribe.
            if started != session { again = true }
        }
    }

    private func apply(_ update: LiveUpdate, session: Int) {
        guard session == self.session else { return }
        lastActivity = .now
        if update.isFullSnapshot { rows.removeAll(keepingCapacity: true) }
        for row in update.rows { rows[row.key] = row }
    }

    private static func refreshInterval(_ range: HistoryRange) -> Duration {
        switch range {
        case .fiveMinutes: .seconds(5)
        case .oneHour: .seconds(30)
        case .day: .seconds(60)
        }
    }

    private static func appIdentity(_ row: LiveRow) -> ProcessIdentity {
        row.key.origin.app ?? row.key.origin.process
    }
}
