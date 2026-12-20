import AgentIPC
import FlowAggregation
import Foundation
import Observation
import PolicyEngine
import PolicyModel

struct AppSummary: Identifiable {
    let id: ProcessIdentity
    let name: String
    let bytesOut: UInt64
    let bytesIn: UInt64
    let destinations: Int
    let blocked: UInt64
    let reads: UInt64
    let writes: UInt64
    let deletes: UInt64
    let wouldBlock: UInt64
    let sensitive: UInt64
}

enum MonitorRange: Hashable {
    case live, history(HistoryRange)

    static let all: [MonitorRange] = [.live] + HistoryRange.allCases.map(MonitorRange.history)
}

/// Per-app network and file activity from the daemon, live or from history, for the Monitor window.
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
    var fileSelection: FileKey?
    /// Also set while a history fetch runs.
    private(set) var isSubscribing = false
    private(set) var errorMessage: String?

    private var rows: [FlowKey: LiveRow] = [:]
    private var files: [FileKey: FileRow] = [:]

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private var isActive = false
    /// Bumped by `start()` and `stop()`, so a subscribe that outlives its window session is detected.
    @ObservationIgnored private var session = 0
    /// Account names by uid, so `apps` doesn't query Directory Services on every redraw.
    @ObservationIgnored private var userNames: [UInt32: String?] = [:]
    /// In Live, the last update from the daemon; in a history range, the last fetch.
    @ObservationIgnored private var lastActivity: SuspendingClock.Instant?

    /// The daemon pushes a full snapshot every 30 s, so a longer silence means the subscription was lost.
    private static let staleAfter = Duration.seconds(45)

    init(client: DaemonClient) {
        self.client = client
    }

    var apps: [AppSummary] {
        let needle = filter.trimmingCharacters(in: .whitespaces)
        let network = Dictionary(grouping: outcomeRows) { Self.appIdentity($0.key.origin) }
        let files = Dictionary(grouping: outcomeFiles) { Self.appIdentity($0.key.origin) }
        return Set(network.keys).union(files.keys)
            .compactMap { identity -> AppSummary? in
                let rows = network[identity] ?? []
                let fileRows = files[identity] ?? []
                let name = allUsers
                    ? DisplayName.withUser(
                        DisplayName.forIdentity(identity), uid: identity.uid, userName: userName(identity.uid))
                    : DisplayName.forIdentity(identity)
                if !needle.isEmpty, !name.localizedCaseInsensitiveContains(needle),
                    !rows.contains(where: { $0.key.endpoint.localizedCaseInsensitiveContains(needle) }),
                    !fileRows.contains(where: { Self.fileRow($0, matches: needle) })
                {
                    return nil
                }
                var total = rows.first?.stats
                for row in rows.dropFirst() { total?.merge(row.stats) }
                let fileWouldBlock = Self.sum(fileRows.map(\.stats.wouldBlock))
                return AppSummary(
                    id: identity, name: name, bytesOut: total?.bytesOut ?? 0, bytesIn: total?.bytesIn ?? 0,
                    destinations: Set(rows.map(\.key.endpoint)).count, blocked: total?.blockedFlows ?? 0,
                    reads: Self.count(fileRows, ops: [.read]), writes: Self.count(fileRows, ops: [.write, .create]),
                    deletes: Self.count(fileRows, ops: [.delete]),
                    wouldBlock: Self.sum([total?.wouldBlockFlows ?? 0, fileWouldBlock]),
                    sensitive: Self.sum(fileRows.map(\.stats.sensitive)))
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
            .filter { Self.appIdentity($0.key.origin) == selection }
            .sorted {
                $0.stats.lastSeen != $1.stats.lastSeen
                    ? $0.stats.lastSeen > $1.stats.lastSeen
                    : $0.key.endpoint < $1.key.endpoint
            }
    }

    var fileRows: [FileRow] {
        guard let selection = visibleSelection else { return [] }
        return outcomeFiles
            .filter { Self.appIdentity($0.key.origin) == selection }
            .sorted {
                $0.stats.lastSeen != $1.stats.lastSeen
                    ? $0.stats.lastSeen > $1.stats.lastSeen
                    : ($0.key.path, $0.key.op.rawValue) < ($1.key.path, $1.key.op.rawValue)
            }
    }

    /// The selected Network row's draft, when a rule can be made from it.
    var ruleDraft: RuleDraft? {
        guard let key = networkSelection, networkRows.contains(where: { $0.key == key }),
              let draft = RuleDraft(key: key), !draft.destinations.isEmpty
        else { return nil }
        return draft
    }

    /// The selected Files row's draft, when a rule can be made from it. `~` is the home of the row's process user.
    var fileRuleDraft: FileRuleDraft? {
        guard let key = fileSelection, fileRows.contains(where: { $0.key == key }) else { return nil }
        return FileRuleDraft(key: key, home: UserDirectory.home(uid: key.origin.process.uid))
    }

    /// Same history scope as the Monitor.
    func ruleSheet(_ source: RuleSource) -> RuleFromSelectionModel {
        RuleFromSelectionModel(client: client, source: source, allUsers: allUsers)
    }

    /// Mutes the overview row's app (`app ?? process`) for file activity.
    func muteApp(_ identity: ProcessIdentity) async {
        guard let entry = identity.targetEntry else { return }
        errorMessage = nil
        do throws(XPCError) {
            _ = try await client.editMuteList(MuteListEdit(add: [.app(entry, name: DisplayName.forIdentity(identity))]))
        } catch {
            errorMessage = error.message
        }
    }

    /// The selected app's identity followed by each distinct process folded into it, each with the programs that
    /// launched it.
    var selectedIdentities: [(identity: ProcessIdentity, launchedBy: [ProcessIdentity])] {
        guard let selection = visibleSelection else { return [] }
        var identities = [selection]
        var launchers: [ProcessIdentity: [ProcessIdentity]] = [:]
        let origins = networkRows.map(\.key.origin) + fileRows.map(\.key.origin)
        for origin in origins {
            if origin.process != selection, !identities.contains(origin.process) { identities.append(origin.process) }
            if let launcher = origin.launchedBy, !launchers[origin.process, default: []].contains(launcher) {
                launchers[origin.process, default: []].append(launcher)
            }
        }
        return identities.map { ($0, launchers[$0] ?? []) }
    }

    private func userName(_ uid: UInt32) -> String? {
        if let cached = userNames[uid] { return cached }
        let name = DisplayName.userName(uid: uid)
        userNames[uid] = name
        return name
    }

    private var outcomeRows: [LiveRow] {
        let now = Date.now
        return rows.values.filter { outcome.matches($0.stats, now: now) }
    }

    private var outcomeFiles: [FileRow] {
        let now = Date.now
        return files.values.filter { outcome.matches($0.stats, now: now) }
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
        files.removeAll()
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
        files.removeAll()
        selection = nil
        networkSelection = nil
        fileSelection = nil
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
                    // `history` first: an all-users read's admin prompt then serves `fileHistory` too.
                    let fetched = try await client.history(history, allUsers: allUsers)
                    let fetchedFiles = try await client.fileHistory(history, allUsers: allUsers)
                    if started == session {
                        rows = Self.merged(fetched)
                        files = Self.merged(fetchedFiles)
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
        if update.isFullSnapshot {
            rows.removeAll(keepingCapacity: true)
            files.removeAll(keepingCapacity: true)
        }
        for row in update.rows { rows[row.key] = row }
        for row in update.files ?? [] { files[row.key] = row }
    }

    private static func refreshInterval(_ range: HistoryRange) -> Duration {
        switch range {
        case .fiveMinutes: .seconds(5)
        case .oneHour: .seconds(30)
        case .day: .seconds(60)
        }
    }

    private static func appIdentity(_ origin: FlowOrigin) -> ProcessIdentity {
        origin.app ?? origin.process
    }

    private static func merged<Key, Stats>(_ rows: [AggregatedRow<Key, Stats>]) -> [Key: AggregatedRow<Key, Stats>] {
        Dictionary(rows.map { ($0.key, $0) }) { first, other in
            var merged = first
            merged.stats.merge(other.stats)
            return merged
        }
    }

    private static func fileRow(_ row: FileRow, matches needle: String) -> Bool {
        if row.key.path.localizedCaseInsensitiveContains(needle) { return true }
        guard let launcher = row.key.origin.launchedBy else { return false }
        return DisplayName.forIdentity(launcher).localizedCaseInsensitiveContains(needle)
    }

    private static func count(_ rows: [FileRow], ops: Set<FileOp>) -> UInt64 {
        sum(rows.filter { ops.contains($0.key.op) }.map(\.stats.count))
    }

    private static func sum(_ counts: [UInt64]) -> UInt64 {
        counts.reduce(0) { total, count in
            let (sum, overflow) = total.addingReportingOverflow(count)
            return overflow ? .max : sum
        }
    }
}
