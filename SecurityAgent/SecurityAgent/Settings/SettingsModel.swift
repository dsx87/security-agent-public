import AgentIPC
import AppKit
import Foundation
import Observation
import ServiceManagement
import UniformTypeIdentifiers

enum ChangeLogType: CaseIterable {
    case all, policies, settings, protection, denied

    func matches(_ entry: AuditEntry) -> Bool {
        switch self {
        case .all: true
        case .policies: AuditKind.of(action: entry.action) == .policy
        case .settings: AuditKind.of(action: entry.action) == .settings
        case .protection: AuditKind.of(action: entry.action) == .protection
        case .denied: entry.result == .denied
        }
    }
}

enum ChangeLogPeriod: CaseIterable {
    case today, sevenDays, ninetyDays

    func start(now: Date) -> Date {
        switch self {
        case .today: Calendar.current.startOfDay(for: now)
        case .sevenDays: now.addingTimeInterval(-7 * 86_400)
        case .ninetyDays: now.addingTimeInterval(-90 * 86_400)
        }
    }
}

/// History retention, launch at login and the change log for the Settings window.
@MainActor @Observable final class SettingsModel {
    static let retentionRange = 1...72

    var retentionHours = 24
    /// The daemon's value; nil while unknown or from a daemon that predates the setting.
    private(set) var appliedRetentionHours: Int?
    /// Set while Apply runs: the daemon's admin prompt may stay open, and a second Apply would stack another.
    private(set) var isChanging = false
    private(set) var launchAtLogin = SMAppService.Status.notRegistered
    private(set) var errorMessage: String?

    var type = ChangeLogType.all
    var period = ChangeLogPeriod.sevenDays
    var selection: Int64?
    private(set) var allUsers = false
    private(set) var isFetching = false
    private(set) var changeLogError: String?
    private var entries: [AuditEntry] = []

    @ObservationIgnored private let client: DaemonClient
    /// Bumped by every fetch, so a reply that outlived a reopen or a later toggle is dropped.
    @ObservationIgnored private var fetchID = 0

    init(client: DaemonClient) {
        self.client = client
    }

    var shownEntries: [AuditEntry] {
        let start = period.start(now: .now)
        return entries.filter { $0.at >= start && type.matches($0) }
    }

    /// The selection, unless the filters hide it.
    var selectedEntry: AuditEntry? {
        shownEntries.first { $0.seq == selection }
    }

    var canApplyRetention: Bool {
        (appliedRetentionHours.map { $0 != retentionHours } ?? false) && !isChanging
    }

    /// Called when the window opens; the change log starts in the caller's own scope every time.
    func open() async {
        allUsers = false
        entries = []
        selection = nil
        readLaunchAtLogin()
        // Fetch first: it invalidates a fetch left from the last opening before anything suspends.
        await fetch()
        await readRetention()
        if let appliedRetentionHours { retentionHours = appliedRetentionHours }
    }

    func applyRetention() async {
        guard canApplyRetention else { return }
        isChanging = true
        defer { isChanging = false }
        let hours = retentionHours
        do throws(XPCError) {
            try await client.setHistoryRetention(hours)
            await readRetention()
        } catch {
            await readRetention()
            errorMessage = error.message
        }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        let service = SMAppService.mainApp
        do {
            if enabled { try service.register() } else { try service.unregister() }
            errorMessage = nil
        } catch {
            errorMessage = "Launch at login was not changed: \(error.localizedDescription)"
        }
        readLaunchAtLogin()
        if enabled, launchAtLogin == .requiresApproval {
            SMAppService.openSystemSettingsLoginItems()
        }
    }

    func setAllUsers(_ allUsers: Bool) async {
        guard allUsers != self.allUsers, !isFetching else { return }
        self.allUsers = allUsers
        await fetch()
    }

    /// Writes the rows shown; no daemon call.
    func export() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "Change log.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try AuditEntry.exportJSON(shownEntries).write(to: url, options: .atomic)
            changeLogError = nil
        } catch {
            changeLogError = "The change log was not exported: \(error.localizedDescription)"
        }
    }

    private func readRetention() async {
        do throws(XPCError) {
            appliedRetentionHours = try await client.status().historyRetentionHours
            errorMessage = appliedRetentionHours == nil ? "The daemon does not support history retention." : nil
        } catch {
            appliedRetentionHours = nil
            errorMessage = error.message
        }
    }

    private func readLaunchAtLogin() {
        launchAtLogin = SMAppService.mainApp.status
    }

    /// A denied all-users read falls back to the caller's own scope, which the list still shows.
    private func fetch() async {
        fetchID += 1
        let id = fetchID
        let scope = allUsers
        isFetching = true
        defer { if id == fetchID { isFetching = false } }
        do throws(XPCError) {
            let fetched = try await client.auditEntries(allUsers: scope)
            guard id == fetchID else { return }
            entries = fetched
            changeLogError = nil
        } catch {
            guard id == fetchID else { return }
            changeLogError = error.message
            if scope { allUsers = false } else { entries = [] }
        }
    }
}
