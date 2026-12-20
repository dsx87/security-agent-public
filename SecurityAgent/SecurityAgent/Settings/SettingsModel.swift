import AgentIPC
import AppKit
import Foundation
import Observation
import ServiceManagement
import UniformTypeIdentifiers

enum ChangeLogType: String, CaseIterable {
    case all = "All", policies = "Policies", settings = "Settings", protection = "Protection", denied = "Denied"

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

enum ChangeLogPeriod: String, CaseIterable {
    case today = "Today", sevenDays = "7 days", ninetyDays = "90 days"

    func start(now: Date) -> Date {
        switch self {
        case .today: Calendar.current.startOfDay(for: now)
        case .sevenDays: now.addingTimeInterval(-7 * 86_400)
        case .ninetyDays: now.addingTimeInterval(-90 * 86_400)
        }
    }
}

/// History retention, the monitor mute list, launch at login and the change log for the Settings window.
@MainActor @Observable final class SettingsModel {
    static let retentionRange = 1...72

    var retentionHours = 24
    /// The daemon's value; nil while unknown or from a daemon that predates the setting.
    private(set) var appliedRetentionHours: Int?
    /// The daemon's user mute entries; nil while unknown or from a daemon without the setting.
    private(set) var muteEntries: [MuteEntry]?
    private(set) var muteListMessage: String?
    var mutePath = ""
    /// Set while a setting change runs: the daemon's admin prompt may stay open, and a second change would stack
    /// another.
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

    var canAddMutePath: Bool {
        muteEntries != nil && !isChanging && MuteEntry.path(mutePath).isValid
    }

    /// Called when the window opens; the change log starts in the caller's own scope every time.
    func open() async {
        errorMessage = nil
        allUsers = false
        entries = []
        selection = nil
        readLaunchAtLogin()
        await fetch()
        await readStatus()
        if let appliedRetentionHours { retentionHours = appliedRetentionHours }
    }

    func applyRetention() async {
        guard canApplyRetention else { return }
        isChanging = true
        defer { isChanging = false }
        let hours = retentionHours
        errorMessage = nil
        do throws(XPCError) {
            try await client.setHistoryRetention(hours)
            await readStatus()
        } catch {
            await readStatus()
            errorMessage = error.message
        }
        await fetch()
    }

    func addMutePath() async {
        guard canAddMutePath else { return }
        if await editMuteList(MuteListEdit(add: [.path(mutePath)])) { mutePath = "" }
    }

    func removeMuteEntry(_ entry: MuteEntry) async {
        guard muteEntries != nil, !isChanging else { return }
        _ = await editMuteList(MuteListEdit(remove: [entry]))
    }

    /// One edit per change, so the admin prompt confirms each. Every attempt is audited, allowed or denied, so the change log reloads after it.
    private func editMuteList(_ edit: MuteListEdit) async -> Bool {
        isChanging = true
        defer { isChanging = false }
        errorMessage = nil
        let changed: Bool
        do throws(XPCError) {
            muteEntries = try await client.editMuteList(edit)
            changed = true
        } catch {
            errorMessage = error.message
            changed = false
        }
        await fetch()
        return changed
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
        guard allUsers != self.allUsers else { return }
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

    private func readStatus() async {
        do throws(XPCError) {
            let status = try await client.status()
            appliedRetentionHours = status.historyRetentionHours
            muteEntries = status.muteList
            muteListMessage = muteEntries == nil ? "The daemon does not support the mute list." : nil
            if appliedRetentionHours == nil { errorMessage = "The daemon does not support history retention." }
        } catch {
            appliedRetentionHours = nil
            muteEntries = nil
            muteListMessage = nil
            errorMessage = error.message
        }
    }

    private func readLaunchAtLogin() {
        launchAtLogin = SMAppService.mainApp.status
    }

    /// A denied all-users read falls back to the caller's own scope, which the list still shows.
    private func fetch() async {
        // Known limit: a reply that outlives a close and reopen of the window can still land; it only shows rows the admin just authorized.
        let scope = allUsers
        isFetching = true
        defer { isFetching = false }
        do throws(XPCError) {
            entries = try await client.auditEntries(allUsers: scope)
            changeLogError = nil
        } catch {
            changeLogError = error.message
            if scope { allUsers = false } else { entries = [] }
        }
    }
}
