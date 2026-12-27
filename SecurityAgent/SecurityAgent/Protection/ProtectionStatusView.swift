import AgentIPC
import AppKit
import Observation
import SwiftUI

/// Health of every protection component; drives the panel and the menu-bar icon.
@MainActor @Observable
final class ProtectionStatus {
    let steps: InstallSteps
    private(set) var daemonStatus: DaemonStatus?
    private(set) var daemonError: String?
    private(set) var hasQueriedDaemon = false

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private var monitor: Task<Void, Never>?

    private static let refreshInterval = Duration.seconds(30)

    /// TCC checks `eslogger`'s responsible process: the app bundle that holds the daemon. macOS lists the app
    /// (turned off) after the first refused launch.
    static let fullDiskAccessTarget = Bundle.main.bundleURL
    static let fullDiskAccessInstructions =
        "Turn on SecurityAgent in Privacy & Security → Full Disk Access. If it isn't listed, click + and add SecurityAgent from Applications"

    init(steps: InstallSteps, client: DaemonClient) {
        self.steps = steps
        self.client = client
    }

    var daemon: StepState {
        guard steps.daemon.isOK else { return steps.daemon }
        if let daemonStatus {
            // Outside /Applications this copy is not the installed one, so its version says nothing about the daemon.
            if steps.isInApplications, let bundled = steps.bundledDaemonVersion, daemonStatus.version != bundled {
                return StepState(
                    isOK: false,
                    detail: "Still running version \(daemonStatus.version). Restart the Mac to finish the update to \(bundled)")
            }
            return StepState(isOK: true, detail: "Running, version \(daemonStatus.version)")
        }
        return StepState(isOK: false, detail: "Registered but not reachable: \(daemonError ?? "no reply yet")")
    }

    var extensionLink: StepState {
        guard let daemonStatus else { return StepState(isOK: false, detail: "Unknown while the daemon is not reachable") }
        guard daemonStatus.extensionConnected else { return StepState(isOK: false, detail: "Not connected to the daemon") }
        let applied = daemonStatus.extensionAppliedRevision.map(String.init) ?? "none"
        let current = daemonStatus.snapshotRevision
        return daemonStatus.extensionAppliedRevision == current
            ? StepState(isOK: true, detail: "Connected, policy revision \(current) applied")
            : StepState(isOK: false, detail: "Connected, applied revision \(applied) but the daemon has \(current)")
    }

    /// A past stop is only a problem while the extension has not reconnected since.
    var lastFilterStop: StepState {
        guard let daemonStatus else { return StepState(isOK: false, detail: "Unknown while the daemon is not reachable") }
        guard let reason = daemonStatus.lastFilterStopReason else {
            return StepState(isOK: true, detail: "None since the daemon started")
        }
        return StepState(isOK: daemonStatus.extensionConnected, detail: reason)
    }

    /// Optional in Setup. `starting` stays `.checking` until the daemon knows whether eslogger has access.
    var fullDiskAccess: StepState {
        guard hasQueriedDaemon else { return .checking }
        guard let activity = daemonStatus?.activity else {
            return StepState(isOK: false, detail: "Waiting for the daemon")
        }
        return switch activity.state {
        case .running, .degraded: StepState(isOK: true, detail: "Granted")
        case .noFullDiskAccess: StepState(isOK: false, detail: Self.fullDiskAccessInstructions)
        case .starting: .checking
        }
    }

    var fileActivity: StepState {
        guard let daemonStatus else { return StepState(isOK: false, detail: "Unknown while the daemon is not reachable") }
        guard let activity = daemonStatus.activity else {
            return StepState(isOK: false, detail: "Not reported by this daemon version")
        }
        let state = switch activity.state {
        case .starting: "Starting"
        case .running: "Running"
        case .degraded: "Degraded"
        case .noFullDiskAccess: "No Full Disk Access"
        }
        // The daemon keeps the last exit text after a recovery.
        let detail = activity.state == .running ? nil : activity.detail
        let counters = "\(activity.restarts) restarts, \(activity.decodeFailures) decode failures"
        return StepState(
            isOK: activity.state == .running,
            detail: [state, detail, counters].compactMap(\.self).joined(separator: " · "))
    }

    /// File monitoring is optional, so missing Full Disk Access is not a problem; any other file-activity failure is.
    var isOK: Bool {
        [daemon, steps.systemExtension, steps.filter, extensionLink, lastFilterStop].allSatisfy(\.isOK)
            && (fileActivity.isOK || daemonStatus?.activity?.state == .noFullDiskAccess)
    }

    /// `nil` until every install step has reported its first state.
    var needsSetup: Bool? {
        let all = [steps.location, steps.daemon, steps.systemExtension, steps.filter]
        guard !all.contains(.checking) else { return nil }
        return !all.allSatisfy(\.isOK)
    }

    func openFullDiskAccessSettings() {
        guard let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") else {
            return
        }
        NSWorkspace.shared.open(url)
    }

    func showFullDiskAccessTargetInFinder() {
        NSWorkspace.shared.activateFileViewerSelecting([Self.fullDiskAccessTarget])
    }

    func refresh() async {
        await steps.refresh()
        do {
            daemonStatus = try await client.status()
            daemonError = nil
        } catch {
            daemonStatus = nil
            daemonError = error.message
        }
        hasQueriedDaemon = true
    }

    /// `register()` leaves a registered daemon running, so an outdated one is replaced first.
    func reenableDaemon() async {
        guard !steps.isReplacingDaemon else { return }
        await steps.replaceOutdatedDaemon(client: client)
        if !steps.daemon.isOK { steps.registerDaemon(openingSettings: true) }
        await refresh()
    }

    /// Keeps the menu-bar icon current while no window is open.
    func startMonitoring() {
        guard monitor == nil else { return }
        monitor = Task {
            // Before the first refresh, so the short gap does not open Setup.
            await steps.replaceOutdatedDaemon(client: client)
            while !Task.isCancelled {
                await refresh()
                try? await Task.sleep(for: Self.refreshInterval)
            }
        }
    }
}

struct ProtectionStatusView: View {
    let status: ProtectionStatus

    var body: some View {
        let steps = status.steps
        VStack(alignment: .leading, spacing: 16) {
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 12) {
                StatusRow(title: "Daemon", state: status.daemon) {
                    Button("Re-enable") { Task { await status.reenableDaemon() } }
                        .disabled(!steps.isInApplications)
                }
                StatusRow(title: "Network extension", state: steps.systemExtension) {
                    Button("Re-enable") { steps.activateExtension() }.disabled(!steps.isInApplications)
                }
                StatusRow(title: "Filter", state: steps.filter) {
                    Button("Re-enable") { Task { await steps.enableFilter() } }.disabled(!steps.isInApplications)
                }
                StatusRow(title: "Extension link", state: status.extensionLink)
                StatusRow(title: "Last filter stop", state: status.lastFilterStop)
                StatusRow(title: "File activity", state: status.fileActivity)
            }
            Button("Refresh") { Task { await status.refresh() } }
        }
        .padding()
        .frame(minWidth: 560, alignment: .leading)
        .task { await status.refresh() }
    }
}
