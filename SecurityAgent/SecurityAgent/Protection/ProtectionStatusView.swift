import AgentIPC
import Observation
import SwiftUI

/// Health of every protection component; drives the panel and the menu-bar icon.
@MainActor @Observable
final class ProtectionStatus {
    let steps: InstallSteps
    private(set) var daemonStatus: DaemonStatus?
    private(set) var daemonError: String?

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private var monitor: Task<Void, Never>?

    private static let refreshInterval = Duration.seconds(30)

    init(steps: InstallSteps, client: DaemonClient) {
        self.steps = steps
        self.client = client
    }

    var daemon: StepState {
        guard steps.daemon.isOK else { return steps.daemon }
        if let daemonStatus {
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

    var isOK: Bool {
        [daemon, steps.systemExtension, steps.filter, extensionLink, lastFilterStop].allSatisfy(\.isOK)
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
    }

    /// Keeps the menu-bar icon current while no window is open.
    func startMonitoring() {
        guard monitor == nil else { return }
        monitor = Task {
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
                    Button("Re-enable") { steps.registerDaemon(openingSettings: true) }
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
            }
            Button("Refresh") { Task { await status.refresh() } }
        }
        .padding()
        .frame(minWidth: 560, alignment: .leading)
        .task { await status.refresh() }
    }
}
