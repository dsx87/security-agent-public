import AgentIPC
import AppKit
import os
import SwiftUI

@main struct SecurityAgentApp: App {
    private let ids: AgentIdentifiers
    private let steps: InstallSteps
    private let client: DaemonClient
    private let protection: ProtectionStatus
    private let monitor: MonitorModel
    private let askPanel: AskPanel

    init() {
        guard let ids = AgentIdentifiers.fromMainBundle() else {
            Logger(subsystem: "SecurityAgent", category: "app").fault("Info.plist lacks SATeamID or SABundlePrefix")
            exit(EXIT_FAILURE)
        }
        self.ids = ids
        steps = InstallSteps(ids: ids)
        client = DaemonClient(ids: ids)
        protection = ProtectionStatus(steps: steps, client: client)
        monitor = MonitorModel(client: client)
        askPanel = AskPanel(client: client)
        // Runs at launch, not when a window or the menu is first shown.
        steps.performLaunchMaintenance()
        protection.startMonitoring()
        askPanel.start()
    }

    var body: some Scene {
        Window("Setup", id: WindowID.setup) {
            OnboardingView(steps: steps)
        }
        .defaultLaunchBehavior(.suppressed)
        Window("Protection Status", id: WindowID.protection) {
            ProtectionStatusView(status: protection)
        }
        .defaultLaunchBehavior(.suppressed)
        Window("Monitor", id: WindowID.monitor) {
            MonitorView(model: monitor)
        }
        .defaultLaunchBehavior(.suppressed)
        MenuBarExtra {
            AppMenu(client: client, ids: ids)
        } label: {
            MenuBarIcon(status: protection)
        }
    }
}

private enum WindowID {
    static let monitor = "monitor"
    static let setup = "setup"
    static let protection = "protection"
}

/// A view, so the icon follows `ProtectionStatus` through observation tracking. It is the only view
/// that exists at launch, so it also opens Setup once if a step is not ok.
private struct MenuBarIcon: View {
    let status: ProtectionStatus
    @Environment(\.openWindow) private var openWindow
    @State private var checkedAtLaunch = false

    var body: some View {
        Label("SecurityAgent", systemImage: status.isOK ? "checkmark.shield" : "exclamationmark.shield")
            .onChange(of: status.steps.needsSetup, initial: true) { _, needsSetup in
                guard !checkedAtLaunch, let needsSetup else { return }
                checkedAtLaunch = true
                if needsSetup {
                    openWindow(id: WindowID.setup)
                    NSApp.activate()
                }
            }
    }
}

private struct AppMenu: View {
    let client: DaemonClient
    let ids: AgentIdentifiers
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Open Monitor") { show(WindowID.monitor) }
        Button("Setup…") { show(WindowID.setup) }
        Button("Protection Status") { show(WindowID.protection) }
        Button("Import Policy…") { Task { await PolicyImport.run(client: client, ids: ids) } }
        Divider()
        Button("Quit") { NSApp.terminate(nil) }
    }

    private func show(_ id: String) {
        openWindow(id: id)
        NSApp.activate()
    }
}
