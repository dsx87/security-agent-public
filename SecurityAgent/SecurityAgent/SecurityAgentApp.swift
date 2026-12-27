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
    private let policies: PoliciesModel
    private let settings: SettingsModel
    private let askPanel: AskPanel
    private let blockNotifications: BlockNotifications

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
        policies = PoliciesModel(client: client, ids: ids)
        settings = SettingsModel(client: client)
        askPanel = AskPanel(client: client)
        blockNotifications = BlockNotifications(client: client, ids: ids)
        // Runs at launch, not when a window or the menu is first shown.
        steps.performLaunchMaintenance()
        protection.startMonitoring()
        blockNotifications.start()
        askPanel.start()
    }

    var body: some Scene {
        Window("Setup", id: WindowID.setup) {
            OnboardingView(status: protection)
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
        Window("Policies", id: WindowID.policies) {
            PoliciesView(model: policies)
        }
        .defaultLaunchBehavior(.suppressed)
        Window("Settings", id: WindowID.settings) {
            SettingsView(model: settings, client: client, ids: ids, steps: steps)
        }
        .defaultLaunchBehavior(.suppressed)
        MenuBarExtra {
            AppMenu()
        } label: {
            MenuBarIcon(status: protection)
        }
    }
}

enum WindowID {
    static let monitor = "monitor"
    static let policies = "policies"
    static let setup = "setup"
    static let protection = "protection"
    static let settings = "settings"
}

/// A view, so the icon follows `ProtectionStatus` through observation tracking. It is the only view
/// that exists at launch, so it also opens Setup once if a step is not ok.
private struct MenuBarIcon: View {
    let status: ProtectionStatus
    @Environment(\.openWindow) private var openWindow
    @State private var checkedAtLaunch = false

    var body: some View {
        Label("SecurityAgent", systemImage: status.isOK ? "checkmark.shield" : "exclamationmark.shield")
            .onChange(of: status.needsSetup, initial: true) { _, needsSetup in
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
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Open Monitor") { show(WindowID.monitor) }
        Button("Setup…") { show(WindowID.setup) }
        Button("Protection Status") { show(WindowID.protection) }
        Button("Policies…") { show(WindowID.policies) }
        Button("Settings…") { show(WindowID.settings) }
        Divider()
        Button("Quit") { NSApp.terminate(nil) }
    }

    private func show(_ id: String) {
        openWindow(id: id)
        NSApp.activate()
    }
}
