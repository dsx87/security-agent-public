import AgentIPC
import ServiceManagement
import SwiftUI

struct SettingsView: View {
    @Bindable var model: SettingsModel
    let client: DaemonClient
    let ids: AgentIdentifiers
    let steps: InstallSteps

    var body: some View {
        TabView {
            Tab("General", systemImage: "gearshape") { GeneralTab(model: model, client: client, ids: ids, steps: steps) }
            Tab("Change log", systemImage: "list.bullet.rectangle") { ChangeLogView(model: model) }
        }
        .frame(minWidth: 860, minHeight: 480)
        // On the window, not a tab: switching tabs must not re-fetch (and re-prompt for all users).
        .task { await model.open() }
    }
}

private struct GeneralTab: View {
    @Bindable var model: SettingsModel
    let client: DaemonClient
    let ids: AgentIdentifiers
    let steps: InstallSteps
    @Environment(\.openWindow) private var openWindow
    @State private var uninstaller: Uninstaller?

    var body: some View {
        Form {
            Section("History") {
                HStack {
                    Stepper(value: $model.retentionHours, in: SettingsModel.retentionRange) {
                        Text("Keep network history for \(model.retentionHours) h")
                    }
                    .disabled(model.appliedRetentionHours == nil)
                    Button("Apply") { Task { await model.applyRetention() } }
                        .disabled(!model.canApplyRetention)
                }
            }
            Section("Monitor mute list") {
                ForEach(Array((model.muteEntries ?? []).enumerated()), id: \.offset) { _, entry in
                    HStack {
                        Text(entry.title)
                        Spacer()
                        Button("Remove") { Task { await model.removeMuteEntry(entry) } }
                            .disabled(model.isChanging)
                    }
                }
                HStack {
                    TextField("Path", text: $model.mutePath, prompt: Text(verbatim: "~/Downloads/**"))
                        .disabled(model.muteEntries == nil || model.isChanging)
                    Button("Add") { Task { await model.addMutePath() } }
                        .disabled(!model.canAddMutePath)
                }
                Text(
                    "Muted file activity is not recorded and never counts toward file rules. "
                        + "Network monitoring is not affected.")
                    .foregroundStyle(.secondary)
                if let message = model.muteListMessage {
                    Text(message).foregroundStyle(.secondary)
                }
            }
            Section("App") {
                Toggle("Launch at login", isOn: launchAtLogin)
                if model.launchAtLogin == .requiresApproval {
                    Text("Allow SecurityAgent in System Settings → General → Login Items & Extensions.")
                        .foregroundStyle(.secondary)
                }
            }
            Section("Protection") {
                HStack {
                    Button("Protection Status…") { openWindow(id: WindowID.protection) }
                    Button("Uninstall…", role: .destructive) {
                        uninstaller = Uninstaller(client: client, ids: ids, steps: steps)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheet(item: $uninstaller) { uninstaller in
            // Not `onDismiss`: by then the item is nil.
            UninstallView(uninstaller: uninstaller)
                .onDisappear { Task { await uninstaller.close() } }
        }
        .safeAreaInset(edge: .bottom) {
            if let error = model.errorMessage {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
            }
        }
    }

    /// Shows the service's status, so a failed register leaves the toggle as it was.
    private var launchAtLogin: Binding<Bool> {
        Binding(
            get: { model.launchAtLogin == .enabled || model.launchAtLogin == .requiresApproval },
            set: { model.setLaunchAtLogin($0) })
    }
}

private extension MuteEntry {
    /// An app by its name, a path by its pattern.
    var title: String {
        switch self {
        case .path(let pattern): pattern
        case .app(_, let name): name
        }
    }
}
