import ServiceManagement
import SwiftUI

struct SettingsView: View {
    @Bindable var model: SettingsModel

    var body: some View {
        TabView {
            Tab("General", systemImage: "gearshape") { GeneralTab(model: model) }
            Tab("Change log", systemImage: "list.bullet.rectangle") { ChangeLogView(model: model) }
        }
        .frame(minWidth: 860, minHeight: 480)
        // On the window, not a tab: switching tabs must not re-fetch (and re-prompt for all users).
        .task { await model.open() }
    }
}

private struct GeneralTab: View {
    @Bindable var model: SettingsModel
    @Environment(\.openWindow) private var openWindow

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
                    Button("Uninstall…", role: .destructive) {}
                        .disabled(true)
                }
            }
        }
        .formStyle(.grouped)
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
