import SwiftUI

struct OnboardingView: View {
    let status: ProtectionStatus

    private static let pollInterval = Duration.seconds(3)

    var body: some View {
        let steps = status.steps
        let inApplications = steps.isInApplications
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 12) {
            StatusRow(title: "1. Location", state: steps.location) {
                Button("Move to Applications") { steps.moveToApplications() }
            }
            StatusRow(title: "2. Daemon", state: steps.daemon) {
                Button("Register") { steps.registerDaemon(openingSettings: true) }.disabled(!inApplications)
            }
            StatusRow(title: "3. Network extension", state: steps.systemExtension) {
                Button("Activate") { steps.activateExtension() }.disabled(!inApplications)
            }
            StatusRow(title: "4. Filter", state: steps.filter) {
                Button("Enable") { Task { await steps.enableFilter() } }.disabled(!inApplications)
            }
            StatusRow(title: "5. Full Disk Access", state: status.fullDiskAccess) {
                HStack {
                    Button("Open Privacy Settings") { status.openFullDiskAccessSettings() }
                    Button("Show \(ProtectionStatus.fullDiskAccessTarget.lastPathComponent) in Finder") {
                        status.showFullDiskAccessTargetInFinder()
                    }
                }
            }
        }
        .padding()
        .frame(minWidth: 560, alignment: .leading)
        .task {
            await status.refresh()
            while !Task.isCancelled {
                try? await Task.sleep(for: Self.pollInterval)
                if !status.fullDiskAccess.isOK {
                    await status.refresh()
                }
            }
        }
    }
}

/// One status line: an ok or warning icon, the title, the detail, and an action shown only when not ok.
struct StatusRow<Action: View>: View {
    let title: String
    let state: StepState
    @ViewBuilder let action: () -> Action

    var body: some View {
        GridRow {
            Image(systemName: state.isOK ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(state.isOK ? .green : .yellow)
            Text(title).bold()
            Text(state.detail).textSelection(.enabled)
            if !state.isOK {
                action()
            }
        }
    }
}

extension StatusRow where Action == EmptyView {
    init(title: String, state: StepState) {
        self.init(title: title, state: state) { EmptyView() }
    }
}
