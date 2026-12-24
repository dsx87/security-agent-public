import SwiftUI

struct OnboardingView: View {
    let status: ProtectionStatus

    private static let pollInterval = Duration.seconds(3)

    var body: some View {
        let steps = status.steps
        let installSteps = [steps.daemon, steps.systemExtension, steps.filter]
        VStack(alignment: .leading, spacing: 16) {
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 12) {
                StatusRow(title: "Location", state: steps.location) {
                    Button("Move to Applications") { steps.moveToApplications() }
                }
                StatusRow(title: "Daemon", state: steps.daemon)
                StatusRow(title: "Network extension", state: steps.systemExtension)
                StatusRow(title: "Filter", state: steps.filter)
            }
            if !installSteps.allSatisfy(\.isOK) {
                Button("Install") { steps.install() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!steps.isInApplications || installSteps.contains(.checking))
            }
            Divider()
            Text("File monitoring (optional)").font(.headline)
            Text("The Files tab stays empty until SecurityAgent has Full Disk Access.")
                .foregroundStyle(.secondary)
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 12) {
                StatusRow(title: "Full Disk Access", state: status.fullDiskAccess) {
                    HStack {
                        Button("Open Privacy Settings") { status.openFullDiskAccessSettings() }
                        Button("Show SecurityAgent in Finder") {
                            status.showFullDiskAccessTargetInFinder()
                        }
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
                if status.needsSetup != false || !status.fullDiskAccess.isOK {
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
