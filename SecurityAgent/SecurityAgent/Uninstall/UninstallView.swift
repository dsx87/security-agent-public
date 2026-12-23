import AppKit
import SwiftUI

/// Confirmation, then the uninstall steps. The presenter calls `Uninstaller.close()` when the sheet goes away.
struct UninstallView: View {
    let uninstaller: Uninstaller
    @State private var isConfirmed = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if isConfirmed {
                steps
            } else {
                confirmation
            }
        }
        .padding()
        .frame(width: 520, alignment: .leading)
        .interactiveDismissDisabled(uninstaller.isRunning)
        // An open sheet makes AppKit ignore every quit: the Quit button, the menu's Quit and a restart of the Mac.
        .onChange(of: uninstaller.isDone) { _, isDone in
            guard isDone else { return }
            for window in NSApp.windows { window.preventsApplicationTerminationWhenModal = false }
        }
    }

    private var confirmation: some View {
        Group {
            Text("Uninstall SecurityAgent?").font(.headline)
            Text("Removes protection, all policies, history and the change log.")
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Uninstall", role: .destructive) {
                    isConfirmed = true
                    Task { await uninstaller.run() }
                }
            }
        }
    }

    private var steps: some View {
        Group {
            Text("Uninstall").font(.headline)
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 12) {
                ForEach(Uninstaller.Step.allCases, id: \.self) { step in
                    StatusRow(title: step.title, state: uninstaller.state(of: step)) {
                        if step.rawValue == uninstaller.completed, uninstaller.failure != nil, !uninstaller.isRunning {
                            Button("Retry") { Task { await uninstaller.run() } }
                        }
                    }
                }
            }
            if uninstaller.isDone {
                Text(
                    "Uninstalled. Drag SecurityAgent to the Trash."
                        + (uninstaller.needsRestart ? " The network extension is removed when the Mac restarts." : "")
                )
                if let leftoverData = uninstaller.leftoverData {
                    Label(
                        "Your data was not deleted: \(leftoverData). Delete it with administrator rights.",
                        systemImage: "exclamationmark.triangle"
                    )
                    .foregroundStyle(.yellow)
                    .textSelection(.enabled)
                }
            }
            HStack {
                Spacer()
                if uninstaller.isDone {
                    Button("Quit") { NSApp.terminate(nil) }
                        .keyboardShortcut(.defaultAction)
                } else {
                    Button("Close") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                        .disabled(uninstaller.isRunning)
                }
            }
        }
    }
}
