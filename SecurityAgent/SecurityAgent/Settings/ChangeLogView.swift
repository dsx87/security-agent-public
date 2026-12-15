import AgentIPC
import SwiftUI

struct ChangeLogView: View {
    @Bindable var model: SettingsModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Picker("Type", selection: $model.type) {
                    ForEach(ChangeLogType.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .fixedSize()
                Picker("Period", selection: $model.period) {
                    ForEach(ChangeLogPeriod.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                Toggle("All users", isOn: allUsers)
                    .disabled(model.isFetching)
                Spacer()
                Button("Export JSON…") { model.export() }
                    .disabled(model.shownEntries.isEmpty)
            }
            VSplitView {
                Table(model.shownEntries, selection: $model.selection) {
                    TableColumn("Time") { Text($0.at.formatted(date: .abbreviated, time: .standard)) }
                    TableColumn("User") { Text(user($0)) }
                    TableColumn("Action") { Text($0.action) }
                    TableColumn("Target") { Text($0.target ?? "—").help($0.target ?? "") }
                    TableColumn("Revision") { Text(revision($0)) }
                    TableColumn("Result") { Text($0.result.rawValue) }
                }
                .frame(minHeight: 200)
                ScrollView {
                    Text(model.selectedEntry?.detail ?? "Select an entry to see its details.")
                        .font(.body.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
                .frame(minHeight: 80)
            }
            if let error = model.changeLogError {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
            }
        }
        .padding()
    }

    /// Shows the requested scope at once; the model turns it back off if the admin prompt is cancelled.
    private var allUsers: Binding<Bool> {
        Binding(get: { model.allUsers }, set: { allUsers in Task { await model.setAllUsers(allUsers) } })
    }

    private func user(_ entry: AuditEntry) -> String {
        guard let uid = entry.actorUID else { return "System" }
        return entry.actorName ?? String(uid)
    }

    private func revision(_ entry: AuditEntry) -> String {
        guard entry.revBefore != nil || entry.revAfter != nil else { return "—" }
        return "\(entry.revBefore.map(String.init) ?? "—") → \(entry.revAfter.map(String.init) ?? "—")"
    }
}

extension ChangeLogType {
    fileprivate var title: String {
        switch self {
        case .all: "All"
        case .policies: "Policies"
        case .settings: "Settings"
        case .protection: "Protection"
        case .denied: "Denied"
        }
    }
}

extension ChangeLogPeriod {
    fileprivate var title: String {
        switch self {
        case .today: "Today"
        case .sevenDays: "7 days"
        case .ninetyDays: "90 days"
        }
    }
}

extension AuditEntry: @retroactive Identifiable {
    public var id: Int64 { seq }
}
