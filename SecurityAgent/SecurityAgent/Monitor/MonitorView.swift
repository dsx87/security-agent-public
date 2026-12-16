import AgentIPC
import FlowAggregation
import PolicyEngine
import SwiftUI

struct MonitorView: View {
    @Bindable var model: MonitorModel
    @State private var ruleSheet: RuleFromSelectionModel?

    var body: some View {
        VSplitView {
            Table(model.apps, selection: $model.selection) {
                TableColumn("App", value: \.name)
                TableColumn("↑") { Text(bytes($0.bytesOut)) }
                TableColumn("↓") { Text(bytes($0.bytesIn)) }
                TableColumn("Destinations") { Text($0.destinations, format: .number) }
                TableColumn("Blocked") { Text($0.blocked, format: .number) }
                TableColumn("Would block") { Text($0.wouldBlock, format: .number) }
            }
            .frame(minHeight: 160)
            TabView {
                Tab("Network", systemImage: "network") {
                    NetworkTab(rows: model.networkRows, selection: $model.networkSelection) {
                        Button("+ Rule from selection") {
                            if let draft = model.ruleDraft { ruleSheet = model.ruleSheet(draft) }
                        }
                        .disabled(model.ruleDraft == nil)
                    }
                }
                Tab("Process info", systemImage: "info.circle") { ProcessInfoTab(identities: model.selectedIdentities) }
            }
            .frame(minHeight: 160)
        }
        .safeAreaInset(edge: .bottom) {
            if let error = model.errorMessage {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
            }
        }
        .searchable(text: $model.filter, placement: .toolbar, prompt: "App or destination")
        .toolbar {
            ToolbarItem {
                Picker("Range", selection: $model.range) {
                    ForEach(MonitorRange.all, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
            }
            ToolbarItem {
                Picker("Outcome", selection: $model.outcome) {
                    ForEach(OutcomeFilter.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
            }
            ToolbarItem {
                Toggle("All users", isOn: $model.allUsers)
                    .disabled(model.isSubscribing)
            }
        }
        .sheet(item: $ruleSheet) { RuleFromSelectionSheet(model: $0) }
        .frame(minWidth: 720, minHeight: 480)
        .task(id: model.range) { await model.start() }
        .onDisappear { model.stop() }
    }
}

private struct NetworkTab<Actions: View>: View {
    let rows: [LiveRow]
    @Binding var selection: FlowKey?
    @ViewBuilder let actions: Actions

    var body: some View {
        Table(rows, selection: $selection) {
            TableColumn("Destination") { Text($0.key.endpoint) }
            TableColumn("Port/Proto") { Text(verbatim: "\($0.key.port)/\($0.key.transport.rawValue)") }
            TableColumn("Direction") { Text($0.key.direction.rawValue) }
            TableColumn("↑") { Text(bytes($0.stats.bytesOut)) }
            TableColumn("↓") { Text(bytes($0.stats.bytesIn)) }
            TableColumn("Flows") { Text(flows($0.stats), format: .number) }
            TableColumn("Allowed") { Text($0.stats.allowedFlows, format: .number) }
            TableColumn("Blocked") { Text($0.stats.blockedFlows, format: .number) }
            TableColumn("Would block") { Text($0.stats.wouldBlockFlows, format: .number) }
        }
        .safeAreaInset(edge: .bottom) {
            HStack {
                Spacer()
                actions
            }
            .padding(8)
        }
    }

    private func flows(_ stats: FlowStats) -> UInt64 {
        let (partial, overflow1) = stats.allowedFlows.addingReportingOverflow(stats.blockedFlows)
        let (total, overflow2) = partial.addingReportingOverflow(stats.wouldBlockFlows)
        return overflow1 || overflow2 ? .max : total
    }
}

private struct ProcessInfoTab: View {
    let identities: [ProcessIdentity]

    var body: some View {
        Form {
            ForEach(Array(identities.enumerated()), id: \.element) { index, identity in
                Section(index == 0 ? "App" : "Process: \(DisplayName.forIdentity(identity))") {
                    LabeledContent("Signing ID", value: identity.signingID ?? "—")
                    LabeledContent("Team", value: identity.teamID ?? "—")
                    LabeledContent("Path", value: identity.path.isEmpty ? "—" : identity.path)
                    LabeledContent("CDHash", value: identity.cdhash ?? "—")
                    LabeledContent("Platform binary", value: identity.isPlatform ? "Yes" : "No")
                    LabeledContent("UID", value: String(identity.uid))
                }
            }
        }
        .formStyle(.grouped)
        .textSelection(.enabled)
    }
}

extension MonitorRange {
    fileprivate var title: String {
        switch self {
        case .live: "Live"
        case .history(.fiveMinutes): "5 m"
        case .history(.oneHour): "1 h"
        case .history(.day): "24 h"
        }
    }
}

extension OutcomeFilter {
    fileprivate var title: String {
        switch self {
        case .all: "All"
        case .active: "Active"
        case .blocked: "Blocked"
        case .wouldBlock: "Would block"
        }
    }
}

extension LiveRow: @retroactive Identifiable {
    public var id: FlowKey { key }
}

private func bytes(_ count: UInt64) -> String {
    Int64(clamping: count).formatted(.byteCount(style: .file))
}
