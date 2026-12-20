import AgentIPC
import FlowAggregation
import PolicyEngine
import PolicyModel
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
                TableColumn("Read") { Text($0.reads, format: .number) }
                TableColumn("Write") { Text($0.writes, format: .number) }
                TableColumn("Delete") { Text($0.deletes, format: .number) }
                TableColumn("Would block") { Text($0.wouldBlock, format: .number) }
                TableColumn("Sensitive") { Text($0.sensitive, format: .number) }
            }
            .contextMenu(forSelectionType: AppSummary.ID.self) { identities in
                if let identity = identities.first, identities.count == 1 {
                    Button("Mute app") { Task { await model.muteApp(identity) } }
                        .disabled(identity.targetEntry == nil)
                }
            }
            .frame(minHeight: 160)
            TabView {
                Tab("Files", systemImage: "doc") {
                    FilesTab(rows: model.fileRows, selection: $model.fileSelection) {
                        Button("+ Rule from selection") {
                            if let draft = model.fileRuleDraft { ruleSheet = model.ruleSheet(.file(draft)) }
                        }
                        .disabled(model.fileRuleDraft == nil)
                    }
                }
                Tab("Network", systemImage: "network") {
                    NetworkTab(rows: model.networkRows, selection: $model.networkSelection) {
                        Button("+ Rule from selection") {
                            if let draft = model.ruleDraft { ruleSheet = model.ruleSheet(.network(draft)) }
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
        .searchable(text: $model.filter, placement: .toolbar, prompt: "App, destination or path")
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

private struct FilesTab<Actions: View>: View {
    let rows: [FileRow]
    @Binding var selection: FileKey?
    @ViewBuilder let actions: Actions

    var body: some View {
        Table(rows, selection: $selection) {
            TableColumn("Path") { row in
                HStack(spacing: 4) {
                    if row.stats.sensitive > 0 {
                        Image(systemName: "exclamationmark.shield.fill")
                            .foregroundStyle(.orange)
                            .accessibilityLabel("Sensitive")
                    }
                    Text(row.key.path)
                }
            }
            TableColumn("Op") { row in
                HStack(spacing: 4) {
                    Text(row.key.op.rawValue)
                    // Read comes from open flags and write from close's modified flag, not from actual I/O.
                    if row.key.op == .read || row.key.op == .write {
                        Text("inferred").italic().foregroundStyle(.secondary)
                    }
                }
            }
            TableColumn("Launched by") { Text($0.key.origin.launchedBy.map(DisplayName.forIdentity) ?? "—") }
            TableColumn("Count") { Text($0.stats.count, format: .number) }
            TableColumn("Last seen") { Text($0.stats.lastSeen.formatted(date: .omitted, time: .standard)) }
            TableColumn("Would block") { Text($0.stats.wouldBlock, format: .number) }
        }
        .safeAreaInset(edge: .bottom) {
            HStack {
                Spacer()
                actions
            }
            .padding(8)
        }
    }
}

private struct ProcessInfoTab: View {
    let identities: [(identity: ProcessIdentity, launchedBy: [ProcessIdentity])]

    var body: some View {
        Form {
            ForEach(Array(identities.enumerated()), id: \.element.identity) { index, entry in
                let identity = entry.identity
                Section(index == 0 ? "App" : "Process: \(DisplayName.forIdentity(identity))") {
                    LabeledContent("Signing ID", value: identity.signingID ?? "—")
                    LabeledContent("Team", value: identity.teamID ?? "—")
                    LabeledContent("Path", value: identity.path.isEmpty ? "—" : identity.path)
                    LabeledContent("CDHash", value: identity.cdhash ?? "—")
                    LabeledContent("Platform binary", value: identity.isPlatform ? "Yes" : "No")
                    LabeledContent("UID", value: String(identity.uid))
                    if !entry.launchedBy.isEmpty {
                        LabeledContent(
                            "Launched by", value: entry.launchedBy.map(DisplayName.forIdentity).joined(separator: ", "))
                    }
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
        case .sensitive: "Sensitive"
        }
    }
}

private func bytes(_ count: UInt64) -> String {
    Int64(clamping: count).formatted(.byteCount(style: .file))
}
