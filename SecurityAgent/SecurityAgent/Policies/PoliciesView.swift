import AgentIPC
import PolicyModel
import SwiftUI

struct PoliciesView: View {
    @Bindable var model: PoliciesModel

    var body: some View {
        NavigationSplitView {
            List(model.policies, id: \.id, selection: $model.selection) { policy in
                // A labelled checkbox toggles on a click on its label, so selecting a row would prompt for admin.
                HStack {
                    Toggle(policy.name, isOn: enabled(policy))
                        .labelsHidden()
                        .disabled(model.isChanging)
                    Text(policy.name)
                }
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 220)
        } detail: {
            if let policy = model.selectedPolicy {
                PolicyDetail(model: model, policy: policy)
            } else {
                ContentUnavailableView(
                    "No Policy", systemImage: "shield", description: Text("Import a policy to see it here."))
            }
        }
        .safeAreaInset(edge: .bottom) {
            if let error = model.errorMessage {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
            }
        }
        .toolbar {
            ToolbarItem {
                Button("Import…") { Task { await model.importPolicy() } }
                    .disabled(model.isChanging)
            }
            ToolbarItem {
                Button("Export…") { model.exportSelected() }
                    .disabled(model.selectedPolicy == nil)
            }
        }
        .frame(minWidth: 960, minHeight: 420)
        .task { await model.load() }
    }

    /// Shows the stored value until the daemon accepts the change, so a cancelled prompt leaves the toggle as it was.
    private func enabled(_ policy: Policy) -> Binding<Bool> {
        Binding(
            get: { policy.enabled },
            set: { enabled in Task { await model.edit(.setEnabled(policy: policy.id, enabled: enabled)) } })
    }
}

private struct PolicyDetail: View {
    let model: PoliciesModel
    let policy: Policy

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text(policy.name).font(.title2)
                Text("Revision \(policy.revision)").foregroundStyle(.secondary)
                Spacer()
                Button("Delete policy", role: .destructive) { Task { await model.deletePolicy(policy.id) } }
                    .disabled(model.isChanging)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("Applies to").font(.headline)
                ForEach(Array(policy.target.match.enumerated()), id: \.offset) { _, entry in
                    Text(entry.summary)
                }
            }
            .textSelection(.enabled)
            Table(RuleRow.rows(policy)) {
                TableColumn("Rule") { Text($0.id) }
                TableColumn("Action") { Text($0.action) }
                TableColumn("Destination") { Text($0.summary).help($0.summary) }
                TableColumn("Mode") { Badge(audit: $0.audit) }
                TableColumn("Would have blocked") { Text(hits($0)?.audit ?? UInt64(0), format: .number) }
                TableColumn("Enforced") { Text(hits($0)?.enforced ?? UInt64(0), format: .number) }
                TableColumn("Last hit") { row in
                    Text(hits(row).map { $0.lastAt.formatted(date: .abbreviated, time: .shortened) } ?? "—")
                }
                TableColumn("") { row in
                    HStack {
                        if row.isNetwork {
                            Button(row.audit ? "Start enforcing" : "Back to audit") {
                                Task { await model.edit(.setRuleAudit(policy: policy.id, rule: row.id, audit: !row.audit)) }
                            }
                        }
                        Button("Delete rule", role: .destructive) {
                            Task { await model.edit(.deleteRule(policy: policy.id, rule: row.id)) }
                        }
                    }
                    .disabled(model.isChanging)
                }
                .width(min: 200)
            }
        }
        .padding()
    }

    private func hits(_ row: RuleRow) -> RuleHits? {
        model.hits(policy: policy.id, rule: row.id)
    }
}

private struct Badge: View {
    let audit: Bool

    var body: some View {
        Text(audit ? "Audit" : "Enforcing")
            .font(.caption)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill((audit ? Color.orange : Color.red).opacity(0.2)))
    }
}

/// One row for a file or network rule; rule ids are unique across both lists.
private struct RuleRow: Identifiable {
    let id: String
    let isNetwork: Bool
    let action: String
    let summary: String
    let audit: Bool

    static func rows(_ policy: Policy) -> [RuleRow] {
        policy.networkRules.map { rule in
            RuleRow(
                id: rule.id, isNetwork: true, action: rule.action.rawValue, summary: summary(rule), audit: rule.audit)
        }
            + policy.fileRules.map { rule in
                RuleRow(id: rule.id, isNetwork: false, action: rule.action.rawValue, summary: summary(rule), audit: true)
            }
    }

    private static func summary(_ rule: NetworkRule) -> String {
        let destinations = rule.dest.hosts + rule.dest.cidrs
        var parts = [destinations.isEmpty ? "any destination" : destinations.joined(separator: ", ")]
        if !rule.dest.ports.isEmpty { parts.append("port " + rule.dest.ports.map(String.init).joined(separator: ", ")) }
        if rule.dest.transport != .any { parts.append(rule.dest.transport.rawValue) }
        parts.append(rule.direction.rawValue)
        if let except = rule.except {
            let excepted = except.hosts + except.cidrs + except.ports.map { "port \($0)" }
            if !excepted.isEmpty { parts.append("except " + excepted.joined(separator: ", ")) }
        }
        return parts.joined(separator: " · ")
    }

    private static func summary(_ rule: FileRule) -> String {
        var parts = [rule.paths.joined(separator: ", "), rule.ops.map(\.rawValue).joined(separator: ", ")]
        if !rule.except.isEmpty { parts.append("except " + rule.except.joined(separator: ", ")) }
        return parts.joined(separator: " · ")
    }
}

extension TargetMatch {
    fileprivate var summary: String {
        switch self {
        case .signed(let signingID, let teamID): "\(signingID) (team \(teamID))"
        case .platform(let signingID): "\(signingID) (platform)"
        case .path(let path, let cdhash?): "\(path) (cdhash \(cdhash))"
        case .path(let path, nil): path
        }
    }
}
