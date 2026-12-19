import AgentIPC
import FlowAggregation
import Foundation
import Observation
import PolicyEngine
import PolicyModel
import SwiftUI

/// The Monitor row a rule is made from.
enum RuleSource {
    /// `destinations` must not be empty.
    case network(RuleDraft)
    case file(FileRuleDraft)

    var appName: String {
        switch self {
        case .network(let draft): draft.appName
        case .file(let draft): draft.appName
        }
    }

    var targetEntry: TargetMatch {
        switch self {
        case .network(let draft): draft.targetEntry
        case .file(let draft): draft.targetEntry
        }
    }

    func existingPolicies(in policies: [Policy]) -> [Policy] {
        switch self {
        case .network(let draft): draft.existingPolicies(in: policies)
        case .file(let draft): draft.existingPolicies(in: policies)
        }
    }
}

/// A network or audit file rule made from a Monitor row, added to an existing policy for the app or to a new one.
@MainActor @Observable final class RuleFromSelectionModel: Identifiable {
    let source: RuleSource
    /// Network: index into `destinations`.
    var choice = 0 {
        didSet { recount() }
    }
    var action = NetworkAction.block
    var enforce = false
    /// File: index into `scopes`.
    var scope = 0 {
        didSet { recount() }
    }
    var customPattern: String {
        didSet { recount() }
    }
    var ops: Set<FileOp> {
        didSet { recount() }
    }
    /// Nil for a new policy.
    var policyID: UUID? {
        didSet { recount() }
    }
    var newPolicyName: String
    private(set) var policies: [Policy] = []
    /// Nil until the 24 h history arrives.
    private(set) var matchCount: UInt64?
    private(set) var countError: String?
    private(set) var isSaving = false
    private(set) var errorMessage: String?

    private var historyRows: [LiveRow]?
    private var fileHistoryRows: [FileRow]?

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private let allUsers: Bool

    init(client: DaemonClient, source: RuleSource, allUsers: Bool) {
        self.client = client
        self.source = source
        self.allUsers = allUsers
        newPolicyName = source.appName
        if case .file(let draft) = source {
            customPattern = draft.scopes.last?.pattern ?? ""
            ops = [draft.op]
        } else {
            customPattern = ""
            ops = []
        }
    }

    var canSave: Bool {
        guard !isSaving, policyID != nil || !newPolicyName.trimmingCharacters(in: .whitespaces).isEmpty else {
            return false
        }
        if case .file = source { return filePattern != nil && !ops.isEmpty }
        return true
    }

    /// The chosen file scope's pattern, or nil when it is not a valid path pattern.
    var filePattern: String? {
        guard case .file(let draft) = source, draft.scopes.indices.contains(scope) else { return nil }
        let pattern = draft.scopes[scope].kind == .custom
            ? customPattern.trimmingCharacters(in: .whitespaces) : draft.scopes[scope].pattern
        return PathGlob(pattern) == nil ? nil : pattern
    }

    /// Fetches this app's policies and the 24 h history once.
    func load() async {
        await loadPolicies()
        policyID = policies.first?.id
        do throws(XPCError) {
            switch source {
            case .network: historyRows = try await client.history(.day, allUsers: allUsers)
            case .file: fileHistoryRows = try await client.fileHistory(.day, allUsers: allUsers)
            }
            recount()
        } catch {
            countError = error.message
        }
    }

    /// True when the daemon stored the rule.
    func save() async -> Bool {
        guard canSave else { return false }
        isSaving = true
        defer { isSaving = false }
        let name = newPolicyName.trimmingCharacters(in: .whitespaces)
        let edit: PolicyEdit
        switch source {
        case .network(let draft):
            var rule = draft.rule(draft.destinations[choice], action: action, in: selectedPolicy)
            rule.audit = !enforce
            edit = if let selectedPolicy {
                .addNetworkRule(policy: selectedPolicy.id, rule: rule)
            } else {
                .createPolicy(draft.newPolicy(id: UUID(), name: name, rule: rule))
            }
        case .file(let draft):
            guard let rule = fileRule(draft) else { return false }
            edit = if let selectedPolicy {
                .addFileRule(policy: selectedPolicy.id, rule: rule)
            } else {
                .createPolicy(draft.newPolicy(id: UUID(), name: name, rule: rule))
            }
        }
        do throws(XPCError) {
            _ = try await client.editPolicy(edit)
            return true
        } catch {
            // The policy may have changed elsewhere; the reload must not clear the daemon's error.
            await loadPolicies()
            errorMessage = error.message
            return false
        }
    }

    /// A chosen policy that is no longer listed falls back to a new policy.
    private func loadPolicies() async {
        do throws(XPCError) {
            policies = source.existingPolicies(in: try await client.listPolicies())
                .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            if selectedPolicy == nil { policyID = nil }
            errorMessage = nil
        } catch {
            errorMessage = error.message
        }
    }

    var selectedPolicy: Policy? {
        policies.first { $0.id == policyID }
    }

    /// Nil while the pattern is invalid or no op is chosen.
    private func fileRule(_ draft: FileRuleDraft) -> FileRule? {
        guard let filePattern, !ops.isEmpty else { return nil }
        return draft.rule(paths: [filePattern], ops: FileOp.ruleOrder.filter(ops.contains), in: selectedPolicy)
    }

    /// An invalid file rule shows no count.
    private func recount() {
        let target = selectedPolicy?.target ?? Target(match: [source.targetEntry])
        switch source {
        case .network(let draft):
            guard let historyRows else { return }
            matchCount = RuleMatchCounter.count(
                rule: draft.rule(draft.destinations[choice], action: .block, in: selectedPolicy), target: target,
                rows: historyRows)
        case .file(let draft):
            guard let fileHistoryRows else { return }
            matchCount = fileRule(draft).map {
                FileRuleMatchCounter.count(rule: $0, target: target, rows: fileHistoryRows, home: UserDirectory.home)
            }
        }
    }
}

struct RuleFromSelectionSheet: View {
    @Bindable var model: RuleFromSelectionModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Rule for \(model.source.appName)")
                .font(.headline)
                .padding([.horizontal, .top])
            Form {
                switch model.source {
                case .network(let draft): networkSection(draft)
                case .file(let draft): fileSection(draft)
                }
                Picker("Policy", selection: $model.policyID) {
                    ForEach(model.policies, id: \.id) { policy in
                        Text(policy.enabled ? policy.name : "\(policy.name) (disabled)").tag(Optional(policy.id))
                    }
                    Text("New policy").tag(UUID?.none)
                }
                if model.policyID == nil {
                    TextField("Name", text: $model.newPolicyName)
                }
                if case .network(let draft) = model.source, draft.isPlatform {
                    Label(
                        "\(draft.appName) is part of macOS. Blocking its traffic can break system features.",
                        systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
                LabeledContent("History") {
                    if let count = model.matchCount {
                        switch model.source {
                        case .network: Text("Matched \(count) flows in the last 24 h")
                        case .file: Text("Matched at least \(count) file events in the last 24 h")
                        }
                    } else if let error = model.countError {
                        Text(error).foregroundStyle(.secondary)
                    } else if case .file = model.source, model.filePattern == nil || model.ops.isEmpty {
                        Text("—").foregroundStyle(.secondary)
                    } else {
                        ProgressView().controlSize(.small)
                    }
                }
            }
            .formStyle(.grouped)
            if let error = model.errorMessage {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
                    .padding(.horizontal)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.isSaving)
                Button("Save") {
                    Task { if await model.save() { dismiss() } }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!model.canSave)
            }
            .padding()
        }
        .frame(width: 480)
        .task { await model.load() }
    }

    @ViewBuilder private func networkSection(_ draft: RuleDraft) -> some View {
        Picker("Destination", selection: $model.choice) {
            ForEach(Array(draft.destinations.enumerated()), id: \.offset) { index, choice in
                Text(choice.title).tag(index)
            }
        }
        .pickerStyle(.radioGroup)
        Picker("Action", selection: $model.action) {
            Text("Block").tag(NetworkAction.block)
            Text("Ask").tag(NetworkAction.ask)
        }
        .pickerStyle(.segmented)
        Toggle("Enforce now", isOn: $model.enforce)
        Text(disabledPolicyNote ?? (model.enforce
                ? "The rule acts on matching connections at once."
                : "Audit: matching connections are only recorded as \"would block\"."))
            .font(.caption)
            .foregroundStyle(.secondary)
    }

    private var disabledPolicyNote: String? {
        model.selectedPolicy?.enabled == false
            ? "The policy is disabled: the rule takes effect once the policy is enabled." : nil
    }

    @ViewBuilder private func fileSection(_ draft: FileRuleDraft) -> some View {
        Picker("Paths", selection: $model.scope) {
            ForEach(Array(draft.scopes.enumerated()), id: \.offset) { index, scope in
                Text(scope.title)
                    .fixedSize(horizontal: false, vertical: true)
                    .tag(index)
            }
        }
        .pickerStyle(.radioGroup)
        if draft.scopes.indices.contains(model.scope), draft.scopes[model.scope].kind == .custom {
            TextField("Pattern", text: $model.customPattern)
        }
        LabeledContent("Operations") {
            HStack {
                ForEach(FileOp.ruleOrder, id: \.self) { op in
                    Toggle(op.rawValue, isOn: opBinding(op))
                }
            }
            .toggleStyle(.checkbox)
        }
        Text("Audit only: matching file events are recorded as would block. Blocking file access needs Endpoint Security.")
            .font(.caption)
            .foregroundStyle(.secondary)
        if let disabledPolicyNote {
            Text(disabledPolicyNote)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func opBinding(_ op: FileOp) -> Binding<Bool> {
        Binding(
            get: { model.ops.contains(op) },
            set: { isOn in
                if isOn { model.ops.insert(op) } else { model.ops.remove(op) }
            })
    }
}

extension FileOp {
    /// The order the sheet shows and saves ops in.
    fileprivate static let ruleOrder: [FileOp] = [.read, .write, .create, .delete, .rename, .exec]
}

extension FileRuleDraft.Scope {
    fileprivate var title: String {
        switch kind {
        case .file: "This file: \(pattern)"
        case .folder: "This folder: \(pattern)"
        case .custom: "Custom pattern"
        }
    }
}

extension RuleDraft.DestinationChoice {
    fileprivate var title: String {
        let patterns = (dest.hosts + dest.cidrs).joined(separator: ", ")
        return switch kind {
        case .host: "This host: \(patterns)"
        case .domain: "Domain: \(patterns)"
        case .address: "This address: \(patterns)"
        case .network: "Network: \(patterns)"
        }
    }
}
