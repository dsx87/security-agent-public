import AgentIPC
import FlowAggregation
import Foundation
import Observation
import PolicyModel
import SwiftUI

/// A network rule made from a Monitor row, added to an existing policy for the app or to a new one.
@MainActor @Observable final class RuleFromSelectionModel: Identifiable {
    let draft: RuleDraft
    /// Index into `draft.destinations`.
    var choice = 0 {
        didSet { recount() }
    }
    var action = NetworkAction.block
    var enforce = false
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

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private let allUsers: Bool

    /// `draft.destinations` must not be empty.
    init(client: DaemonClient, draft: RuleDraft, allUsers: Bool) {
        self.client = client
        self.draft = draft
        self.allUsers = allUsers
        newPolicyName = draft.appName
    }

    var canSave: Bool {
        !isSaving && (policyID != nil || !newPolicyName.trimmingCharacters(in: .whitespaces).isEmpty)
    }

    /// Fetches this app's policies and the 24 h history once.
    func load() async {
        await loadPolicies()
        policyID = policies.first?.id
        do throws(XPCError) {
            historyRows = try await client.history(.day, allUsers: allUsers)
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
        var rule = draft.rule(draft.destinations[choice], action: action, in: selectedPolicy)
        rule.audit = !enforce
        let edit: PolicyEdit = if let selectedPolicy {
            .addNetworkRule(policy: selectedPolicy.id, rule: rule)
        } else {
            .createPolicy(draft.newPolicy(
                id: UUID(), name: newPolicyName.trimmingCharacters(in: .whitespaces), rule: rule))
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
            policies = draft.existingPolicies(in: try await client.listPolicies())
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

    private func recount() {
        guard let historyRows else { return }
        let target = selectedPolicy?.target ?? Target(match: [draft.targetEntry])
        matchCount = RuleMatchCounter.count(
            rule: draft.rule(draft.destinations[choice], action: .block, in: selectedPolicy), target: target,
            rows: historyRows)
    }
}

struct RuleFromSelectionSheet: View {
    @Bindable var model: RuleFromSelectionModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Rule for \(model.draft.appName)")
                .font(.headline)
                .padding([.horizontal, .top])
            Form {
                Picker("Destination", selection: $model.choice) {
                    ForEach(Array(model.draft.destinations.enumerated()), id: \.offset) { index, choice in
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
                Text(model.selectedPolicy?.enabled == false
                     ? "The policy is disabled: the rule takes effect once the policy is enabled."
                     : model.enforce
                        ? "The rule acts on matching connections at once."
                        : "Audit: matching connections are only recorded as \"would block\".")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Picker("Policy", selection: $model.policyID) {
                    ForEach(model.policies, id: \.id) { policy in
                        Text(policy.enabled ? policy.name : "\(policy.name) (disabled)").tag(Optional(policy.id))
                    }
                    Text("New policy").tag(UUID?.none)
                }
                if model.policyID == nil {
                    TextField("Name", text: $model.newPolicyName)
                }
                if model.draft.isPlatform {
                    Label(
                        "\(model.draft.appName) is part of macOS. Blocking its traffic can break system features.",
                        systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
                LabeledContent("History") {
                    if let count = model.matchCount {
                        Text("Matched \(count) flows in the last 24 h")
                    } else if let error = model.countError {
                        Text(error).foregroundStyle(.secondary)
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
