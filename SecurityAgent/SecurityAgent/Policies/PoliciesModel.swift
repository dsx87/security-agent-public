import AgentIPC
import AppKit
import Foundation
import Observation
import PolicyModel
import UniformTypeIdentifiers

/// The daemon's policies and rule hit counts for the Policies window, and the edits it sends.
@MainActor @Observable final class PoliciesModel {
    var selection: UUID?
    private(set) var policies: [Policy] = []
    /// Set while a change runs: the daemon's admin prompt may stay open, and a second change would stack another.
    private(set) var isChanging = false
    private(set) var errorMessage: String?

    private var hitsByPolicy: [UUID: [String: RuleHits]] = [:]

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private let ids: AgentIdentifiers

    init(client: DaemonClient, ids: AgentIdentifiers) {
        self.client = client
        self.ids = ids
    }

    var selectedPolicy: Policy? {
        policies.first { $0.id == selection }
    }

    func hits(policy: UUID, rule: String) -> RuleHits? {
        hitsByPolicy[policy]?[rule]
    }

    func load() async {
        do throws(XPCError) {
            let listed = try await client.listPolicies()
            policies = listed.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            if selectedPolicy == nil { selection = policies.first?.id }
            let hits = try await client.ruleHits()
            hitsByPolicy = Dictionary(grouping: hits, by: \.policyID).mapValues { rules in
                Dictionary(rules.map { ($0.ruleID, $0) }) { first, _ in first }
            }
            errorMessage = nil
        } catch {
            errorMessage = error.message
        }
    }

    func setEnabled(policy: UUID, enabled: Bool) async {
        await edit(.setEnabled(policy: policy, enabled: enabled))
    }

    func setAudit(policy: UUID, rule: String, audit: Bool) async {
        await edit(.setRuleAudit(policy: policy, rule: rule, audit: audit))
    }

    func deleteRule(policy: UUID, rule: String) async {
        await edit(.deleteRule(policy: policy, rule: rule))
    }

    func deletePolicy(_ id: UUID) async {
        await change { () async throws(XPCError) in try await client.deletePolicy(id) }
    }

    /// `PolicyImport` reports its own outcome in an alert.
    func importPolicy() async {
        guard !isChanging else { return }
        isChanging = true
        defer { isChanging = false }
        guard let policy = await PolicyImport.run(client: client, ids: ids) else { return }
        selection = policy.id
        await load()
    }

    /// Writes the selected policy as listed; no daemon call.
    func exportSelected() {
        guard let policy = selectedPolicy else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "\(policy.name).json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try PolicyCodec.encode(policy).write(to: url, options: .atomic)
            errorMessage = nil
        } catch {
            errorMessage = "The policy was not exported: \(error.localizedDescription)"
        }
    }

    private func edit(_ edit: PolicyEdit) async {
        await change { () async throws(XPCError) in _ = try await client.editPolicy(edit) }
    }

    /// Reloads policies and hits either way, since the store may have changed elsewhere; on failure the daemon's
    /// error text replaces whatever the reload showed.
    private func change(_ send: () async throws(XPCError) -> Void) async {
        guard !isChanging else { return }
        isChanging = true
        defer { isChanging = false }
        do throws(XPCError) {
            try await send()
            await load()
        } catch {
            await load()
            errorMessage = error.message
        }
    }
}
