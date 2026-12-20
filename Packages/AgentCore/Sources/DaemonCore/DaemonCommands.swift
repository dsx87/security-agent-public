import AgentIPC
import Foundation
import os
import PolicyModel
import Synchronization

/// The daemon's XPC commands. Authorization is checked before any input is parsed, and mutations run one at a time
/// so revisions and snapshot numbers are assigned in the order snapshots are published. Every change is written to
/// the store, then to the audit log, then published; a change the audit log cannot take is undone.
public final class DaemonCommands: Sendable {
    private let store: PolicyStore
    private let snapshots: SnapshotState
    private let live: LiveState
    private let auth: any AuthorizationChecking
    private let ids: AgentIdentifiers
    private let audit: any AuditRecording
    private let now: @Sendable () -> Date
    /// Monotonic, for the denied-entry throttle; `now` only stamps entries.
    private let clock: @Sendable () -> ContinuousClock.Instant
    private let publish: @Sendable (PolicySnapshot) -> Void
    private let rulesChanged: @Sendable (UUID, [String]) -> Void
    private let settings: SettingsStore
    private let retentionChanged: @Sendable (Int) -> Void
    private let muteChanged: @Sendable ([MuteEntry]) -> Void
    private let mutations = Mutex(())
    private let lastDenied = Mutex([String: ContinuousClock.Instant]())
    private let pending = Mutex<(owner: AskRelay.Subscriber, actor: AuditActor)?>(nil)

    /// `rulesChanged` is called after a published change with the policy id and the ids of rules it added or removed;
    /// `retentionChanged` after a recorded history retention change, with the new hours; `muteChanged` after a recorded
    /// mute list change, with the user's entries.
    public init(
        store: PolicyStore, snapshots: SnapshotState, live: LiveState, auth: any AuthorizationChecking,
        ids: AgentIdentifiers, publish: @escaping @Sendable (PolicySnapshot) -> Void, audit: any AuditRecording,
        now: @escaping @Sendable () -> Date, clock: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
        rulesChanged: @escaping @Sendable (UUID, [String]) -> Void, settings: SettingsStore,
        retentionChanged: @escaping @Sendable (Int) -> Void, muteChanged: @escaping @Sendable ([MuteEntry]) -> Void
    ) {
        self.store = store
        self.snapshots = snapshots
        self.live = live
        self.auth = auth
        self.ids = ids
        self.audit = audit
        self.now = now
        self.clock = clock
        self.publish = publish
        self.rulesChanged = rulesChanged
        self.settings = settings
        self.retentionChanged = retentionChanged
        self.muteChanged = muteChanged
    }

    /// A new policy keeps its file revision (at least 1); re-importing an existing id stores `stored.revision + 1`.
    public func importPolicy(json: Data, authorization: Data, caller: AuditActor) -> XPCResponse<Policy> {
        guard let actor = authorize(authorization, right: ids.modifyRight, method: "importPolicy", caller: caller) else {
            return .failure(Self.notAuthorized)
        }
        var policy: Policy
        do throws(PolicyDecodeError) {
            policy = try PolicyCodec.decode(json)
        } catch {
            return .failure(XPCError(code: .invalidInput, message: error.message))
        }
        return withPolicies("import", policy.id, actor) { policies in
            let old = policies.first { $0.id == policy.id }
            policy.revision = old.map { Self.bumped($0.revision) } ?? max(policy.revision, 1)
            if let error = commit("import", old: old, new: policy, current: policies, actor: actor) { return .failure(error) }
            return .ok(policy)
        }
    }

    public func deletePolicy(id: String, authorization: Data, caller: AuditActor) -> XPCResponse<Empty> {
        guard let actor = authorize(authorization, right: ids.modifyRight, method: "deletePolicy", caller: caller) else {
            return .failure(Self.notAuthorized)
        }
        guard let uuid = UUID(uuidString: id) else {
            return .failure(XPCError(code: .invalidInput, message: "The policy id is not a UUID."))
        }
        return withPolicies("delete", uuid, actor) { policies in
            guard let old = policies.first(where: { $0.id == uuid }) else {
                return .failure(XPCError(code: .invalidInput, message: "No policy has this id."))
            }
            if let error = commit("delete", old: old, new: nil, current: policies, actor: actor) { return .failure(error) }
            return .ok(Empty())
        }
    }

    /// `edit` is a `PolicyEdit`. Each edit bumps the revision; the result must pass the same validation as an import.
    public func editPolicy(_ edit: Data, authorization: Data, caller: AuditActor) -> XPCResponse<Policy> {
        guard let actor = authorize(authorization, right: ids.modifyRight, method: "editPolicy", caller: caller) else {
            return .failure(Self.notAuthorized)
        }
        guard edit.count <= PolicyCodec.maxBytes else {
            return .failure(XPCError(code: .invalidInput, message: "The edit is larger than 1 MiB."))
        }
        let change: PolicyEdit
        do throws(XPCError) {
            change = try XPCCodec.decode(PolicyEdit.self, from: edit)
        } catch {
            return .failure(error)
        }
        let action = Self.action(change)
        return withPolicies(action, change.policyID, actor) { policies in
            let old = policies.first { $0.id == change.policyID }
            let edited: Policy
            do throws(XPCError) {
                edited = try Self.validated(Self.apply(change, to: old))
            } catch {
                return .failure(error)
            }
            if let error = commit(action, old: old, new: edited, current: policies, actor: actor) { return .failure(error) }
            return .ok(edited)
        }
    }

    public func listPolicies() -> XPCResponse<[Policy]> {
        do {
            return .ok(try store.all())
        } catch {
            return .failure(storageFailed("read the policies", error))
        }
    }

    public var historyRetentionHours: Int { settings.historyRetentionHours }

    /// Authorization is required whether the window grows or shrinks; the shorter window applies at the next prune.
    public func setHistoryRetention(_ hours: Int, authorization: Data, caller: AuditActor) -> XPCResponse<Empty> {
        let action = "setHistoryRetention"
        guard let actor = authorize(authorization, right: ids.modifyRight, method: action, caller: caller) else {
            return .failure(Self.notAuthorized)
        }
        guard SettingsStore.historyRetentionHoursRange.contains(hours) else {
            return .failure(XPCError(code: .invalidInput, message: "History retention must be 1 to 72 hours."))
        }
        return mutations.withLock { _ in
            let old = settings.historyRetentionHours
            let detail = Data(#"{"after":\#(hours),"before":\#(old)}"#.utf8)
            if let error = changeSetting(
                action, "history_retention", actor, detail: detail,
                store: { try settings.setHistoryRetentionHours(hours) },
                undo: { try settings.setHistoryRetentionHours(old) })
            {
                return .failure(error)
            }
            retentionChanged(hours)
            return .ok(Empty())
        }
    }

    /// The user's mute entries, without the built-in list.
    public var muteEntries: [MuteEntry] { settings.muteEntries }

    /// `edit` is a `MuteListEdit`. The new list is the old one without `remove`, then each `add` not already in it.
    /// Replies with the stored entries; an edit that changes nothing is not recorded.
    public func editMuteList(_ edit: Data, authorization: Data, caller: AuditActor) -> XPCResponse<[MuteEntry]> {
        let action = "editMuteList"
        guard let actor = authorize(authorization, right: ids.modifyRight, method: action, caller: caller) else {
            return .failure(Self.notAuthorized)
        }
        guard edit.count <= Self.maxMuteEditBytes else {
            return .failure(XPCError(code: .invalidInput, message: "The edit is larger than 64 KiB."))
        }
        let change: MuteListEdit
        do throws(XPCError) {
            change = try XPCCodec.decode(MuteListEdit.self, from: edit)
        } catch {
            return .failure(error)
        }
        guard (change.add + change.remove).allSatisfy(\.isValid) else {
            return .failure(XPCError(code: .invalidInput, message: "A mute entry is not valid."))
        }
        return mutations.withLock { _ in
            let old = settings.muteEntries
            var entries = old.filter { !change.remove.contains($0) }
            for entry in change.add where !entries.contains(entry) { entries.append(entry) }
            let added = entries.filter { !old.contains($0) }
            let removed = old.filter { !entries.contains($0) }
            guard !added.isEmpty || !removed.isEmpty else { return .ok(old) }
            guard entries.count <= SettingsStore.maxMuteEntries else {
                let message = "The mute list can have at most \(SettingsStore.maxMuteEntries) entries."
                return .failure(XPCError(code: .invalidInput, message: message))
            }
            let detail: Data
            do {
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.sortedKeys]
                detail = try encoder.encode(["added": added, "removed": removed])
            } catch {
                return .failure(storageFailed("record the change", error))
            }
            if let error = changeSetting(
                action, "mute_list", actor, detail: detail, store: { try settings.setMuteEntries(entries) },
                undo: { try settings.setMuteEntries(old) })
            {
                return .failure(error)
            }
            muteChanged(entries)
            return .ok(entries)
        }
    }

    /// True while an uninstall is armed: the daemon deletes its state directory when it next stops.
    public var pendingUninstall: Bool { pending.withLock { $0 != nil } }

    /// Records the uninstall and arms the deletion for `owner`'s connection; deletes nothing. A later uninstall
    /// replaces the owner.
    public func uninstall(caller: AuditActor, owner: AskRelay.Subscriber, authorization: Data) -> XPCResponse<Empty> {
        let action = "uninstall"
        guard let actor = authorize(authorization, right: ids.modifyRight, method: action, caller: caller) else {
            return .failure(Self.notAuthorized)
        }
        return mutations.withLock { _ in
            do {
                try audit.append(
                    AuditDraft(
                        actor: actor, action: action, target: nil, revBefore: nil, revAfter: nil, result: .ok,
                        detail: Data("{}".utf8)),
                    at: now())
            } catch {
                return .failure(storageFailed("record the change", error))
            }
            pending.withLock { $0 = (owner, caller) }
            return .ok(Empty())
        }
    }

    /// Disarms an uninstall armed by `owner` and records it under the uninstall's caller; for anyone else does nothing.
    /// Needs no authorization: it only restores the safe state.
    public func cancelUninstall(owner: AskRelay.Subscriber) {
        mutations.withLock { _ in
            let cancelled: AuditActor? = pending.withLock { armed in
                guard let current = armed, current.owner == owner else { return nil }
                armed = nil
                return current.actor
            }
            guard let actor = cancelled else { return }
            do {
                try audit.append(
                    AuditDraft(
                        actor: actor, action: "uninstallCancelled", target: nil, revBefore: nil, revAfter: nil,
                        result: .ok, detail: Data("{}".utf8)),
                    at: now())
            } catch {
                daemonLog.error("could not record a cancelled uninstall")
                daemonLog.debug("uninstall cancel entry failure: \(String(describing: error), privacy: .private)")
            }
        }
    }

    public func viewer(caller: AuditActor, allUsers: Bool, authorization: Data) -> Result<Viewer, XPCError> {
        guard let uid = caller.uid else { return .failure(Self.notAuthorized) }
        guard allUsers else { return .success(.user(uid)) }
        guard authorize(authorization, right: ids.readAllRight, method: "readAllActivity", caller: caller) != nil else {
            return .failure(Self.notAuthorized)
        }
        return .success(.admin)
    }

    /// Stateless: an all-users call needs `readAllRight` every time.
    public func auditEntries(caller: AuditActor, allUsers: Bool, authorization: Data) -> XPCResponse<[AuditEntry]> {
        let scope: Viewer
        switch viewer(caller: caller, allUsers: allUsers, authorization: authorization) {
        case .failure(let error): return .failure(error)
        case .success(let viewer): scope = viewer
        }
        do {
            return .ok(try audit.entries(viewer: scope))
        } catch {
            daemonLog.error("could not read the audit log")
            daemonLog.debug("audit read failure: \(String(describing: error), privacy: .private)")
            return .failure(XPCError(code: .unavailable, message: "The change log is not available."))
        }
    }

    // MARK: Authorization

    /// The caller with the authenticating admin's name, or nil when denied. A denial with non-empty authorization
    /// data is recorded, throttled; empty data is the app probing for a grant it may already hold.
    private func authorize(_ authorization: Data, right: String, method: String, caller: AuditActor) -> AuditActor? {
        if let grant = auth.authorize(externalForm: authorization, right: right) {
            var actor = caller
            actor.authenticatedAs = grant.authenticatedAs
            return actor
        }
        guard !authorization.isEmpty else { return nil }
        let instant = clock()
        let key = "\(caller.uid.map(String.init) ?? "-") \(method)"
        let record = lastDenied.withLock { last in
            if let previous = last[key], instant < previous.advanced(by: .seconds(60)) { return false }
            last[key] = instant
            return true
        }
        guard record else { return nil }
        var actor = caller
        actor.authenticatedAs = nil
        do {
            try audit.append(
                AuditDraft(
                    actor: actor, action: method, target: nil, revBefore: nil, revAfter: nil, result: .denied,
                    detail: Data("{}".utf8)),
                at: now())
        } catch {
            daemonLog.error("could not record a denied authorization")
            daemonLog.debug("denied entry failure: \(String(describing: error), privacy: .private)")
        }
        return nil
    }

    // MARK: Mutations (inside `mutations`)

    /// Stores a setting and records it; undoes the store when the entry cannot be written.
    private func changeSetting(
        _ action: String, _ target: String, _ actor: AuditActor, detail: Data, store: () throws -> Void,
        undo: () throws -> Void
    ) -> XPCError? {
        do {
            try store()
        } catch {
            return failed(action, target, actor, "store the setting", error)
        }
        do {
            try audit.append(
                AuditDraft(
                    actor: actor, action: action, target: target, revBefore: nil, revAfter: nil, result: .ok,
                    detail: detail),
                at: now())
        } catch {
            do {
                try undo()
            } catch {
                daemonLog.fault("could not undo a setting change whose audit entry failed")
                daemonLog.debug("setting undo failure: \(String(describing: error), privacy: .private)")
            }
            return storageFailed("record the change", error)
        }
        return nil
    }

    /// Runs `body` inside `mutations` with the stored policies, or fails with a `failed` entry when they can't be read.
    private func withPolicies<T: Codable & Sendable>(
        _ action: String, _ id: UUID, _ actor: AuditActor, _ body: ([Policy]) -> XPCResponse<T>
    ) -> XPCResponse<T> {
        mutations.withLock { _ in
            let policies: [Policy]
            do {
                policies = try store.all()
            } catch {
                return .failure(failed(action, id.uuidString, actor, "read the policies", error))
            }
            return body(policies)
        }
    }

    /// Writes `new` (or deletes `old` when `new` is nil), records it, then publishes `current` with the change applied.
    private func commit(_ action: String, old: Policy?, new: Policy?, current: [Policy], actor: AuditActor) -> XPCError? {
        guard let id = (new ?? old)?.id else { return nil }
        let summary = PolicyChange.summary(old: old, new: new)
        let detail: Data
        do {
            detail = try summary.encoded()
        } catch {
            return storageFailed("record the change", error)
        }
        do {
            if let new { try store.put(new) } else { try store.delete(id: id) }
        } catch PolicyEncodeError.tooLarge {
            return XPCError(code: .invalidInput, message: "The policy is too large to store.")
        } catch {
            let operation = new == nil ? "delete the policy" : "store the policy"
            return failed(
                action, id.uuidString, actor, operation, error, revBefore: old?.revision, revAfter: new?.revision)
        }
        do {
            try audit.append(
                AuditDraft(
                    actor: actor, action: action, target: id.uuidString, revBefore: old?.revision,
                    revAfter: new?.revision, result: .ok, detail: detail),
                at: now())
        } catch {
            undo(id: id, old: old)
            return storageFailed("record the change", error)
        }
        var policies = current.filter { $0.id != id }
        if let new { policies.append(new) }
        publish(snapshots.next(policies: PolicyStore.sorted(policies)))
        let rules = summary.addedRules + summary.removedRules
        if !rules.isEmpty { rulesChanged(id, rules) }
        return nil
    }

    /// Puts the previous policy back, or deletes the one that did not exist before.
    private func undo(id: UUID, old: Policy?) {
        do {
            if let old { try store.put(old) } else { try store.delete(id: id) }
        } catch {
            daemonLog.fault("could not undo a policy change whose audit entry failed; it is stored without an entry")
            daemonLog.debug("undo failure: \(String(describing: error), privacy: .private)")
        }
    }

    /// Records a `failed` entry (best effort) and returns the `storageFailed` reply.
    private func failed(
        _ action: String, _ target: String, _ actor: AuditActor, _ operation: String, _ error: any Error,
        revBefore: Int? = nil, revAfter: Int? = nil
    ) -> XPCError {
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            try audit.append(
                AuditDraft(
                    actor: actor, action: action, target: target, revBefore: revBefore, revAfter: revAfter,
                    result: .failed, detail: encoder.encode(["operation": operation])),
                at: now())
        } catch {
            daemonLog.error("could not record a failed change")
            daemonLog.debug("failed entry failure: \(String(describing: error), privacy: .private)")
        }
        return storageFailed(operation, error)
    }

    // MARK: Edits

    private static func action(_ edit: PolicyEdit) -> String {
        switch edit {
        case .setEnabled(_, let enabled): enabled ? "enable" : "disable"
        case .setRuleAudit(_, _, let audit): audit ? "audit" : "enforce"
        case .deleteRule, .addNetworkRule, .addFileRule: "edit"
        case .createPolicy: "create"
        }
    }

    private static func apply(_ edit: PolicyEdit, to old: Policy?) throws(XPCError) -> Policy {
        if case .createPolicy(var policy) = edit {
            guard old == nil else { throw XPCError(code: .invalidInput, message: "A policy with this id already exists.") }
            policy.revision = max(policy.revision, 1)
            return policy
        }
        guard var policy = old else { throw XPCError(code: .invalidInput, message: "No policy has this id.") }
        policy.revision = bumped(policy.revision)
        switch edit {
        case .setEnabled(_, let enabled):
            policy.enabled = enabled
        case .setRuleAudit(_, let rule, let audit):
            guard let index = policy.networkRules.firstIndex(where: { $0.id == rule }) else { throw noRule }
            policy.networkRules[index].audit = audit
        case .deleteRule(_, let rule):
            let count = policy.fileRules.count + policy.networkRules.count
            policy.fileRules.removeAll { $0.id == rule }
            policy.networkRules.removeAll { $0.id == rule }
            guard policy.fileRules.count + policy.networkRules.count < count else { throw noRule }
        case .addNetworkRule(_, let rule):
            policy.networkRules.append(rule)
        case .addFileRule(_, let rule):
            policy.fileRules.append(rule)
        case .createPolicy:
            break
        }
        return policy
    }

    /// The policy as the store will read it back, or `invalidInput` when it would not pass an import.
    private static func validated(_ policy: Policy) throws(XPCError) -> Policy {
        do {
            return try PolicyCodec.decode(PolicyCodec.encode(policy))
        } catch let error as PolicyDecodeError {
            throw XPCError(code: .invalidInput, message: error.message)
        } catch PolicyEncodeError.tooLarge {
            throw XPCError(code: .invalidInput, message: "The policy is too large to store.")
        } catch {
            throw XPCError(code: .invalidInput, message: "The policy cannot be encoded.")
        }
    }

    private static func bumped(_ revision: Int) -> Int {
        revision == .max ? .max : revision + 1
    }

    private func storageFailed(_ action: String, _ error: any Error) -> XPCError {
        daemonLog.error("could not \(action, privacy: .public)")
        daemonLog.debug("storage failure: \(String(describing: error), privacy: .private)")
        return XPCError(code: .storageFailed, message: "Could not \(action).")
    }

    private static let maxMuteEditBytes = 64 * 1_024
    private static let notAuthorized = XPCError(code: .notAuthorized, message: "Not authorized.")
    private static let noRule = XPCError(code: .invalidInput, message: "The policy has no rule with this id.")
}
