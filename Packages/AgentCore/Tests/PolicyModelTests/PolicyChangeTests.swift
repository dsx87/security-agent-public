import Foundation
import PolicyModel
import Testing

// MARK: - Builders

private let policyID = UUID(uuidString: "0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f")!
private let appTarget = Target(match: [.signed(signingID: "com.example.app", teamID: "ABCDE12345")])

/// `FileRule` has no memberwise init, so file rules come from JSON.
private func fileRule(_ id: String, audit: Bool = true, paths: [String] = ["~/Documents/**"]) throws -> FileRule {
    let json = PolicyJSON.fileRule(id: id, paths: paths, audit: audit)
    return try JSONDecoder().decode(FileRule.self, from: Data(json.utf8))
}

private func netRule(
    _ id: String, audit: Bool = false, hosts: [String] = ["example.com"], action: NetworkAction = .block
) -> NetworkRule {
    NetworkRule(id: id, dest: Destination(hosts: hosts), action: action, audit: audit)
}

private func policy(
    name: String = "P", enabled: Bool = true, target: Target = appTarget,
    file: [FileRule] = [], network: [NetworkRule] = []
) -> Policy {
    Policy(id: policyID, name: name, enabled: enabled, target: target, fileRules: file, networkRules: network)
}

// MARK: - Create and delete

@Test func newPolicyListsAllRulesAdded() throws {
    let p = policy(name: "New", file: [try fileRule("f2"), try fileRule("f1")], network: [netRule("n1"), netRule("a0")])
    let s = PolicyChange.summary(old: nil, new: p)
    #expect(s == PolicyChangeSummary(addedRules: ["a0", "f1", "f2", "n1"], enabled: true, name: "New"))
}

@Test func deletedPolicyListsAllRulesRemoved() throws {
    let p = policy(name: "Gone", enabled: false, file: [try fileRule("f1")], network: [netRule("n1", audit: true)])
    let s = PolicyChange.summary(old: p, new: nil)
    #expect(s == PolicyChangeSummary(removedRules: ["f1", "n1"], enabled: nil, name: "Gone"))
}

@Test func createReportsEnabledValueWhetherTrueOrFalse() {
    #expect(PolicyChange.summary(old: nil, new: policy(enabled: true)).enabled == true)
    #expect(PolicyChange.summary(old: nil, new: policy(enabled: false)).enabled == false)
}

@Test func deleteReportsNoEnabledValueEvenWhenEnabled() {
    #expect(PolicyChange.summary(old: policy(enabled: true), new: nil).enabled == nil)
    #expect(PolicyChange.summary(old: policy(enabled: false), new: nil).enabled == nil)
}

@Test func createAndDeleteNeverReportTargetChanged() {
    #expect(!PolicyChange.summary(old: nil, new: policy()).targetChanged)
    #expect(!PolicyChange.summary(old: policy(), new: nil).targetChanged)
}

@Test func createAndDeleteNeverReportAuditFlipsOrChanges() throws {
    let p = policy(file: [try fileRule("f1")], network: [netRule("n1", audit: true)])
    for s in [PolicyChange.summary(old: nil, new: p), PolicyChange.summary(old: p, new: nil)] {
        #expect(s.changedRules.isEmpty)
        #expect(s.auditToEnforce.isEmpty)
        #expect(s.enforceToAudit.isEmpty)
    }
}

@Test func createOfPolicyWithoutRulesHasNoRuleLists() {
    let s = PolicyChange.summary(old: nil, new: policy(name: "Empty"))
    #expect(s.addedRules.isEmpty && s.removedRules.isEmpty && s.changedRules.isEmpty)
}

// MARK: - Edits

@Test func ruleEditedIsChanged() {
    let old = policy(network: [netRule("n1", hosts: ["a.com"]), netRule("n2")])
    let new = policy(network: [netRule("n1", hosts: ["b.com"]), netRule("n2")])
    let s = PolicyChange.summary(old: old, new: new)
    #expect(s == PolicyChangeSummary(changedRules: ["n1"], name: "P"))
}

@Test func fileRuleEditedIsChanged() throws {
    let old = policy(file: [try fileRule("f1", paths: ["~/a/**"])])
    let new = policy(file: [try fileRule("f1", paths: ["~/b/**"])])
    #expect(PolicyChange.summary(old: old, new: new) == PolicyChangeSummary(changedRules: ["f1"], name: "P"))
}

@Test func everyNetworkRuleFieldOtherThanAuditCountsAsChange() {
    let base = netRule("n1")
    var variants: [NetworkRule] = []
    var v = base; v.dest.cidrs = ["10.0.0.0/8"]; variants.append(v)
    v = base; v.dest.ports = [443]; variants.append(v)
    v = base; v.dest.transport = .tcp; variants.append(v)
    v = base; v.except = DestinationException(hosts: ["x.example.com"]); variants.append(v)
    v = base; v.direction = .inbound; variants.append(v)
    v = base; v.action = .ask; variants.append(v)
    v = base; v.ask = AskSettings(timeoutSeconds: 10, defaultAnswer: .allow); variants.append(v)
    for (i, variant) in variants.enumerated() {
        let s = PolicyChange.summary(old: policy(network: [base]), new: policy(network: [variant]))
        #expect(s.changedRules == ["n1"], "variant \(i)")
    }
}

@Test func identicalRuleIsNotChanged() throws {
    let p = policy(file: [try fileRule("f1")], network: [netRule("n1")])
    let s = PolicyChange.summary(old: p, new: p)
    #expect(s.changedRules.isEmpty)
}

@Test func auditToEnforceAndBack() {
    let enforcing = policy(network: [netRule("n1", audit: false)])
    let auditing = policy(network: [netRule("n1", audit: true)])

    let toEnforce = PolicyChange.summary(old: auditing, new: enforcing)
    #expect(toEnforce == PolicyChangeSummary(auditToEnforce: ["n1"], name: "P"))

    let toAudit = PolicyChange.summary(old: enforcing, new: auditing)
    #expect(toAudit == PolicyChangeSummary(enforceToAudit: ["n1"], name: "P"))
}

@Test func fileRuleAuditFlipIsReportedLikeNetworkRule() throws {
    let on = policy(file: [try fileRule("f1", audit: true)])
    let off = policy(file: [try fileRule("f1", audit: false)])
    #expect(PolicyChange.summary(old: on, new: off) == PolicyChangeSummary(auditToEnforce: ["f1"], name: "P"))
    #expect(PolicyChange.summary(old: off, new: on) == PolicyChangeSummary(enforceToAudit: ["f1"], name: "P"))
}

@Test func auditFlipTogetherWithOtherEditIsInBothChangedAndFlipLists() {
    let old = policy(network: [netRule("n1", audit: true, hosts: ["a.com"])])
    let new = policy(network: [netRule("n1", audit: false, hosts: ["b.com"])])
    let s = PolicyChange.summary(old: old, new: new)
    #expect(s.changedRules == ["n1"])
    #expect(s.auditToEnforce == ["n1"])
    #expect(s.enforceToAudit.isEmpty)
}

@Test func unchangedAuditFlagIsNeverReportedAsFlip() {
    for audit in [true, false] {
        let p = policy(network: [netRule("n1", audit: audit)])
        let s = PolicyChange.summary(old: p, new: p)
        #expect(s.auditToEnforce.isEmpty && s.enforceToAudit.isEmpty, "audit=\(audit)")
    }
}

@Test func addedAndRemovedRulesDoNotCountAsAuditFlipsOrChanges() {
    let old = policy(network: [netRule("old", audit: true)])
    let new = policy(network: [netRule("new", audit: false)])
    let s = PolicyChange.summary(old: old, new: new)
    #expect(s == PolicyChangeSummary(addedRules: ["new"], removedRules: ["old"], name: "P"))
}

@Test func allRuleListsAreSortedByID() throws {
    let old = policy(
        file: [try fileRule("f9"), try fileRule("f3")],
        network: [netRule("n8", audit: true), netRule("n2", audit: true), netRule("zr"), netRule("ar")])
    let new = policy(
        file: [try fileRule("f5"), try fileRule("f1")],
        network: [netRule("n8", audit: false), netRule("n2", audit: false), netRule("zc"), netRule("ac")])
    let s = PolicyChange.summary(old: old, new: new)
    #expect(s.addedRules == ["ac", "f1", "f5", "zc"])
    #expect(s.removedRules == ["ar", "f3", "f9", "zr"])
    #expect(s.auditToEnforce == ["n2", "n8"])

    let reversed = PolicyChange.summary(old: new, new: old)
    #expect(reversed.enforceToAudit == ["n2", "n8"])

    let changedOld = policy(network: [netRule("c", hosts: ["a"]), netRule("a", hosts: ["a"]), netRule("b", hosts: ["a"])])
    let changedNew = policy(network: [netRule("c", hosts: ["z"]), netRule("a", hosts: ["z"]), netRule("b", hosts: ["z"])])
    #expect(PolicyChange.summary(old: changedOld, new: changedNew).changedRules == ["a", "b", "c"])
}

@Test func ruleOrderWithinPolicyAloneIsNotAChange() {
    let old = policy(network: [netRule("n1"), netRule("n2", hosts: ["b.com"])])
    let new = policy(network: [netRule("n2", hosts: ["b.com"]), netRule("n1")])
    #expect(PolicyChange.summary(old: old, new: new) == PolicyChangeSummary(name: "P"))
}

@Test func ruleIdentityIsIDAcrossFileAndNetworkRules() throws {
    let old = policy(file: [try fileRule("x")])
    let moved = policy(network: [netRule("x")])
    let s = PolicyChange.summary(old: old, new: moved)
    #expect(s.addedRules.isEmpty && s.removedRules.isEmpty, "same id must not be added/removed: \(s)")
    #expect(s.changedRules == ["x"])
}

// MARK: - enabled

@Test func enableDisable() {
    let on = policy(enabled: true)
    let off = policy(enabled: false)
    #expect(PolicyChange.summary(old: on, new: off).enabled == false)
    #expect(PolicyChange.summary(old: off, new: on).enabled == true)
}

@Test func editWithUnchangedEnabledReportsNil() {
    #expect(PolicyChange.summary(old: policy(enabled: true), new: policy(enabled: true)).enabled == nil)
    #expect(PolicyChange.summary(old: policy(enabled: false), new: policy(enabled: false)).enabled == nil)
}

// MARK: - target

@Test func targetChange() {
    let other = Target(match: [.platform(signingID: "com.apple.curl")])
    let s = PolicyChange.summary(old: policy(), new: policy(target: other))
    #expect(s == PolicyChangeSummary(targetChanged: true, name: "P"))
}

@Test func targetChangeDetectsAnyMatchDifference() {
    let a = Target(match: [.signed(signingID: "a", teamID: "T")])
    let variants = [
        Target(match: [.signed(signingID: "a", teamID: "U")]),
        Target(match: [.signed(signingID: "b", teamID: "T")]),
        Target(match: [a.match[0], .path("/x", cdhash: nil)]),
        Target(match: []),
    ]
    for (i, variant) in variants.enumerated() {
        #expect(PolicyChange.summary(old: policy(target: a), new: policy(target: variant)).targetChanged, "variant \(i)")
    }
    let pathA = Target(match: [.path("/x", cdhash: nil)])
    let pathB = Target(match: [.path("/x", cdhash: "0123456789abcdef0123456789abcdef01234567")])
    #expect(PolicyChange.summary(old: policy(target: pathA), new: policy(target: pathB)).targetChanged)
}

@Test func equalTargetIsNotChanged() {
    #expect(!PolicyChange.summary(old: policy(), new: policy()).targetChanged)
}

// MARK: - name

@Test func nameIsNewNameOnEditAndCreate() {
    #expect(PolicyChange.summary(old: policy(name: "Old"), new: policy(name: "New")).name == "New")
    #expect(PolicyChange.summary(old: nil, new: policy(name: "Fresh")).name == "Fresh")
}

@Test func nameIsOldNameOnDelete() {
    #expect(PolicyChange.summary(old: policy(name: "Doomed"), new: nil).name == "Doomed")
}

@Test func nameChangeAloneIsNotReportedAsAnyOtherChange() {
    let s = PolicyChange.summary(old: policy(name: "Old"), new: policy(name: "New"))
    #expect(s == PolicyChangeSummary(name: "New"))
}

// MARK: - No change

@Test func noChangeIsEmpty() throws {
    let p = policy(
        name: "Same", file: [try fileRule("f1")],
        network: [netRule("n1", audit: true), netRule("n2", hosts: ["*"], action: .block)])
    let s = PolicyChange.summary(old: p, new: p)
    #expect(s == PolicyChangeSummary(name: "Same"))
    #expect(s.enabled == nil)
}

@Test func revisionAloneIsNotASummaryChange() {
    var bumped = policy()
    bumped.revision = 9
    #expect(PolicyChange.summary(old: policy(), new: bumped) == PolicyChangeSummary(name: "P"))
}

// MARK: - Sequence test against a tiny model

/// Random rule sets run through `summary`, compared with a model that works on plain tuples
/// (id -> (audit, payload)) instead of rule values.
@Test func randomRuleSetsMatchTheModel() {
    let seed: UInt64 = 0xA0D1_7C4A_9202_6000
    var rng = SeededGenerator(seed: seed)
    let ids = ["a", "b", "c", "d", "e", "f"]

    func randomSet(_ rng: inout SeededGenerator) -> [String: (audit: Bool, host: String)] {
        var set: [String: (audit: Bool, host: String)] = [:]
        for id in ids where Bool.random(using: &rng) {
            set[id] = (Bool.random(using: &rng), ["h1.com", "h2.com"].randomElement(using: &rng)!)
        }
        return set
    }
    func build(_ set: [String: (audit: Bool, host: String)]) -> Policy {
        // Insertion order is randomised through the dictionary's own order; the summary must not care.
        policy(network: set.map { netRule($0.key, audit: $0.value.audit, hosts: [$0.value.host]) })
    }

    for iteration in 0..<300 {
        let before = randomSet(&rng)
        let after = randomSet(&rng)
        let label = "seed=\(seed) iteration=\(iteration) before=\(before) after=\(after)"

        var expected = PolicyChangeSummary(name: "P")
        for id in ids {
            switch (before[id], after[id]) {
            case (nil, _?): expected.addedRules.append(id)
            case (_?, nil): expected.removedRules.append(id)
            case let (was?, now?):
                if was.host != now.host { expected.changedRules.append(id) }
                if was.audit && !now.audit { expected.auditToEnforce.append(id) }
                if !was.audit && now.audit { expected.enforceToAudit.append(id) }
            case (nil, nil): break
            }
        }
        #expect(PolicyChange.summary(old: build(before), new: build(after)) == expected, "\(label)")
    }
}

// MARK: - Encoding

@Test func summaryEncodesWithSortedKeys() throws {
    let s = PolicyChangeSummary(
        addedRules: ["a"], removedRules: ["r"], changedRules: ["c"], enabled: false,
        auditToEnforce: ["x"], enforceToAudit: ["y"], targetChanged: true, name: "N")
    let text = String(decoding: try s.encoded(), as: UTF8.self)
    #expect(text == #"{"addedRules":["a"],"auditToEnforce":["x"],"changedRules":["c"],"enabled":false,"#
        + #""enforceToAudit":["y"],"name":"N","removedRules":["r"],"targetChanged":true}"#)
}

@Test func summaryEncodingOmitsEnabledWhenNilAndIsCompact() throws {
    let text = String(decoding: try PolicyChangeSummary(name: "N").encoded(), as: UTF8.self)
    #expect(text == #"{"addedRules":[],"auditToEnforce":[],"changedRules":[],"enforceToAudit":[],"#
        + #""name":"N","removedRules":[],"targetChanged":false}"#)
}

@Test func summaryEncodingIsByteStableAcrossCalls() throws {
    let s = PolicyChangeSummary(
        addedRules: ["a", "b", "c"], changedRules: ["d"], enabled: true, enforceToAudit: ["e"], name: "N")
    let first = try s.encoded()
    for _ in 0..<20 { #expect(try s.encoded() == first) }
}

@Test func summaryEncodingWritesSlashesUnescapedAndRoundTrips() throws {
    let s = PolicyChangeSummary(addedRules: ["a/b"], enabled: true, name: #"x/y "q" é"#)
    let data = try s.encoded()
    let text = String(decoding: data, as: UTF8.self)
    #expect(!text.contains(#"\/"#), "slashes are escaped in: \(text)")
    #expect(try JSONDecoder().decode(PolicyChangeSummary.self, from: data) == s)
}

@Test func summaryDefaultsAreEmptyAndNotChanged() {
    let s = PolicyChangeSummary(name: "N")
    #expect(s.addedRules.isEmpty && s.removedRules.isEmpty && s.changedRules.isEmpty)
    #expect(s.auditToEnforce.isEmpty && s.enforceToAudit.isEmpty)
    #expect(s.enabled == nil)
    #expect(!s.targetChanged)
}
