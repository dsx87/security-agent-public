import Foundation
import AgentIPC
import DaemonCore
import Testing

private let ids = Harness.ids
private let notAuthorized = XPCError.Code.notAuthorized
private let otherForm = Data((100..<132).map { UInt8($0) })

private func code(_ result: Result<Viewer, XPCError>) -> XPCError.Code? {
    if case .failure(let error) = result { error.code } else { nil }
}

/// Like the real daemon check: only the exact form it issued is accepted, anything else (empty data included) is refused.
private final class FormGatedAuthorization: AuthorizationChecking, Sendable {
    let accepted: Data
    init(accepted: Data) { self.accepted = accepted }
    func authorize(externalForm: Data, right: String) -> AuthorizationGrant? {
        externalForm == accepted && right == ids.readAllRight ? AuthorizationGrant(authenticatedAs: nil) : nil
    }
}

private func commands(auth: any AuthorizationChecking, dir: TempDir) throws -> DaemonCommands {
    DaemonCommands(
        store: try PolicyStore(directory: dir.url), snapshots: SnapshotState(), live: LiveState(), auth: auth, ids: ids,
        publish: { _ in }, audit: RecordedAudit(), now: { Date() }, rulesChanged: { _, _ in },
        settings: SettingsStore(directory: dir.url), retentionChanged: { _ in },
        muteChanged: { _ in })
}

// MARK: - Own user

@Test func ownUIDNeedsNoAuthorization() throws {
    let h = try Harness(modify: false, readAll: false)
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    #expect(access.viewer(allUsers: false, authorization: Data(), commands: h.commands) == .success(.user(501)))
    #expect(access.viewer(allUsers: false, authorization: authForm, commands: h.commands) == .success(.user(501)))
    #expect(h.auth.calls.isEmpty)
}

@Test func ownScopeIsTheCallersUIDForRootToo() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var root = ConnectionAccess(caller: caller(0))
    #expect(root.viewer(allUsers: false, authorization: Data(), commands: h.commands) == .success(.user(0)))
    #expect(h.auth.calls.isEmpty)
}

@Test func ownScopeNeverBecomesAdminEvenWithAGrantElsewhere() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var other = ConnectionAccess(caller: caller(502))
    _ = other.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    var access = ConnectionAccess(caller: caller(501))
    #expect(access.viewer(allUsers: false, authorization: authForm, commands: h.commands) == .success(.user(501)))
}

// MARK: - Grant

@Test func allUsersChecksTheReadAllRightAndReturnsAdmin() throws {
    let h = try Harness(modify: false, readAll: true)
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    #expect(access.viewer(allUsers: true, authorization: authForm, commands: h.commands) == .success(.admin))
    #expect(h.auth.calls == [FakeAuthorization.Call(externalForm: authForm, right: ids.readAllRight)])
}

@Test func allUsersChecksOnceThenReusesGrant() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    #expect(access.viewer(allUsers: true, authorization: authForm, commands: h.commands) == .success(.admin))
    #expect(access.viewer(allUsers: true, authorization: Data(), commands: h.commands) == .success(.admin))
    #expect(h.auth.calls.count == 1)
    for _ in 0..<5 { #expect(access.viewer(allUsers: true, authorization: Data(), commands: h.commands) == .success(.admin)) }
    #expect(h.auth.calls.count == 1)
}

@Test func heldGrantIgnoresAuthorizationData() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    _ = access.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    h.auth.clearCalls()
    for form in [otherForm, Data(), Data(repeating: 0xFF, count: 5_000), authForm] {
        #expect(access.viewer(allUsers: true, authorization: form, commands: h.commands) == .success(.admin))
    }
    #expect(h.auth.calls.isEmpty)
}

@Test func heldGrantSurvivesTheCheckerRefusingLater() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    _ = access.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    h.auth.setGranted([])
    #expect(access.viewer(allUsers: true, authorization: otherForm, commands: h.commands) == .success(.admin))
    #expect(h.auth.calls.count == 1)
}

@Test func grantBelongsToOneConnection() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var first = ConnectionAccess(caller: caller(501))
    _ = first.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    h.auth.setGranted([])
    var second = ConnectionAccess(caller: caller(501))
    #expect(code(second.viewer(allUsers: true, authorization: Data(), commands: h.commands)) == notAuthorized)
    #expect(h.auth.calls.count == 2)
}

@Test func copyingAConnectionAccessDoesNotShareLaterGrants() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    let before = access
    _ = access.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    h.auth.setGranted([])
    var copy = before
    #expect(code(copy.viewer(allUsers: true, authorization: Data(), commands: h.commands)) == notAuthorized)
}

@Test func theGrantIsForTheCallerWhoAuthorizedItsUIDIsKept() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(777))
    _ = access.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    #expect(access.viewer(allUsers: false, authorization: Data(), commands: h.commands) == .success(.user(777)))
}

// MARK: - Denial

@Test func deniedAllUsersIsNotRemembered() throws {
    let h = try Harness(modify: false, readAll: false)
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    #expect(code(access.viewer(allUsers: true, authorization: authForm, commands: h.commands)) == notAuthorized)
    #expect(code(access.viewer(allUsers: true, authorization: Data(), commands: h.commands)) == notAuthorized)
    #expect(h.auth.calls.count == 2)
    h.auth.setGranted([ids.readAllRight])
    #expect(access.viewer(allUsers: true, authorization: authForm, commands: h.commands) == .success(.admin))
    #expect(h.auth.calls.count == 3)
}

@Test func denialWithoutAnyAuthorizationDataIsNotAuthorized() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let cmds = try commands(auth: FormGatedAuthorization(accepted: authForm), dir: dir)
    var access = ConnectionAccess(caller: caller(501))
    #expect(code(access.viewer(allUsers: true, authorization: Data(), commands: cmds)) == notAuthorized)
    #expect(code(access.viewer(allUsers: true, authorization: Data(), commands: cmds)) == notAuthorized)
}

@Test func deniedCallAfterAGrantedOneStillKeepsTheGrant() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    _ = access.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    h.auth.setGranted([])
    #expect(access.viewer(allUsers: true, authorization: Data(), commands: h.commands) == .success(.admin))
    #expect(access.viewer(allUsers: true, authorization: Data(), commands: h.commands) == .success(.admin))
}

@Test func deniedForAModifyOnlyRightIsNotRemembered() throws {
    let h = try Harness(modify: true, readAll: false)
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    #expect(code(access.viewer(allUsers: true, authorization: authForm, commands: h.commands)) == notAuthorized)
    #expect(code(access.viewer(allUsers: true, authorization: Data(), commands: h.commands)) == notAuthorized)
    #expect(h.auth.rightsAsked == [ids.readAllRight, ids.readAllRight])
}

@Test func deniedAllUsersThroughAConnectionIsRecordedOncePerWindow() throws {
    let h = try Harness(modify: false, readAll: false)
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: AuditActor(uid: 501, name: "alice", authenticatedAs: "mallory"))
    for _ in 0..<3 {
        #expect(code(access.viewer(allUsers: true, authorization: authForm, commands: h.commands)) == notAuthorized)
    }
    let entries = h.audit.entries
    #expect(entries.count == 1)
    #expect(entries.first?.draft.result == .denied)
    #expect(entries.first?.draft.action == "readAllActivity")
    #expect(entries.first?.draft.target == nil)
    #expect(entries.first?.draft.detail == Data("{}".utf8))
    #expect(entries.first?.draft.actor == AuditActor(uid: 501, name: "alice", authenticatedAs: nil))

    h.clock.advance(by: 60)
    #expect(code(access.viewer(allUsers: true, authorization: authForm, commands: h.commands)) == notAuthorized)
    #expect(h.audit.entries.count == 2)
}

@Test func emptyDataProbeThroughAConnectionRecordsNothing() throws {
    let h = try Harness(modify: false, readAll: false)
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    #expect(code(access.viewer(allUsers: true, authorization: Data(), commands: h.commands)) == notAuthorized)
    #expect(h.audit.entries.isEmpty)
    #expect(code(access.viewer(allUsers: true, authorization: authForm, commands: h.commands)) == notAuthorized)
    #expect(h.audit.entries.count == 1)
}

@Test func connectionWithoutACallerUIDIsNeverAuthorizedAndNeverAsksTheChecker() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: AuditActor(uid: nil, name: nil, authenticatedAs: nil))
    #expect(code(access.viewer(allUsers: false, authorization: authForm, commands: h.commands)) == notAuthorized)
    #expect(code(access.viewer(allUsers: true, authorization: authForm, commands: h.commands)) == notAuthorized)
    #expect(h.auth.calls.isEmpty)
    #expect(h.audit.entries.isEmpty)
}

@Test func grantedAllUsersWritesNoAuditEntry() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    #expect(access.viewer(allUsers: true, authorization: authForm, commands: h.commands) == .success(.admin))
    #expect(h.audit.entries.isEmpty)
}

// MARK: - Dropping the grant

@Test func grantIsDroppedWhenScopeReturnsToOwnUser() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    _ = access.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    #expect(access.viewer(allUsers: false, authorization: Data(), commands: h.commands) == .success(.user(501)))
    h.auth.setGranted([])
    #expect(code(access.viewer(allUsers: true, authorization: Data(), commands: h.commands)) == notAuthorized)
}

@Test func afterTheGrantIsDroppedAllUsersAsksTheCheckerAgain() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    _ = access.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    _ = access.viewer(allUsers: false, authorization: Data(), commands: h.commands)
    #expect(access.viewer(allUsers: true, authorization: otherForm, commands: h.commands) == .success(.admin))
    #expect(h.auth.calls == [
        FakeAuthorization.Call(externalForm: authForm, right: ids.readAllRight),
        FakeAuthorization.Call(externalForm: otherForm, right: ids.readAllRight),
    ])
}

@Test func droppedGrantIsRefusedWithEmptyDataByARealisticChecker() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let cmds = try commands(auth: FormGatedAuthorization(accepted: authForm), dir: dir)
    var access = ConnectionAccess(caller: caller(501))
    #expect(access.viewer(allUsers: true, authorization: authForm, commands: cmds) == .success(.admin))
    #expect(access.viewer(allUsers: true, authorization: Data(), commands: cmds) == .success(.admin))
    #expect(access.viewer(allUsers: false, authorization: Data(), commands: cmds) == .success(.user(501)))
    #expect(code(access.viewer(allUsers: true, authorization: Data(), commands: cmds)) == notAuthorized)
    #expect(access.viewer(allUsers: true, authorization: authForm, commands: cmds) == .success(.admin))
}

@Test func ownScopeCallDropsTheGrantEvenWhenItCarriesAuthorizationData() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    _ = access.viewer(allUsers: true, authorization: authForm, commands: h.commands)
    _ = access.viewer(allUsers: false, authorization: authForm, commands: h.commands)
    h.auth.setGranted([])
    #expect(code(access.viewer(allUsers: true, authorization: Data(), commands: h.commands)) == notAuthorized)
}

@Test func grantCanBeEarnedAgainAfterBeingDropped() throws {
    let h = try Harness()
    defer { h.dir.remove() }
    var access = ConnectionAccess(caller: caller(501))
    for _ in 0..<3 {
        #expect(access.viewer(allUsers: true, authorization: authForm, commands: h.commands) == .success(.admin))
        #expect(access.viewer(allUsers: true, authorization: Data(), commands: h.commands) == .success(.admin))
        #expect(access.viewer(allUsers: false, authorization: Data(), commands: h.commands) == .success(.user(501)))
    }
    #expect(h.auth.calls.count == 3)
}

// MARK: - Sequences against a model

@Test func randomCallsMatchAGrantModel() throws {
    let seed: UInt64 = 0x6A17_0001
    for run in 0..<60 {
        let h = try Harness()
        defer { h.dir.remove() }
        var rng = SeededGenerator(seed: seed &+ UInt64(run))
        var access = ConnectionAccess(caller: caller(501))
        var held = false
        var checkerGrants = true
        var expectedChecks = 0
        var trace: [String] = []
        for step in 0..<80 {
            let context = "seed \(seed &+ UInt64(run)) step \(step) trace \(trace.suffix(8))"
            switch rng.int(0..<5) {
            case 0:
                checkerGrants.toggle()
                trace.append("checker \(checkerGrants)")
                h.auth.setGranted(checkerGrants ? [ids.readAllRight] : [])
            case 1:
                trace.append("own")
                held = false
                #expect(
                    access.viewer(allUsers: false, authorization: rng.pick([Data(), authForm]), commands: h.commands)
                        == .success(.user(501)),
                    "\(context)")
            default:
                let form = rng.pick([Data(), authForm, otherForm])
                trace.append("all \(form.count)")
                let result = access.viewer(allUsers: true, authorization: form, commands: h.commands)
                if held {
                    #expect(result == .success(.admin), "\(context)")
                } else {
                    expectedChecks += 1
                    if checkerGrants {
                        held = true
                        #expect(result == .success(.admin), "\(context)")
                    } else {
                        #expect(code(result) == notAuthorized, "\(context)")
                    }
                }
            }
            #expect(h.auth.calls.count == expectedChecks, "\(context)")
        }
    }
}
