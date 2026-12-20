import Foundation
import AgentIPC
import FlowAggregation
import PolicyEngine
import PolicyModel
import Synchronization
import Testing

// Conforming classes compile only while every method has the contract's name, labels and Data/Bool/String types.

private final class FilterSide: NSObject, FilterServiceProtocol {
    var hello = FilterHello(appliedRevision: 9, pid: 321, lastStopReason: "crash")
    var snapshots: [Data] = []
    var openPrompts: Set<UUID> = []
    var answers: [AskReply] = []

    func register(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse.ok(hello)))
    }

    func applySnapshot(_ data: Data, reply: @escaping @Sendable (Data) -> Void) {
        snapshots.append(data)
        if let error = decodeFailure(PolicySnapshot.self, data) {
            reply(XPCCodec.encode(XPCResponse<Empty>.failure(error)))
        } else {
            reply(XPCCodec.encode(XPCResponse.ok(Empty())))
        }
    }

    func answerAsk(_ data: Data, reply: @escaping @Sendable (Data) -> Void) {
        guard let answer = try? XPCCodec.decode(AskReply.self, from: data), openPrompts.contains(answer.promptID) else {
            reply(XPCCodec.encode(XPCResponse<Empty>.failure(XPCError(code: .invalidInput, message: "The prompt has already closed."))))
            return
        }
        answers.append(answer)
        reply(XPCCodec.encode(XPCResponse.ok(Empty())))
    }
}

private final class DaemonSide: NSObject, FilterEventsProtocol {
    var reports: [Data] = []
    var opened: [Data] = []
    var closed: [String] = []
    var stopReasons: [String] = []
    func report(_ data: Data) { reports.append(data) }
    func askOpened(_ data: Data) { opened.append(data) }
    func askClosed(_ id: String) { closed.append(id) }
    func filterStopping(_ reason: String) { stopReasons.append(reason) }
    func filterStarting() {}
}

private final class HostApp: NSObject, HostAppCallbackProtocol {
    var updates: [Data] = []
    var opened: [Data] = []
    var closed: [String] = []
    var blockedBatches: [Data] = []
    func liveUpdate(_ data: Data) { updates.append(data) }
    func askOpened(_ data: Data) { opened.append(data) }
    func askClosed(_ id: String) { closed.append(id) }
    func blocked(_ data: Data) { blockedBatches.append(data) }
}

private final class Daemon: NSObject, DaemonServiceProtocol {
    var live: [(allUsers: Bool, authorization: Data)] = []
    var unsubscribes = 0
    var prompts: [AskPrompt] = []
    var answers: [AskReply] = []
    var histories: [(range: String, allUsers: Bool, authorization: Data)] = []
    var fileHistories: [(range: String, allUsers: Bool, authorization: Data)] = []

    func status(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse.ok(makeStatus())))
    }
    func listPolicies(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<[Policy]>.ok([])))
    }
    func importPolicy(_ json: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        if authorization.isEmpty {
            reply(XPCCodec.encode(XPCResponse<Policy>.failure(XPCError(code: .notAuthorized, message: "no authorization"))))
        } else if let policy = try? PolicyCodec.decode(json) {
            reply(XPCCodec.encode(XPCResponse.ok(policy)))
        } else {
            reply(XPCCodec.encode(XPCResponse<Policy>.failure(XPCError(code: .invalidInput, message: "bad policy"))))
        }
    }
    func deletePolicy(_ id: String, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<Empty>.ok(Empty())))
    }
    func editPolicy(_ data: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<Policy>.failure(XPCError(code: .invalidInput, message: "bad edit"))))
    }
    func subscribeLive(allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        live.append((allUsers, authorization))
        reply(XPCCodec.encode(XPCResponse.ok(LiveUpdate(rows: [], isFullSnapshot: true))))
    }
    func unsubscribeLive() { unsubscribes += 1 }
    func subscribePrompts(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse.ok(prompts)))
    }
    func answerAsk(_ data: Data, reply: @escaping @Sendable (Data) -> Void) {
        if let answer = try? XPCCodec.decode(AskReply.self, from: data) {
            answers.append(answer)
            reply(XPCCodec.encode(XPCResponse.ok(Empty())))
        } else {
            reply(XPCCodec.encode(XPCResponse<Empty>.failure(XPCError(code: .invalidInput, message: "bad reply"))))
        }
    }
    func history(_ range: String, allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        histories.append((range, allUsers, authorization))
        if HistoryRange(rawValue: range) == nil {
            reply(XPCCodec.encode(XPCResponse<[LiveRow]>.failure(XPCError(code: .invalidInput, message: "bad range"))))
        } else {
            reply(XPCCodec.encode(XPCResponse.ok([LiveRow(key: flowKey("h.example"), stats: flowStats(out: 1))])))
        }
    }
    func fileHistory(_ range: String, allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        fileHistories.append((range, allUsers, authorization))
        if HistoryRange(rawValue: range) == nil {
            reply(XPCCodec.encode(XPCResponse<[FileRow]>.failure(XPCError(code: .invalidInput, message: "bad range"))))
        } else {
            let origin = FlowOrigin(process: processIdentity("cat"), app: nil, launchedBy: processIdentity("claude"))
            let row = FileRow(
                key: FileKey(origin: origin, path: "/h/file", op: .read),
                stats: FileStats(count: 2, wouldBlock: 1, firstSeen: ts(1), lastSeen: ts(2)))
            reply(XPCCodec.encode(XPCResponse<[FileRow]>.ok([row])))
        }
    }
    func ruleHits(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<[RuleHits]>.ok([])))
    }
    func auditEntries(allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<[AuditEntry]>.ok([])))
    }
    func setHistoryRetention(_ hours: Int, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<Empty>.ok(Empty())))
    }
    func editMuteList(_ data: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<[MuteEntry]>.ok([])))
    }
    func uninstall(authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<Empty>.ok(Empty())))
    }
    func cancelUninstall(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<Empty>.ok(Empty())))
    }
}

/// Collects replies that the stubs deliver synchronously.
private final class Reply: Sendable {
    private let values = Mutex<[Data]>([])
    var received: [Data] { values.withLock { $0 } }
    var handler: @Sendable (Data) -> Void { { [self] data in values.withLock { $0.append(data) } } }
}

@Test func filterServiceRegisterRepliesWithAFilterHelloResponse() throws {
    let service: any FilterServiceProtocol = FilterSide()
    let reply = Reply()
    service.register(reply.handler)
    let data = try #require(reply.received.first)
    let hello = try #require(okValue(try unwrap(decoded(XPCResponse<FilterHello>.self, data))))
    expectSame(hello, FilterHello(appliedRevision: 9, pid: 321, lastStopReason: "crash"))
}

@Test func filterServiceApplySnapshotCarriesAPolicySnapshotAndRepliesEmpty() throws {
    let side = FilterSide()
    let service: any FilterServiceProtocol = side
    let snapshot = PolicySnapshot(revision: 3, policies: [try makePolicy()])
    let reply = Reply()
    service.applySnapshot(XPCCodec.encode(snapshot), reply: reply.handler)
    #expect(try #require(decoded(PolicySnapshot.self, try unwrap(side.snapshots.first))) == snapshot)
    let response = try #require(decoded(XPCResponse<Empty>.self, try unwrap(reply.received.first)))
    #expect(okValue(response) != nil)
}

@Test func filterServiceApplySnapshotCanReplyWithAFailure() throws {
    let service: any FilterServiceProtocol = FilterSide()
    let reply = Reply()
    service.applySnapshot(Data("garbage".utf8), reply: reply.handler)
    let response = try #require(decoded(XPCResponse<Empty>.self, try unwrap(reply.received.first)))
    #expect(failureValue(response)?.code == .invalidInput)
}

@Test func filterEventsCarryAFilterReportAndAStopReason() throws {
    let side = DaemonSide()
    let events: any FilterEventsProtocol = side
    let report = filterReport(
        deltas: [FlowDelta(key: flowKey("a"), stats: flowStats(out: 1))], decisions: [decisionEvent()],
        audits: [AuditCount(rule: ruleRef(), count: 2)])
    events.report(XPCCodec.encode(report))
    events.filterStopping("system sleep")
    events.filterStopping("")
    #expect(try #require(decoded(FilterReport.self, try unwrap(side.reports.first))) == report)
    #expect(side.stopReasons == ["system sleep", ""])
}

@Test func filterEventsCarryAskPromptsAndTheirClosing() throws {
    let side = DaemonSide()
    let events: any FilterEventsProtocol = side
    let prompt = askPrompt()
    events.askOpened(XPCCodec.encode(prompt))
    events.askClosed(prompt.id.uuidString)
    #expect(try #require(decoded(AskPrompt.self, try unwrap(side.opened.first))) == prompt)
    #expect(side.closed == [prompt.id.uuidString])
    #expect(UUID(uuidString: try unwrap(side.closed.first)) == prompt.id)
}

@Test func filterServiceAnswerAskCarriesAnAskReplyAndRepliesEmpty() throws {
    let side = FilterSide()
    side.openPrompts = [samplePromptID]
    let service: any FilterServiceProtocol = side
    let reply = Reply()
    service.answerAsk(XPCCodec.encode(AskReply(promptID: samplePromptID, answer: .allow)), reply: reply.handler)
    #expect(side.answers == [AskReply(promptID: samplePromptID, answer: .allow)])
    #expect(okValue(try #require(decoded(XPCResponse<Empty>.self, try unwrap(reply.received.first)))) != nil)
}

@Test func filterServiceAnswerAskForAClosedPromptRepliesInvalidInput() throws {
    let side = FilterSide()
    let service: any FilterServiceProtocol = side
    let reply = Reply()
    service.answerAsk(XPCCodec.encode(AskReply(promptID: samplePromptID, answer: .block)), reply: reply.handler)
    let failure = try #require(failureValue(try unwrap(decoded(XPCResponse<Empty>.self, try unwrap(reply.received.first)))))
    #expect(failure.code == .invalidInput)
    #expect(failure.message == "The prompt has already closed.")
    #expect(side.answers.isEmpty)
}

@Test func hostAppCallbackCarriesALiveUpdate() throws {
    let app = HostApp()
    let callback: any HostAppCallbackProtocol = app
    let update = LiveUpdate(rows: [LiveRow(key: flowKey("a"), stats: flowStats(out: 4))], isFullSnapshot: false)
    callback.liveUpdate(XPCCodec.encode(update))
    let back = try #require(decoded(LiveUpdate.self, try unwrap(app.updates.first)))
    #expect(back.rows == update.rows)
    #expect(!back.isFullSnapshot)
}

@Test func hostAppCallbackCarriesAskPromptsAndTheirClosing() throws {
    let app = HostApp()
    let callback: any HostAppCallbackProtocol = app
    let prompt = askPrompt(destination: "cb.example")
    callback.askOpened(XPCCodec.encode(prompt))
    callback.askClosed(prompt.id.uuidString)
    callback.askClosed("")
    #expect(try #require(decoded(AskPrompt.self, try unwrap(app.opened.first))) == prompt)
    #expect(app.closed == [prompt.id.uuidString, ""])
}

@Test func hostAppCallbackCarriesBlockedDecisions() throws {
    let app = HostApp()
    let callback: any HostAppCallbackProtocol = app
    let events = [
        decisionEvent("a.example"),
        decisionEvent("b.example", at: ts(1_700_000_001.75), rule: ruleRef(2, name: "Other", rule: "r9")),
    ]
    callback.blocked(XPCCodec.encode(events))
    callback.blocked(XPCCodec.encode([DecisionEvent]()))
    #expect(app.blockedBatches.count == 2)
    #expect(try #require(decoded([DecisionEvent].self, try unwrap(app.blockedBatches.first))) == events)
    #expect(try #require(decoded([DecisionEvent].self, app.blockedBatches[1])).isEmpty)
    #expect(app.opened.isEmpty && app.closed.isEmpty && app.updates.isEmpty)
}

@Test func hostAppCallbackProtocolDeclaresBlockedWithOneDataArgument() {
    let description = protocol_getMethodDescription(HostAppCallbackProtocol.self, Selector(("blocked:")), true, true)
    #expect(description.name != nil)
}

@Test func daemonServiceMethodsTakeDataBoolAndStringAndReplyWithData() throws {
    let daemon = Daemon()
    let service: any DaemonServiceProtocol = daemon
    let reply = Reply()

    service.status(reply.handler)
    service.listPolicies(reply.handler)
    service.importPolicy(policyJSON(), authorization: Data([1]), reply: reply.handler)
    service.importPolicy(policyJSON(), authorization: Data(), reply: reply.handler)
    service.deletePolicy("6f1c2e0a-5b3d-4e7a-9c11-2a8b7d4f0e33", authorization: Data([1]), reply: reply.handler)
    service.subscribeLive(allUsers: true, authorization: Data([2, 3]), reply: reply.handler)
    service.subscribeLive(allUsers: false, authorization: Data(), reply: reply.handler)
    service.unsubscribeLive()

    let received = reply.received
    #expect(received.count == 7)
    #expect(okValue(try #require(decoded(XPCResponse<DaemonStatus>.self, received[0]))) != nil)
    #expect(okValue(try #require(decoded(XPCResponse<[Policy]>.self, received[1]))) == [])
    #expect(okValue(try #require(decoded(XPCResponse<Policy>.self, received[2]))) == (try makePolicy()))
    #expect(failureValue(try #require(decoded(XPCResponse<Policy>.self, received[3])))?.code == .notAuthorized)
    #expect(okValue(try #require(decoded(XPCResponse<Empty>.self, received[4]))) != nil)
    #expect(okValue(try #require(decoded(XPCResponse<LiveUpdate>.self, received[5]))) != nil)
    #expect(okValue(try #require(decoded(XPCResponse<LiveUpdate>.self, received[6]))) != nil)
    #expect(daemon.live.map(\.allUsers) == [true, false])
    #expect(daemon.live.map(\.authorization) == [Data([2, 3]), Data()])
    #expect(daemon.unsubscribes == 1)
}

@Test func daemonServiceCarriesPromptsAnswersAndHistoryRanges() throws {
    let daemon = Daemon()
    daemon.prompts = [askPrompt(), askPrompt(id: UUID(), destination: "b.example")]
    let service: any DaemonServiceProtocol = daemon
    let reply = Reply()

    service.subscribePrompts(reply.handler)
    service.answerAsk(XPCCodec.encode(AskReply(promptID: samplePromptID, answer: .block)), reply: reply.handler)
    service.answerAsk(Data("garbage".utf8), reply: reply.handler)
    for range in HistoryRange.allCases {
        service.history(range.rawValue, allUsers: range == .day, authorization: Data([9]), reply: reply.handler)
    }
    service.history("7d", allUsers: false, authorization: Data(), reply: reply.handler)

    let received = reply.received
    #expect(received.count == 7)
    #expect(okValue(try #require(decoded(XPCResponse<[AskPrompt]>.self, received[0]))) == daemon.prompts)
    #expect(okValue(try #require(decoded(XPCResponse<Empty>.self, received[1]))) != nil)
    #expect(failureValue(try #require(decoded(XPCResponse<Empty>.self, received[2])))?.code == .invalidInput)
    #expect(daemon.answers == [AskReply(promptID: samplePromptID, answer: .block)])
    for index in 3...5 {
        let rows = try #require(okValue(try unwrap(decoded(XPCResponse<[LiveRow]>.self, received[index]))))
        #expect(rows.map(\.key.endpoint) == ["h.example"])
    }
    #expect(failureValue(try #require(decoded(XPCResponse<[LiveRow]>.self, received[6])))?.code == .invalidInput)
    #expect(daemon.histories.map(\.range) == ["5m", "1h", "24h", "7d"])
    #expect(daemon.histories.map(\.allUsers) == [false, false, true, false])
    #expect(daemon.histories.map(\.authorization) == [Data([9]), Data([9]), Data([9]), Data()])
}

@Test func daemonServiceCarriesFileHistoryRanges() throws {
    let daemon = Daemon()
    let service: any DaemonServiceProtocol = daemon
    let reply = Reply()

    for range in HistoryRange.allCases {
        service.fileHistory(range.rawValue, allUsers: range == .day, authorization: Data([9]), reply: reply.handler)
    }
    service.fileHistory("7d", allUsers: false, authorization: Data(), reply: reply.handler)

    let received = reply.received
    #expect(received.count == 4)
    for index in 0...2 {
        let rows = try #require(okValue(try unwrap(decoded(XPCResponse<[FileRow]>.self, received[index]))))
        #expect(rows.map(\.key.path) == ["/h/file"])
        #expect(rows.first?.key.origin.launchedBy == processIdentity("claude"))
    }
    #expect(failureValue(try #require(decoded(XPCResponse<[FileRow]>.self, received[3])))?.code == .invalidInput)
    #expect(daemon.fileHistories.map(\.range) == ["5m", "1h", "24h", "7d"])
    #expect(daemon.fileHistories.map(\.allUsers) == [false, false, true, false])
    #expect(daemon.fileHistories.map(\.authorization) == [Data([9]), Data([9]), Data([9]), Data()])
    #expect(daemon.histories.isEmpty, "file history is a separate method from flow history")
}

@Test func daemonServiceProtocolDeclaresFileHistoryWithItsArguments() {
    let description = protocol_getMethodDescription(
        DaemonServiceProtocol.self, Selector(("fileHistory:allUsers:authorization:reply:")), true, true)
    #expect(description.name != nil)
}

@Test func daemonServiceSubscribePromptsRepliesWithAnEmptyListWhenNothingIsOpen() throws {
    let service: any DaemonServiceProtocol = Daemon()
    let reply = Reply()
    service.subscribePrompts(reply.handler)
    #expect(okValue(try #require(decoded(XPCResponse<[AskPrompt]>.self, try unwrap(reply.received.first)))) == [])
}

// MARK: - XPCInterfaces

@Test func daemonServiceInterfaceUsesDaemonServiceProtocol() {
    #expect(NSStringFromProtocol(XPCInterfaces.daemonService().protocol) == NSStringFromProtocol(DaemonServiceProtocol.self))
}

@Test func hostAppCallbackInterfaceUsesHostAppCallbackProtocol() {
    #expect(NSStringFromProtocol(XPCInterfaces.hostAppCallback().protocol) == NSStringFromProtocol(HostAppCallbackProtocol.self))
}

@Test func filterServiceInterfaceUsesFilterServiceProtocol() {
    #expect(NSStringFromProtocol(XPCInterfaces.filterService().protocol) == NSStringFromProtocol(FilterServiceProtocol.self))
}

@Test func filterEventsInterfaceUsesFilterEventsProtocol() {
    #expect(NSStringFromProtocol(XPCInterfaces.filterEvents().protocol) == NSStringFromProtocol(FilterEventsProtocol.self))
}

@Test func interfacesForDifferentProtocolsAreDistinct() {
    let names = [
        XPCInterfaces.daemonService(), XPCInterfaces.hostAppCallback(), XPCInterfaces.filterService(), XPCInterfaces.filterEvents(),
    ].map { NSStringFromProtocol($0.protocol) }
    #expect(Set(names).count == 4)
}

// MARK: - Source guards

private let sourceDirectory = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .appendingPathComponent("Sources/AgentIPC")

private func agentIPCSources() throws -> [(name: String, text: String)] {
    let files = try FileManager.default.contentsOfDirectory(at: sourceDirectory, includingPropertiesForKeys: nil)
        .filter { $0.pathExtension == "swift" }
    return try files.map { ($0.lastPathComponent, try String(contentsOf: $0, encoding: .utf8)) }
}

@Test func theOldFlowDeltasMethodIsGone() throws {
    for source in try agentIPCSources() {
        #expect(!source.text.contains("flowDeltas"), "\(source.name) still mentions flowDeltas")
    }
}

@Test func skeletonProtocolsAreGone() throws {
    let sources = try agentIPCSources()
    #expect(sources.map(\.name).contains("Identifiers.swift"), "source directory not found: \(sourceDirectory.path)")
    #expect(!sources.map(\.name).contains("SkeletonProtocols.swift"))
    for source in sources {
        #expect(!source.text.contains("FilterPingProtocol"), "\(source.name) still mentions FilterPingProtocol")
    }
}
