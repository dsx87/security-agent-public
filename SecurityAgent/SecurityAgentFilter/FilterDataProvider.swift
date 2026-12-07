import AgentIPC
import FilterCore
import Foundation
import Network
import NetworkExtension
import os
import PolicyEngine
import PolicyModel
import Synchronization

final class FilterDataProvider: NEFilterDataProvider {
    // NetworkExtension creates the provider, and the daemon can connect before it does, so these are process-wide.
    static let link = DaemonLink()
    static let paused = PausedFlows()
    static let engine = FilterEngine(
        resolve: IdentityResolver.resolve,
        resume: { paused.resume($0, with: $1) },
        sendNow: { link.send($0) },
        prompt: { link.askOpened($0) },
        promptClosed: { link.askClosed($0) },
        schedule: { delay, action in
            let (seconds, attoseconds) = delay.components
            DispatchQueue.global(qos: .utility).asyncAfter(
                wallDeadline: .now() + Double(seconds) + Double(attoseconds) / 1e18, execute: action)
        })
    /// Inside the extension's sandbox container.
    static let snapshotURL = URL.applicationSupportDirectory.appending(path: "snapshot.json")
    /// Flows given the peek verdict and not yet decided. Bounded by open flows: an entry leaves when its flow is
    /// decided in the data phase or closes.
    static let peeking = Mutex<Set<UUID>>([])
    /// A TLS record header plus the largest record payload.
    private static let firstRecordMax = 5 + TLSClientHello.maxRecordPayload

    private var drainTimer: DispatchSourceTimer?

    override func startFilter() async throws {
        do {
            try await apply(NEFilterSettings(rules: [], defaultAction: .filterData))
        } catch {
            filterLog.error("applying filter settings failed: \(error.localizedDescription, privacy: .public)")
            throw error
        }
        // Flows before this point pass unfiltered; the VM check waits for this line after a reboot.
        filterLog.notice("content filter started")
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1))
        timer.setEventHandler { Self.link.send(Self.engine.drainReport()) }
        timer.activate()
        drainTimer?.cancel()
        drainTimer = timer
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        filterLog.info("filter stopping, reason \(reason.rawValue)")
        drainTimer?.cancel()
        drainTimer = nil
        Self.link.stopping("\(reason)", report: Self.engine.drainReport())
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow, let facts = Self.facts(of: socketFlow) else {
            return .allow()
        }
        Self.paused.register(flow, facts: facts, phase: .newFlow, provider: self)
        let request = FlowRequest(
            id: flow.identifier, tokens: Self.tokens(of: flow), facts: facts, hostnameFinal: facts.hostname != nil)
        switch Self.engine.newFlow(request) {
        case .decided(let verdict):
            Self.paused.remove(flow.identifier, decided: verdict)
            return newFlowVerdict(verdict, facts, flow.identifier)
        case .pending:
            if let verdict = Self.paused.returnedPaused(flow.identifier) {
                return newFlowVerdict(verdict, facts, flow.identifier)
            }
            return .pause()
        }
    }

    override func handleOutboundData(
        from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data
    ) -> NEFilterDataVerdict {
        guard Self.peeking.withLock({ $0.contains(flow.identifier) }) else { return notPeeking(flow) }
        var serverName: String?
        if offset == 0 {
            switch TLSClientHello.parse(readBytes) {
            // NE delivers what the client has sent so far; asking again for no more than that stalls the flow.
            case .needMore(let total) where readBytes.count < total && total <= Self.firstRecordMax:
                return NEFilterDataVerdict(passBytes: 0, peekBytes: total)
            case .serverName(let name): serverName = name
            case .needMore, .noServerName, .notClientHello: break
            }
        }
        return dataPhaseVerdict(flow, hostname: serverName)
    }

    /// Fires on a peeked flow when the server speaks first; a TLS client always speaks first, so there is no SNI.
    override func handleInboundData(
        from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data
    ) -> NEFilterDataVerdict {
        dataPhaseVerdict(flow, hostname: nil)
    }

    /// Fires on a peeked flow that closes its sending side without sending.
    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        dataPhaseVerdict(flow, hostname: nil)
    }

    /// Inbound filtering is on for peeked flows, so a server that closes first lands here.
    override func handleInboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        dataPhaseVerdict(flow, hostname: nil)
    }

    override func handle(_ report: NEFilterReport) {
        guard let id = report.flow?.identifier else { return }
        let totalIn = UInt64(clamping: report.bytesInboundCount)
        let totalOut = UInt64(clamping: report.bytesOutboundCount)
        switch report.event {
        case .statistics: Self.engine.statistics(id: id, totalIn: totalIn, totalOut: totalOut)
        case .flowClosed:
            Self.peeking.withLock { _ = $0.remove(id) }
            Self.paused.closed(id)
            Self.engine.flowClosed(id: id, totalIn: totalIn, totalOut: totalOut)
        default: break
        }
    }

    fileprivate func resume(
        _ flow: NEFilterFlow, facts: FlowFacts, phase: PausedFlows.Phase, with verdict: EngineVerdict
    ) {
        switch phase {
        case .newFlow: resumeFlow(flow, with: newFlowVerdict(verdict, facts, flow.identifier))
        case .data: resumeFlow(flow, with: dataVerdict(verdict, facts))
        }
    }

    /// Decides a peeked flow once, with the SNI or with none; later calls for the flow allow.
    private func dataPhaseVerdict(_ flow: NEFilterFlow, hostname: String?) -> NEFilterDataVerdict {
        guard Self.peeking.withLock({ $0.remove(flow.identifier) != nil }),
            let socketFlow = flow as? NEFilterSocketFlow, var facts = Self.facts(of: socketFlow)
        else { return notPeeking(flow) }
        facts.hostname = hostname
        Self.paused.register(flow, facts: facts, phase: .data, provider: self)
        let request = FlowRequest(id: flow.identifier, tokens: Self.tokens(of: flow), facts: facts, hostnameFinal: true)
        switch Self.engine.newFlow(request) {
        case .decided(let verdict):
            Self.paused.remove(flow.identifier, decided: verdict)
            return dataVerdict(verdict, facts)
        case .pending:
            if let verdict = Self.paused.returnedPaused(flow.identifier) { return dataVerdict(verdict, facts) }
            return .pause()
        }
    }

    private func newFlowVerdict(_ verdict: EngineVerdict, _ facts: FlowFacts, _ id: UUID) -> NEFilterNewFlowVerdict {
        log(verdict, facts, phase: "new flow")
        let result: NEFilterNewFlowVerdict
        switch verdict {
        case .drop:
            return .drop()
        case .allow:
            result = .allow()
        case .peek:
            // Registered before NE sees the verdict, so the data callbacks find the flow.
            Self.peeking.withLock { _ = $0.insert(id) }
            result = .filterDataVerdict(
                withFilterInbound: true, peekInboundBytes: 1, filterOutbound: true,
                peekOutboundBytes: Self.firstRecordMax)
        }
        // Flow-closed reports, which carry the final byte totals, need shouldReport.
        result.statisticsReportFrequency = .medium
        result.shouldReport = true
        return result
    }

    private func dataVerdict(_ verdict: EngineVerdict, _ facts: FlowFacts) -> NEFilterDataVerdict {
        log(verdict, facts, phase: "data")
        switch verdict {
        case .allow: return .allow()
        // The engine never peeks a request with hostnameFinal.
        case .drop, .peek: return .drop()
        }
    }

    private func log(_ verdict: EngineVerdict, _ facts: FlowFacts, phase: StaticString) {
        filterLog.debug("""
            flow to \(facts.hostname ?? facts.ip.description, privacy: .private) port \(facts.port) \
            \(facts.transport.rawValue, privacy: .public), \(String(describing: phase), privacy: .public) phase: \
            \(String(describing: verdict), privacy: .public)
            """)
    }

    /// A data callback for a flow no longer peeking. One paused in the data phase stays paused until its verdict.
    private func notPeeking(_ flow: NEFilterFlow) -> NEFilterDataVerdict {
        let id = flow.identifier
        switch Self.paused.dataCallback(id) {
        case .notPaused:
            filterLog.debug("data callback for flow \(id.uuidString, privacy: .public) not peeking: allow")
            return .allow()
        case .decided(let verdict, let facts):
            return dataVerdict(verdict, facts)
        case .pause:
            filterLog.info("data callback for flow \(id.uuidString, privacy: .public) while paused: pause")
            return .pause()
        }
    }

    private static func tokens(of flow: NEFilterFlow) -> FlowTokens {
        FlowTokens(processToken: flow.sourceProcessAuditToken ?? Data(), appToken: flow.sourceAppAuditToken)
    }

    /// Nil for protocols other than TCP and UDP and for remote endpoints that are not an IP address.
    private static func facts(of flow: NEFilterSocketFlow) -> FlowFacts? {
        let transport: FlowTransport
        switch flow.socketProtocol {
        case IPPROTO_TCP: transport = .tcp
        case IPPROTO_UDP: transport = .udp
        default: return nil
        }
        let address: String?
        let endpointPort: NWEndpoint.Port?
        switch flow.remoteFlowEndpoint {
        case .hostPort(.ipv4(let ipv4), let port):
            address = "\(ipv4)"
            endpointPort = port
        case .hostPort(.ipv6(let ipv6), let port):
            address = "\(ipv6)"
            endpointPort = port
        default:
            address = nil
            endpointPort = nil
        }
        // Link-local addresses carry a "%zone" suffix, which IPAddress rejects.
        guard let address, let port = endpointPort, let ip = IPAddress(String(address.prefix { $0 != "%" })) else {
            filterLog.debug("allowed a \(transport.rawValue, privacy: .public) flow without an IP remote endpoint")
            return nil
        }
        return FlowFacts(
            hostname: flow.remoteHostname.flatMap { $0.isEmpty ? nil : $0 }, ip: ip, port: Int(port.rawValue),
            transport: transport, direction: flow.direction == .inbound ? .inbound : .outbound)
    }
}

/// Flows the engine answered `.pending` for. `resume` can run before `newFlow` returns, so a flow is registered
/// before `newFlow`; a verdict that arrives first is handed back to the calling callback instead of pausing the flow.
/// A data-phase entry outlives its verdict until the flow closes, so a later data callback gets the same verdict.
final class PausedFlows: Sendable {
    /// Which callback paused the flow, and so which verdict type resumes it.
    enum Phase {
        case newFlow, data
    }

    enum DataCallback {
        case notPaused
        case decided(EngineVerdict, FlowFacts)
        /// The flow waits for its verdict, which then reaches this callback too through `resumeFlow`.
        case pause
    }

    /// Swift 6 rejects storing a non-Sendable callback argument in a Mutex. Both objects are only handed to
    /// `resumeFlow`, which is called off the callback thread, as Apple's SimpleFirewall sample does.
    private struct Target: @unchecked Sendable {
        let flow: NEFilterFlow
        let provider: FilterDataProvider
    }

    private struct Entry {
        let target: Target
        let facts: FlowFacts
        let phase: Phase
        var returned = false
        var earlyVerdict: EngineVerdict?
        /// The verdict a data-phase flow was resumed with.
        var resolved: EngineVerdict?
        /// A second data callback returned `.pause()` while the first was still deciding.
        var held = false
    }

    /// Bounded by the engine's pending and ask limits, plus resolved data-phase flows until their close report.
    private let entries: Mutex<[UUID: Entry]> = Mutex([:])

    func register(_ flow: NEFilterFlow, facts: FlowFacts, phase: Phase, provider: FilterDataProvider) {
        let entry = Entry(target: Target(flow: flow, provider: provider), facts: facts, phase: phase)
        entries.withLock { $0[flow.identifier] = entry }
    }

    /// The flow's callback is returning `verdict` itself.
    func remove(_ id: UUID, decided verdict: EngineVerdict) {
        let entry = entries.withLock { $0.removeValue(forKey: id) }
        if let entry, entry.held { resumeHeld(entry, with: verdict) }
    }

    func closed(_ id: UUID) {
        _ = entries.withLock { $0.removeValue(forKey: id) }
    }

    /// The verdict if `resume` already ran; otherwise marks the flow as paused and returns nil.
    func returnedPaused(_ id: UUID) -> EngineVerdict? {
        let early = entries.withLock { entries -> (EngineVerdict, Entry)? in
            guard let entry = entries[id] else { return nil }
            if let verdict = entry.earlyVerdict {
                entries[id] = nil
                return (verdict, entry)
            }
            entries[id]?.returned = true
            return nil
        }
        guard let (verdict, entry) = early else { return nil }
        if entry.held { resumeHeld(entry, with: verdict) }
        return verdict
    }

    func dataCallback(_ id: UUID) -> DataCallback {
        entries.withLock { entries in
            guard let entry = entries[id], entry.phase == .data else { return .notPaused }
            if let verdict = entry.resolved ?? entry.earlyVerdict { return .decided(verdict, entry.facts) }
            entries[id]?.held = true
            return .pause
        }
    }

    func resume(_ id: UUID, with verdict: EngineVerdict) {
        let paused = entries.withLock { entries -> Entry? in
            guard let entry = entries[id] else { return nil }
            guard entry.returned else {
                entries[id]?.earlyVerdict = verdict
                return nil
            }
            guard entry.phase == .data else { return entries.removeValue(forKey: id) }
            entries[id]?.resolved = verdict
            return entry
        }
        if let paused {
            paused.target.provider.resume(paused.target.flow, facts: paused.facts, phase: paused.phase, with: verdict)
        }
    }

    /// The paused second callback needs `resumeFlow`, which must not run on the callback thread.
    private func resumeHeld(_ entry: Entry, with verdict: EngineVerdict) {
        let target = entry.target
        let facts = entry.facts
        let phase = entry.phase
        DispatchQueue.global(qos: .utility).async {
            target.provider.resume(target.flow, facts: facts, phase: phase, with: verdict)
        }
    }
}
