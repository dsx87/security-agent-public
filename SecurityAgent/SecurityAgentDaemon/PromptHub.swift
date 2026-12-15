import AgentIPC
import DaemonCore
import Foundation
import Synchronization

/// Pushes ask prompts from the extension to the host-app connections of the flow's user, as `AskRelay` routes them.
final class PromptHub: Sendable {
    private struct Entry {
        weak var service: DaemonXPCService?
    }

    private struct State {
        var nextSubscriber: AskRelay.Subscriber = 0
        var services: [AskRelay.Subscriber: Entry] = [:]
    }

    let relay = AskRelay()
    private let state = Mutex(State())

    func newSubscriber() -> AskRelay.Subscriber {
        state.withLock { state in
            state.nextSubscriber &+= 1
            return state.nextSubscriber
        }
    }

    /// Open prompts for `uid`, to show at once.
    func subscribe(_ service: DaemonXPCService, as subscriber: AskRelay.Subscriber, uid: UInt32) -> [AskPrompt] {
        // Registered before the relay knows the subscriber, so a prompt opened in between is pushed, not lost.
        state.withLock { $0.services[subscriber] = Entry(service: service) }
        return relay.subscribe(subscriber, uid: uid)
    }

    func unsubscribe(_ subscriber: AskRelay.Subscriber) {
        relay.unsubscribe(subscriber)
        _ = state.withLock { $0.services.removeValue(forKey: subscriber) }
    }

    func opened(_ prompt: AskPrompt) {
        let data = XPCCodec.encode(prompt)
        for service in services(relay.opened(prompt)) { service.pushAskOpened(data) }
    }

    func closed(_ id: UUID) {
        for service in services(relay.closed(id)) { service.pushAskClosed(id) }
    }

    func blocked(_ decisions: [DecisionEvent]) {
        let routed = relay.routeBlocked(decisions, now: Date())
        guard !routed.isEmpty else { return }
        let pushes = state.withLock { state in
            routed.compactMap { subscriber, blocks in state.services[subscriber]?.service.map { ($0, blocks) } }
        }
        for (service, blocks) in pushes { service.pushBlocked(XPCCodec.encode(blocks)) }
    }

    /// The extension link was lost: its prompts can no longer be answered.
    func closeAll() {
        for (id, subscribers) in relay.closeAll() {
            for service in services(subscribers) { service.pushAskClosed(id) }
        }
    }

    private func services(_ subscribers: [AskRelay.Subscriber]) -> [DaemonXPCService] {
        guard !subscribers.isEmpty else { return [] }
        return state.withLock { state in subscribers.compactMap { state.services[$0]?.service } }
    }
}
