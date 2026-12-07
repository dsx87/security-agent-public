import AgentIPC
import AppKit
import Observation
import PolicyModel
import SwiftUI

struct AskRow: Identifiable {
    let prompt: AskPrompt
    /// Monotonic, so a wall-clock change cannot keep a row open or drop it early.
    let deadline: ContinuousClock.Instant
    var isAnswering = false
    var errorMessage: String?

    var id: UUID { prompt.id }

    init(_ prompt: AskPrompt) {
        self.prompt = prompt
        let remaining = prompt.openedAt.addingTimeInterval(TimeInterval(prompt.timeoutSeconds)).timeIntervalSinceNow
        deadline = .now + .seconds(remaining)
    }
}

/// The user's open ask prompts, newest first, in one floating panel that shows on the first prompt and closes
/// when the list is empty.
@MainActor @Observable final class AskPanel {
    private(set) var rows: [AskRow] = []

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private var panel: NSPanel?
    @ObservationIgnored private var sweeper: Task<Void, Never>?
    @ObservationIgnored private var isStarted = false

    /// How long a row outlives its deadline, so a lost close cannot leave it forever.
    private static let grace = Duration.seconds(2)

    init(client: DaemonClient) {
        self.client = client
    }

    func start() {
        guard !isStarted else { return }
        isStarted = true
        Task { [weak self, client] in
            // On failure `DaemonClient` keeps resubscribing.
            try? await client.subscribePrompts(
                onSnapshot: { self?.replace($0) },
                onOpened: { self?.open($0) },
                onClosed: { self?.remove($0) })
        }
    }

    func answer(_ id: UUID, _ answer: AskAnswer) async {
        guard let index = rows.firstIndex(where: { $0.id == id }), !rows[index].isAnswering else { return }
        rows[index].isAnswering = true
        rows[index].errorMessage = nil
        do {
            try await client.answerAsk(id, answer)
            remove(id)
        } catch {
            guard let index = rows.firstIndex(where: { $0.id == id }) else { return }
            rows[index].isAnswering = false
            rows[index].errorMessage = error.message
        }
    }

    private func replace(_ prompts: [AskPrompt]) {
        var kept: [UUID: AskRow] = [:]
        for row in rows { kept[row.id] = row }
        var seen: Set<UUID> = []
        rows = prompts.filter { seen.insert($0.id).inserted }.map { kept[$0.id] ?? AskRow($0) }
        sortAndShow()
    }

    private func open(_ prompt: AskPrompt) {
        guard !rows.contains(where: { $0.id == prompt.id }) else { return }
        rows.append(AskRow(prompt))
        sortAndShow()
    }

    private func remove(_ id: UUID) {
        rows.removeAll { $0.id == id }
        sortAndShow()
    }

    private func sortAndShow() {
        guard !rows.isEmpty else {
            sweeper?.cancel()
            sweeper = nil
            panel?.orderOut(nil)
            return
        }
        rows.sort { $0.prompt.openedAt > $1.prompt.openedAt }
        let panel = panel ?? makePanel()
        if !panel.isVisible {
            // Sized before centring: the window takes the content's size only on its next layout pass.
            if let size = panel.contentView?.fittingSize { panel.setContentSize(size) }
            panel.center()
            panel.orderFrontRegardless()
        }
        if sweeper == nil {
            sweeper = Task { await sweep() }
        }
    }

    private func sweep() async {
        while !rows.isEmpty {
            do {
                try await Task.sleep(for: .seconds(1))
            } catch {
                return
            }
            let now = ContinuousClock.now
            rows.removeAll { now >= $0.deadline + Self.grace }
        }
        sweeper = nil
        sortAndShow()
    }

    private func makePanel() -> NSPanel {
        let panel = NSPanel(
            contentRect: .zero, styleMask: [.nonactivatingPanel, .titled, .utilityWindow], backing: .buffered,
            defer: true)
        panel.title = "Network Access"
        panel.level = .floating
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        // Panels hide while their app is inactive by default, and this menu-bar app usually is.
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        // A hosting view (not a controller) constrains the window to the content's min and max size, so the panel
        // resizes as rows come and go.
        panel.contentView = FirstMouseHostingView(rootView: AskPromptsView(panel: self))
        self.panel = panel
        return panel
    }
}

/// The panel never activates the app, so without this the first click on an inactive app's panel only focuses it.
private final class FirstMouseHostingView<Content: View>: NSHostingView<Content> {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}
