import AgentIPC
import FlowAggregation
import PolicyEngine
import PolicyModel
import SwiftUI

struct AskPromptsView: View {
    let panel: AskPanel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(panel.rows) { row in
                if row.id != panel.rows.first?.id { Divider() }
                AskRowView(row: row) { answer in
                    Task { await panel.answer(row.id, answer) }
                }
            }
        }
        .frame(width: 380)
    }
}

private struct AskRowView: View {
    let row: AskRow
    let answer: (AskAnswer) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(DisplayName.forIdentity(row.prompt.origin.app ?? row.prompt.origin.process))
                .font(.headline)
            Text(verbatim: "\(row.prompt.destination):\(row.prompt.port)")
            Text(verbatim: "\(row.prompt.rule.policyName) · \(row.prompt.rule.ruleID)")
                .foregroundStyle(.secondary)
            HStack {
                TimelineView(.periodic(from: .now, by: 1)) { _ in
                    Text(countdown).monospacedDigit()
                }
                Spacer()
                Button("Block") { answer(.block) }
                    .disabled(row.isAnswering)
                Button("Allow once") { answer(.allow) }
                    .disabled(row.isAnswering)
            }
            .padding(.top, 4)
            if let error = row.errorMessage {
                Label(error, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
            }
        }
        .padding(12)
    }

    private var countdown: String {
        let seconds = max(0, Int(((row.deadline - .now) / .seconds(1)).rounded(.up)))
        return row.prompt.defaultAnswer == .block ? "Blocks in \(seconds) s" : "Allows in \(seconds) s"
    }
}
