# Architecture decision records

Each file records one decision: the context, what was decided, the consequences, and the alternatives rejected. The design spec (`docs/specs/2026-10-14-security-agent-design.md`) says *what* the system does; these records say *why*, so a later change doesn't quietly undo a deliberate choice.

Rules:
- One decision per file, numbered `NNNN-short-title.md`; numbers are never reused.
- To change a decision, add a new record and mark the old one `Superseded by NNNN` — don't rewrite history.
- Keep records short. Link the spec section instead of repeating it.

| # | Decision | Status |
|---|---|---|
| [0001](0001-positioning-and-scope.md) | Positioning: a simple tool for Mac developers | Accepted |
| [0002](0002-developer-id-distribution.md) | Developer ID distribution, not the Mac App Store | Accepted |
| [0003](0003-component-architecture.md) | Host app + root daemon hub + separate system extensions | Accepted |
| [0004](0004-host-app-owns-installation.md) | The host app installs, activates and repairs; the daemon detects | Accepted |
| [0005](0005-network-filter-data-provider.md) | Network enforcement with `NEFilterDataProvider` | Accepted |
| [0006](0006-v1-without-endpoint-security.md) | v1 without Endpoint Security; ES is a conditional milestone | Accepted |
| [0007](0007-activity-source-file-enforcer-split.md) | Separate `ActivitySource` and `FileEnforcer` protocols | Accepted |
| [0008](0008-fenced-runs.md) | Fenced runs: Seatbelt profile + authenticated per-run proxy | Accepted |
| [0009](0009-rule-actions-and-audit.md) | Rule actions block / alert / ask, audit by default | Amended by 0021 |
| [0010](0010-policy-format-and-go-controller.md) | JSON + JSON Schema policies; Go controller | Accepted |
| [0011](0011-server-mode-sync.md) | Server-mode sync: controller authority, tighten now, loosen on acceptance | Accepted |
| [0012](0012-sdp-deferred.md) | SDP deferred; server mode is mTLS + signed bundles | Accepted |
| [0013](0013-ios-companion-transport.md) | iOS companion via controller or the Mac; changes signed per request | Accepted |
| [0014](0014-milestones-fences-first.md) | Fences first, S1 pass/fail matrix, validation gate | Order superseded by 0018 |
| [0015](0015-platform-floor.md) | macOS 15+ / iOS 18+, Swift 6 | Accepted |
| [0016](0016-diagnostic-logs-in-files.md) | Diagnostic logs in rotated per-component text files | Superseded by 0019 |
| [0017](0017-audit-log.md) | Hash-chained audit log of protection changes | Amended by 0020 |
| [0018](0018-mvp-network-first.md) | MVP: network first, fences postponed | Accepted |
| [0019](0019-unified-logging-for-mvp.md) | Unified logging for the MVP | Accepted |
| [0020](0020-audit-log-without-hash-chain.md) | Audit log without a hash chain until the controller | Accepted |
| [0021](0021-mvp-rule-actions.md) | MVP rule actions, ask scope and read access | Accepted |
