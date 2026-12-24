# Security Agent — MVP Design

Date: 2026-11-30
Status: Approved 2026-11-30
Base spec: [`2026-10-14-security-agent-design.md`](2026-10-14-security-agent-design.md) (rev 8). This document sets the MVP scope and the changes to it. Where it is silent, the base spec applies. Features it defers stay specified in the base spec for later milestones.

## 1. Intent

Ship a **working MVP as soon as possible**. It covers three areas:

- **Network Extension** — a system-extension content filter that monitors and enforces per app.
- **Endpoint Security readiness** — file activity behind an `ActivitySource` protocol, fed by `eslogger` (same event model as ES), so an ES extension can replace it without redesign once the entitlement is granted.
- **Secure macOS app engineering** — a privileged root daemon that trusts nothing from the UI, code-signing checks on every XPC connection, Authorization Services for changes, root-owned state, and enforcement that survives the daemon and app being down.

The product idea stays the same: *see what apps do with the network and files, and stop what you don't want* — simple and unbloated. A CLI alone is not enough, because it shows none of the three areas.

### Goals

- Per-app network monitoring: flows, hosts, bytes up/down, verdicts.
- Per-app network enforcement with `block` and `ask` rules (TCP flows paused while the user decides).
- Per-app file activity (read/write/create/delete/rename/exec) from `eslogger`, with sensitive paths highlighted.
- File rules recorded as "would have blocked" (audit only; enforcement waits for ES).
- A small SwiftUI menu-bar app: install and repair, Monitor, Protection status, ask prompts, rule from selection, policy list with JSON import/export, change log.
- Developer ID signed, notarized release.

### Non-goals (MVP)

Postponed, still specified in the base spec:
- **Fenced runs** (§6.2), the `fence` CLI, presets, run reports, Runs view, S1 spike — first feature after the MVP.
- **Server mode** (§10), the Go controller, mode lock, enrollment, sync, telemetry.
- **iOS companion** (§11, §14) and the serverless mini-controller.
- **ES extension** (§6.3) — still conditional on the entitlement.
- **Form-based policy editor** (§9 Policy editor), "Test this policy" against history.
- **`alert` action and `user_note`** — see §4.
- **Custom rotated log files** (§13.1, ADR 0016) — replaced by the unified log (§7).
- **Hash chain on the audit log** (§12.5, ADR 0017) — the table stays append-only, without a chain (§6).
- **JSON Schema file** shared with Go — the schema returns with the controller; the MVP validates in Swift.
- SDP and everything in base spec §17.

### Anti-goals

- Anything that needs the ES entitlement or SIP changes on the user's Mac.
- Failing open: a daemon or app crash must not stop network enforcement.
- Feature creep: anything not serving "see and stop" waits.

## 2. Constraints

Unchanged from base spec §2: macOS 15+, Swift 6 strict concurrency, SwiftUI, `NWConnection`-era APIs, app in `/Applications`, Developer ID + notarization, not App-Sandboxed, NE content-filter entitlement from the paid account. The author develops on macOS 26.6 / Xcode 27.

## 3. Approaches considered

- **A. Trimmed base architecture (chosen)** — host app ↔ root daemon ↔ NE extension. The daemon holds the policy store, history, audit log and `eslogger`, and checks every caller. Chosen because the privileged daemon is the strongest "secure app" showcase, file activity needs root for `eslogger`, and the daemon is where an ES extension plugs in later. Cost: three components to install and debug, plus a Full Disk Access step.
- **B. No daemon** — host app talks to the NE extension directly; the extension keeps policies and a small history. Rejected: no file activity (the sandboxed extension cannot run `eslogger`), nowhere for ES to plug in, thinner authorization story.
- Running `eslogger` inside the NE extension is impossible (extension sandbox), so there is no hybrid.
- **Fences in the MVP** — rejected for speed: they roughly double the MVP (proxy, profile compiler, escape matrix). They are the first post-MVP milestone.

## 4. Scope changes against the base spec

### Architecture (base §4)

```
 Host app (SwiftUI menu-bar + windows) ◀─XPC─▶ Agent daemon (root, SMAppService)
   - onboarding, install, repair                 - policy store, snapshot compiler
   - Monitor, Policies list, Change log          - SQLite history + audit log
   - ask prompts, notifications                  - eslogger ActivitySource
   - Authorization Services prompts              - XPC: code-signing check + per-method auth
                                                        │ XPC (daemon is client)
                                                 NE system extension
                                                 - NEFilterDataProvider, matcher
                                                 - aggregator, ask via pause/resume
                                                 - cached policy snapshot

 Shared Swift package: policy model + validation · matcher · XPC protocols · formatting · logging categories
```

Component responsibilities, IPC rules, peer code-signing checks and per-method authorization are as in base §4, minus the `fence` CLI and the mini-controller listener.

### Installation (base §4.1)

Onboarding covers location, daemon, NE extension, filter and Full Disk Access. One **Install** button does the daemon, extension and filter (changed 2026-12-24; base §4.1 has one screen per step). Full Disk Access is optional: without it there is no file activity, and neither Setup nor the menu-bar icon warns. Step 6 (`fence` CLI) is dropped. Updates, Uninstall, and Health and repair as specified, minus mode lock.

### Policy model (base §5)

Same JSON shape, so MVP files stay valid later. Changes:
- Removed: `locked`, `origin`, `fence` target entries, `user_note`.
- `network_rules[].action`: `block | ask`. `ask` keeps `ask.timeout_s` (5–60) and `ask.default`; UDP gets `ask.default` at once.
- `file_rules[]`: `action` is `block` and `audit` must be `true` (validation rejects `false`). They produce "would have blocked" records against `eslogger` activity. When ES arrives, `audit: false` becomes legal and nothing else changes.
- `audit` flag on network rules as in the base spec; new rules from "rule from selection" default to `audit: true`.
- Evaluation: base §5 steps with `alert` removed — `block` > `ask` > allow; audit rules record but never change the outcome.
- **Target matching (resolves base §5 "matched process only"):** a process matches a `target.match` entry if its own identity **or its responsible app's** identity matches. So a rule on Chrome also covers Chrome's helpers, which open the actual connections. The responsible app comes from the system where available (the flow's or event's responsible/app audit token), else from the enclosing `.app` bundle of the executable path. "+ Rule from selection" writes the app's identity, not the helper's. M1 verifies this with Chrome, Safari and one Electron app; the matcher and identity cache store both identities per process. *(Builder's call, confirmed in review.)*
- Validation is done in Swift (Codable decoding plus explicit checks for ranges, required combinations such as `acknowledge_platform`, and glob syntax). No JSON Schema file in the MVP.

### Notifications (replaces `user_note`)

- A `block` (enforcing) posts a notification, rate-limited to 1 per (app, rule) per 60 s with a grouped count.
- Audit ("would have blocked") results are recorded silently and shown in the Monitor.
- Ask prompt: app, destination, rule name, countdown to the default, buttons **Allow once** and **Block**.
- **Ask scope (author's decision):** one answer settles every paused flow from the same app (responsible app identity) to the same destination host (or IP when the host is unknown), and is remembered for **10 minutes**. The NE extension keeps a pending-ask table that merges duplicates into one prompt, and a bounded decision cache with expiry that is cleared on every policy snapshot change. A timeout default is not cached.

### NE extension (base §7)

As specified, minus everything about `fence` flows. Kept: identity-cache miss handled with `pause()`/`resumeFlow`, `ask` via daemon → host app with timeout default, SNI parsing (bounds-checked, fuzzed), responsible-app attribution, aggregator with 1 s flush and immediate block events, cached on-disk snapshot, `stopFilter` reporting and flush.

### Activity source (base §6, §6.1)

- Only the `ActivitySource` protocol and its `eslogger` implementation. The `FileEnforcer` protocol is **not** built in the MVP (no implementation would exist); it arrives with fences or ES.
- `eslogger` events: `exec fork exit open close create unlink rename`. `btm_launch_item_add` is dropped (it fed run-report flags). Candidate events and the CPU check move into M3.
- Tolerant decoder, degraded health, supervised restart with gap events, *inferred* labels — as specified.

### Daemon (base §8)

Policy store, snapshots, history (1-minute buckets; individual block/ask records; retention 24 h, configurable 1–72 h), audit log (§6 below), live state, host-app API (snapshot + 1 Hz deltas, ranges `Live / 5 m / 1 h / 24 h`, policy CRUD with authorization, ask relay). No sync, no fenced-run registry, no unified-log follower for sandbox denials, no "test policy against history".

### Host app (base §9)

- **Monitor** — Apps view only (no Runs switch). Toolbar filter `All · Active · Blocked · Would block · Sensitive`, time range. Overview table and inspector tabs **Files**, **Network**, **Process info** as specified. "Open fenced terminal" removed.
- **+ Rule from selection** — network rows: this host / domain wildcard / IP / CIDR, action `block` or `ask`. File rows: this file / folder `**` / custom pattern, ops; always audit. Target: existing policy for this app or a new one. Shows how many history events it would have matched. Save needs authorization.
- **Policies window** (replaces the editor) — list of policies with enabled toggle; per policy, its target and rule list showing each rule's "would have blocked" count; actions: enable/disable policy, delete rule, **Start enforcing** / back to audit (network rules), Import…, Export…. No form for authoring rules from scratch; JSON import covers that.
- **Sensitive paths** — as specified (built-in list, highlighting, filter); editing the list is postponed — the list is built in.
- **Settings** — history retention, monitor mute list, launch at login, Protection status, Change log. No mode/enrollment, companion, `fence` CLI or per-component debug-log toggles.

### Security model (base §12)

§12.1 authorization and §12.3 "without ES" self-protection as specified. §12.2 (`locked`) is not needed. Threat model §12.4 minus fences, sync and companion channels.

**Read access (author's decision; replaces base run ownership):** history rows carry the UID the process ran as. The daemon serves a caller only activity of processes running under the caller's UID (from the XPC audit token); activity of other users and of root/system processes needs the admin Authorization right, which the host app requests when the user switches the Monitor to "All users". Change log: a user sees entries they made and system entries (protection state, daemon start/stop); the full log needs admin. *(Change-log split is the builder's call.)*

## 5. Milestones

Each milestone ends in something that runs on a real Mac (or VM) end to end.

- **M0 Foundations** — repo layout, Xcode project (host app, daemon, NE extension targets), shared package (model, validation, matcher) with Swift Testing, signing and notarization setup, VM dev-setup guide for system-extension development.
- **M1 Network vertical slice** — daemon (store, snapshot push, XPC with code-signing check and authorization), NE extension (flows, identity, block rules, cached snapshot, aggregator), host app onboarding steps 1–4 and Protection status, a basic Monitor Network tab with live data, JSON import of policies. *First demo: import a policy, watch a host get blocked, kill the daemon, it stays blocked.*
- **M2 Network complete** — `ask` with pause/resume and prompts, SNI parsing + fuzzing, history with ranges, audit-mode network rules, rule from selection (network), Policies window, notifications, audit log + Change log, Uninstall and repair.
- **M3 Files** — Full Disk Access onboarding step, `eslogger` source (decoder fixtures, supervision, degraded health, CPU check under an Xcode build), Files tab, file audit rules, sensitive-path highlighting and filter, rule from selection (files).
- **Release** — notarized DMG on GitHub, README with an architecture write-up aimed at reviewers (component diagram, trust boundaries, how ES slots in). **MVP complete.**

After the MVP: fences (base §6.2, starting with the S1 spike), then M-ES if entitled. The base spec's validation gate still governs server mode and the iOS companion.

## 6. Audit log (replaces base §12.5 for the MVP)

- Daemon-written SQLite table, append-only: the daemon has no code path that updates or deletes rows except retention pruning (90 days, not configurable in the MVP).
- Recorded: policy create / edit (rule additions and removals) / delete / enable / disable / audit ↔ enforce / import; history retention and mute-list changes; extension or filter disabled / re-enabled; Full Disk Access lost / restored; daemon start, clean stop, unclean stop (detected at next start); failed authorizations.
- Entry: sequence number, UTC time, actor (user name + UID from the authorization), action, target, revision before/after, result (`ok | denied | failed`), detail JSON.
- No hash chain: in serverless mode it would not stop a root-capable actor anyway (ADR 0017); it returns with the controller, which can check it.
- Viewed in Settings → Change log (filter by type and date, JSON export).

## 7. Diagnostics (replaces base §13.1)

- All Apple components log with `os.Logger`, subsystem = the app's bundle identifier, one category per component (`app`, `daemon`, `ne`, later `es`).
- User activity (paths, hosts) is logged at `.debug` and as `privacy: .private`.
- Reading: Console.app or `log stream --predicate 'subsystem == "<bundle-id>"'`; the README documents the command and `sudo log collect` for bug reports.
- Export diagnostics in Settings is postponed.

## 8. Robustness (base §13)

As specified for NE, hostile input, Swift traps, bounded memory, crashes, graceful stop, daemon down (extension enforces from its snapshot, buffers deltas in a bounded ring) and `eslogger` supervision. ES, controller and fence items do not apply.

## 9. Testing (base §15)

- Shared package: matcher (globs, `~`, `except`, action order, tie-break), validation (including file rules forced to audit), edit summaries for the audit log.
- Fuzzing: SNI parser, path bytes, policy JSON decoding, `eslogger` line decoder.
- Daemon: store, history bucketing and pruning, snapshot compilation, audit-log entry for every change path, XPC per-method authorization, read scoping by UID (own activity vs. admin "All users").
- NE logic: ask de-duplication and the 10-minute decision cache (expiry, cleared on snapshot change, timeout defaults not cached); responsible-app matching.
- NE: adapter kept thin over pure logic tested with synthetic flows; manual VM script for real flows (block, ask timeout, daemon killed → still enforced).
- `eslogger` decoder fixtures for macOS 15 and 26.
- CI (GitHub Actions, macOS): build, shared-package and daemon unit tests. No Go or Linux jobs.

## 10. Left to the builder

Bundle identifiers and team setup; SQLite access library; exact SwiftUI layout and visuals; log statements; dev workflow for system extensions (VM with SIP off vs. signed builds); the built-in mute list; handling an imported policy whose id already exists; how a rule is labelled in prompts (policy name + rule id is enough); where "would have blocked" counts live once events age out of the 24 h history.

## 11. Repo changes when this design is approved

- ADR 0018 — MVP scope: network first, fences postponed; supersedes the order in ADR 0014.
- ADR 0019 — unified logging for the MVP; supersedes ADR 0016.
- ADR 0020 — audit log without hash chain until the controller; amends ADR 0017.
- ADR 0021 — MVP rule actions `block | ask`, no `user_note`; file rules audit-only; amends ADR 0009.
- Base spec status line points to this document.
