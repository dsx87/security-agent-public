# Security Agent — Design Spec

Date: 2026-10-14
Status: Draft for review

## 1. Purpose

A **simple, unbloated** macOS file/network activity monitor that can also enforce per-process restrictions, plus an iOS companion. The author's motivation is that existing tools were overloaded with features and got in the way. Every feature below is checked against that: if it does not serve "see what apps do, and stop what you don't want", it is deferred.

### Goals

- Show which apps are active and roughly what they do with files and the network (overview table).
- Drill into one app: which files it touched and how (read / write / create / delete / rename / exec), which destinations it talked to, bytes sent/received.
- Enforce policies: per process, deny (or alert on, or ask about) file operations via Endpoint Security and network flows via a Network Extension content filter.
- Policies authored locally in an editor (including "rule from selection" in the monitor) or delivered from a user-hosted SDP controller, kept in sync both ways.
- Work fully offline ("serverless") or with a controller ("server mode").
- iOS companion to view activity and manage policies.

### Non-goals

Kernel extensions, packet capture / deep content inspection, malware detection, MDM features, non-Apple agents, full-text history search/export, enterprise fleet management.

## 2. Platform, distribution, constraints

- **Targets:** macOS 15+ (agent + host app), iOS 18+ (companion). Swift 6 with strict concurrency, SwiftUI. Because of the macOS 15 floor, networking uses `NWConnection`/`NWListener` (not the macOS 26 `NetworkConnection` API).
- **Entitlements:** Endpoint Security client entitlement is Apple-restricted; the author (paid Developer Program member) will request it. NE content-filter entitlement is available to any paid account. Until ES approval, ES development runs in a **macOS VM with SIP disabled** and `systemextensionsctl developer on`.
- App must be installed in `/Applications` to activate system extensions; user must approve the extensions and grant Full Disk Access to the ES extension.
- Distribution: Developer ID signed + notarized. README includes a demo video (others can't run the ES part without the entitlement or SIP off).

## 3. Modes

| | Serverless (default) | Server mode |
|---|---|---|
| Policy source | Local store only | Controller is source of truth; bidirectional sync |
| Signing | None (local store is protected) | Controller signs policy bundles (Ed25519) |
| `locked` policies | Not applicable (cleared on switch) | Supported (cloud-only, read-only locally) |
| iOS companion | Talks to the Mac directly (Mac = mini-controller, §11) | Talks to the controller |
| Import / export | JSON files (same format) | JSON files (same format) |

**Switching modes**
- Serverless → server: local policies are uploaded as unlocked, synced policies.
- Server → serverless: requires admin authentication. If the controller enabled **mode lock**, also requires a controller-issued **unenroll code** or the **recovery code** (§10.6). Last-synced policies become editable local copies (including formerly locked ones).

## 4. Architecture

```
            SDP controller (Go)  ◀── server mode only ──▶  iOS companion
                    ▲  SPA + mTLS: signed bundles ↓, summaries ↑
                    │
 Host app (SwiftUI, menu-bar + windows) ◀─XPC─▶ Agent daemon (root, SMAppService)
   - monitor, policy editor                        - policy store, sync client
   - notifications, "ask" prompts                  - SQLite history (WAL)
   - serverless mini-controller for iOS            - live state, aggregation merge
                                                         │ XPC (daemon is client)
                                     ┌───────────────────┴──────────────────┐
                              ES system extension                    NE system extension
                              - enforcement client                   - NEFilterDataProvider
                              - monitor client                       - matcher, aggregator, ask
                              - matcher, aggregator                  - cached policy snapshot
                              - cached policy snapshot

 Shared Swift package (all Apple targets): Policy model · JSON Schema validation · Matcher ·
 XPC protocols · controller/companion API client · formatting
```

**Component responsibilities**

- **Host app** — a menu-bar app launched at login (`SMAppService.mainApp`); windows (Monitor, Policies) open on demand. Owns everything that needs the user session: notifications, "ask" prompts, Authorization Services prompts (Touch ID / admin password), and the serverless mini-controller listener. Never enforces anything.
- **Agent daemon** — root LaunchDaemon registered via `SMAppService.daemon`. The always-on hub: policy store, mode/enrollment state, sync with the controller, history database, merging deltas from both extensions, serving the host app. Never on a deadline-critical path.
- **ES system extension** — enforcement and file/process monitoring. Keeps an on-disk cached policy snapshot so enforcement survives daemon restarts.
- **NE system extension** — network flow monitoring and enforcement. Same snapshot caching.
- **Two extensions, not one:** failure isolation (an ES crash doesn't drop network filtering), independent activation (NE works before ES approval), and lean deadline-critical processes.

**IPC**
- The daemon is the XPC **client** of both extensions, connecting to their declared Mach services (`NSEndpointSecurityMachServiceName`, `NEMachServiceName`), avoiding sandbox mach-lookup exceptions in the NE extension. Connections are bidirectional (exported objects on both sides) so extensions push deltas.
- The host app connects to the daemon's Mach service.
- **Every XPC listener validates the peer's code-signing requirement** (team ID + bundle identifier) before accepting.

## 5. Policy model

Format: JSON, validated by a versioned **JSON Schema** (`schema/policy.v1.json`) shared by Swift and Go. Example:

```json
{
  "schema_version": 1,
  "id": "6f1c2e0a-…",
  "name": "Slack: no finance docs, no trackers",
  "revision": 7,
  "enabled": true,
  "locked": false,
  "origin": "remote",
  "acknowledge_platform": true,
  "target": {
    "match": [
      { "signing_id": "com.tinyspeck.slackmacgap", "team_id": "BQR82RBBHL" },
      { "signing_id": "com.apple.curl", "platform": true },
      { "path": "/opt/tools/unsigned-bin", "cdhash": "a1b2…" }
    ]
  },
  "file_rules": [{
    "id": "r1",
    "paths": ["~/Documents/finance/**"],
    "except": ["~/Documents/finance/public/**"],
    "ops": ["read", "write", "create", "delete", "rename"],
    "action": "block",
    "user_note": { "mode": "banner", "message": "Finance data is restricted" }
  }],
  "network_rules": [{
    "id": "r2",
    "dest": { "hosts": ["*"], "cidrs": [], "ports": [], "protocol": "any" },
    "except": { "hosts": ["*.slack.com", "*.slack-edge.com"] },
    "direction": "outbound",
    "action": "ask",
    "ask": { "timeout_s": 30, "default": "block" },
    "user_note": { "mode": "alert" }
  }],
  "perimeter": null
}
```

### Fields

- `id` (UUID), `name`, `enabled`.
- `acknowledge_platform` — boolean, default `false`; required to be `true` when any `target.match` entry has `platform: true` (§12.3).
- `revision` — integer, incremented on each accepted change; used for sync and conflicts.
- `locked` — server mode only; controller-owned (§12.2). `origin` — `local` | `remote`, display only.
- `target.match` — list; a process matches the policy if it matches **any** entry. Entry kinds:
  - `signing_id` + `team_id` (third-party signed code),
  - `signing_id` + `platform: true` (Apple platform binaries),
  - `path` + optional `cdhash` (unsigned/ad-hoc code; the editor encourages pinning `cdhash`).
- `file_rules[]`:
  - `paths`, `except` — glob patterns (`*` within a component, `**` across components). `~` expands to the home directory of the user the process runs as.
  - `ops` ⊆ `read | write | create | delete | rename | exec`.
  - `action` — `block` | `alert`. (`ask` is rejected by the schema for file rules.)
- `network_rules[]`:
  - `dest.hosts` — case-insensitive patterns with label wildcards (`*.example.com`); `"*"` matches every flow, including flows with unknown hostname.
  - `dest.cidrs`, `dest.ports` (empty = any), `dest.protocol` — `tcp | udp | any`.
  - `except` — same shape as `dest` (hosts / cidrs / ports).
  - `direction` — `outbound | inbound | any`.
  - `action` — `block | alert | ask`; `ask` requires `ask.timeout_s` (5–120) and `ask.default` (`block | allow`).
- `user_note` — `{ mode: "silent" | "banner" | "alert", message?: string (≤ 200 chars) }`. `silent` = record only; `banner` = rate-limited notification; `alert` = persistent notification requiring a click.
- `perimeter` — reserved for future SDP access grants; must be `null` in schema v1.

### Evaluation

1. Default **allow**.
2. For an event, collect rules from all enabled policies whose target matches the process and whose criteria match the event (and no `except` matches).
3. Strongest action wins: `block` > `ask` > `alert` > allow.
4. Notification uses the `user_note` of the winning rule (ties: first by policy name, then rule id — deterministic).

### ES operation mapping

| op | ES events |
|---|---|
| read | `AUTH_OPEN` with `FREAD`; `AUTH_CLONE` (source) |
| write | `AUTH_OPEN` with `FWRITE`; `AUTH_TRUNCATE` |
| create | `AUTH_CREATE`; `AUTH_LINK` (destination); `AUTH_CLONE` (destination) |
| delete | `AUTH_UNLINK` |
| rename | `AUTH_RENAME` (matches if source **or** destination matches) |
| exec | `AUTH_EXEC` (path of the executed file) |

`AUTH_OPEN` is answered with `es_respond_flags_result`, so a rule can deny write while allowing read on the same open.

### Known limits (documented, shown in the editor where relevant)

- No write enforcement after open: already-open descriptors and memory-mapped writes are not stopped.
- Host rules depend on a known hostname; apps connecting by raw IP are only matched by `cidrs` (editor shows a warning on host-only rules).
- Rules apply to the matched process only, not its children (deferred, §17).
- Established network flows are not re-evaluated when a policy changes; new flows are.

## 6. ES system extension

- **Two ES clients in one extension:**
  - *Enforcement client* — subscribes to the AUTH events in §5; uses **inverted muting** so only processes targeted by some enabled policy deliver events. Self-protection rules (§12.3) are also enforced here.
  - *Monitor client* — subscribes to `NOTIFY_EXEC/FORK/EXIT` (process table) and `NOTIFY_OPEN`, `NOTIFY_CLOSE` (with `modified`), `NOTIFY_CREATE`, `NOTIFY_UNLINK`, `NOTIFY_RENAME` for all processes, minus a configurable mute list of noisy system paths and processes. Our own processes are muted in both clients.
- **Process identity** comes directly from `es_process_t` (signing ID, team ID, cdhash, platform flag) and is cached per audit token at exec; no code-signing API calls on the decision path.
- **Decision path rules** (crash/deadline safety, §13): in-memory only; no disk, network, XPC, directory-service or code-signing calls. A watchdog responds with the safe default before `deadline` minus a margin. Allowed results are cached via the ES response cache; `es_clear_cache` is called on every policy snapshot change.
- **Aggregator** — key `(process identity, path, op)` → count, first/last seen, verdict. Capped per process (top N paths + an "other" bucket) and globally. Flushes deltas to the daemon every 1 s; `block` events are sent immediately and individually.
- **Responsible-app grouping**: uses the responsible-process information ES provides where available, falling back to bundle-path heuristics.

## 7. NE system extension

- `NEFilterDataProvider` (socket flows).
- `handleNewFlow`: look up process identity by the flow's audit token in an in-memory cache. On a **cache miss**, `pause()` the flow, resolve identity (`SecCode` lookup) off the callback, cache it, then evaluate and `resumeFlow(_:with:)` — reusing the ask machinery. On a hit, evaluate rules directly:
  - allow → allow verdict with `statisticsReportFrequency` set, so byte counts arrive via `handle(_ report:)`;
  - block → drop;
  - ask → `pause()` the flow, send an ask request to the daemon → host app; `resumeFlow(_:with:)` on answer or on timeout with `ask.default`. If the host app is not running, `ask.default` applies after the timeout.
- **Hostname**: `remoteHostname` when present; otherwise, only if hostname is needed (a host rule could apply, or for display), peek the first outbound bytes and parse the TLS ClientHello SNI with a bounds-checked parser (fuzzed). Otherwise IP only.
- **Attribution**: records both the source process and the responsible app (e.g. browser networking helpers grouped under the browser).
- **Aggregator** — key `(process, host|ip, port, protocol, direction)` → bytes up/down, flow count, verdict. Same flush rules as ES.
- Graceful shutdown in `stopFilter(with:completionHandler:)` flushes before completing.

## 8. Agent daemon

- **Policy store** in `/Library/Application Support/` under the app's bundle identifier (chosen in M0), root-owned, `0600`:
  - serverless: local policy documents;
  - server mode: the last signed bundle bytes (re-verified on every load; on failure discard and re-fetch), the local edit log/overlay (§10.4), conflicted copies (drafts).
- **Policy snapshots** — compiled, validated policy set pushed to both extensions on change; extensions persist it in their containers.
- **History** — SQLite (WAL), committed per incoming batch:
  - 1-minute buckets per `(process, item)` (item = file path+op or destination tuple),
  - individual records for every `block`/`ask` decision and for protection-gap events,
  - retention default 24 h, configurable 1–72 h; pruning runs periodically.
- **Live state** — in-memory current window for the Monitor's "Live" view.
- **Host app API** — snapshot + 1 Hz deltas while subscribed; range queries (Live / 5 m / 1 h / 24 h); policy CRUD (requires authorization, §12.1); "test policy against history"; notification and ask relay.
- **Server mode** — sync client (§10), telemetry upload of 5-minute summaries, offline backlog ≤ 24 h (oldest dropped first).

## 9. Host app (macOS UI)

### Monitor window (layout A: table + bottom inspector)
- Toolbar: filter field, `All · Active · Blocked` segment, time range (`Live`, `5 m`, `1 h`, `24 h`).
- Overview table, one row per app (helpers grouped): app icon/name, files R/W/Del counts, net ↑/↓ bytes, distinct destinations, blocked count, activity sparkline.
- Bottom inspector for the selected app, resizable, tabs:
  - **Files** — path, ops, count, last seen, verdict;
  - **Network** — destination (host or IP), port/proto, direction, ↑/↓ bytes, flows, verdict;
  - **Process info** — signing identity, team, path, cdhash, PIDs, matched policies.
- **"+ Rule from selection"** on a file or destination row opens a prefilled sheet: scope (this file / this folder `**` / custom pattern; or this host / domain wildcard / IP / CIDR), operations, action, notify mode + message, target policy (existing for this app or new). Shows how many events in history the rule would have matched. Saving requires authorization.

### Policy editor window
- Sidebar list with status: remote, 🔒 locked, local pending sync ⏳, ⚠️ conflicted copy (draft, not enforced, with "Resubmit").
- Detail: header (name, enabled, revision, origin), **Applies to** (pick running app, drag an `.app`, or manual entry; signing info filled automatically), **File rules**, **Network rules** (with the raw-IP warning), **Test this policy** (replay history against the draft).
- Toolbar: mode + sync status, New, Import…, Export….
- Locked policies open read-only. Save requires authorization.

### Notifications and prompts
- Delivered per winning rule's `user_note`. `banner` is rate-limited to 1 per (process, rule) per 60 s, with a grouped count.
- Ask prompt: app, destination, rule message, Allow / Block, countdown to the default.

### Settings
- Mode and enrollment (paste enrollment token; show recovery code once), history retention, monitor mute list, companion access (serverless pairing), launch at login.

## 10. Server mode: sync and SDP protocol

### 10.1 Enrollment
- Admin creates a one-time, short-lived **enrollment token** with the controller CLI (string or QR) containing: controller address, SPA port, TLS port, controller TLS certificate fingerprint, controller policy-signing public key, role (`agent` | `operator`), expiry.
- Device generates a non-exportable key (Mac: System keychain, held by the daemon; iOS: Secure Enclave) and sends a CSR + token over TLS pinned to the token's fingerprint.
- Controller returns: `device_id`, client certificate, per-device SPA key; for `agent` also a **recovery code** (shown once in the Mac UI; the daemon stores only its hash).

### 10.2 Connection: SPA → mutual TLS
- **SPA**: one UDP datagram `{device_id, timestamp, nonce, HMAC-SHA256(spa_key, …)}`. Rejected if outside ±30 s or nonce seen before.
- A valid SPA allowlists the source IP for 30 s. The TCP listener closes connections from non-allowlisted IPs before the TLS handshake (userspace "closed port"; optional nftables integration documented for true invisibility).
- Then **TLS 1.3, mutual**, client certificate required, server certificate pinned.
- A **WebSocket** carries change notifications (`policies_changed {set_revision}`, `unenroll`); data uses REST. On disconnect: backoff → new SPA → reconnect. Safety-net poll every 15 min.

### 10.3 Signed policy bundles
- `{device_id, set_revision, issued_at, policies[]}` signed with the controller's Ed25519 policy-signing key (separate from its TLS key). The signature covers the exact transmitted bytes; no canonicalization.
- Accepted only if signature valid, `device_id` matches, and `set_revision` > current (anti-rollback).
- Bundles never expire: when the controller is unreachable, the last bundle stays enforced (never fail open).

### 10.4 Local edits in server mode
- Each edit is recorded as `{op_id, policy_id, base_revision, additions[], removals[]}`. An edit is decomposed at rule level:
  - **Additions** (new rules, new target matchers, a modified rule's new version) take effect immediately as a local overlay.
  - **Removals / loosening** (deleting or disabling a rule or policy, `block`→`alert`/`ask`/allow, adding or widening `except`, removing target matchers, the old version of a modified rule) remain enforced until the controller accepts.
  - While pending, both old and new versions are enforced; deny wins, so the device is never less protected than before the edit.
- On connect, the log is sent. Per op the controller:
  - accepts (if `base_revision` is current), increments revision;
  - **conflict** (policy changed since `base_revision`): controller version wins; the device keeps the local version as a **conflicted copy** (draft, not enforced) for the user to resubmit or discard;
  - rejects changes to locked policies (the daemon already prevents these; the controller re-checks).
- The controller replies with a new signed bundle that replaces the overlay. If the controller rejects offline additions, the controller's state is enforced — it is the authority.

### 10.5 Telemetry
- 5-minute summaries (same shape as history buckets). Offline backlog ≤ 24 h, oldest dropped first.

### 10.6 Leaving server mode / mode lock
- Controller setting **mode lock** (per device). With mode lock on, leaving server mode requires one of:
  - **Unenroll code**: `{device_id, nonce, expires}` signed with the controller's policy-signing key, verified offline by the daemon against the key pinned at enrollment (typically read off the iOS companion);
  - **Recovery code**: verified against the stored hash, offline.
- With mode lock off, admin authentication suffices.
- Documented last resort: booting to Recovery and disabling SIP cannot be prevented.

### 10.7 Controller (Go, example implementation)
- Single binary + Docker image; SQLite storage; Ed25519 signing key and TLS key in files (`0600`).
- Admin CLI (`sdpctl`): create enrollment tokens (prints QR in terminal), list devices, edit/copy policy sets, toggle mode lock, issue unenroll codes.
- REST + WebSocket API used by Mac agents and iOS operators (operator role: read device list, summaries, blocked feed; policy CRUD incl. lock/unlock; issue unenroll codes).
- v1: one policy set per device; "copy policy set from device X" helper.

## 11. Serverless companion channel (Mac as mini-controller)

- Enabled in Settings ("Companion access"); the **host app** (user-level, never the root daemon) runs an `NWListener`, advertised via Bonjour; a manual address is supported for remote access over the user's own VPN (WireGuard, Tailscale).
- **Pairing** (requires admin authorization on the Mac): the Mac shows a QR code with a random 256-bit pairing secret, the Mac's certificate fingerprint and address. The phone sends its Secure-Enclave-backed public key, authenticated with the pairing secret; the Mac records it as an `operator`. No passcode-derived TLS-PSK.
- Transport: **TLS 1.3 with mutually pinned certificates**.
- API: the same companion API as the controller (same Swift client on iOS), subset relevant to one device: activity (1-minute buckets from local history), blocked feed, policies CRUD. Policy changes go through the daemon with the authorization granted at pairing time.
- iOS needs `NSLocalNetworkUsageDescription` and `NSBonjourServices`.

## 12. Security model

### 12.1 Authorization of local changes
- Policy edits, mode switches, pairing and settings that weaken protection require an **Authorization Services** right (admin; Touch ID supported). The host app obtains it and passes the external form; **the daemon verifies the right** — the UI is never trusted.

### 12.2 `locked`
- Controller-owned. The daemon rejects any local change to a locked policy, including changing `locked`, and rejects local attempts to set `locked` on any policy. Signed bundle bytes are re-verified on load, so on-disk tampering is detected.

### 12.3 Self-protection (ES)
- Deny modification/deletion of the agent's binaries, app bundle, policy store, history and settings by any process other than the daemon.
- Updating or uninstalling the app (manual in v1) goes through an authorized "Prepare for update / uninstall" action that suspends self-protection for a short window (§12.1); with mode lock on it also requires an unenroll or recovery code to uninstall.
- Deny `AUTH_SIGNAL` (terminating signals) and `AUTH_PROC_SUSPEND_RESUME` targeting agent processes from non-agent processes.
- Policies that target platform binaries (`platform: true`) must set `acknowledge_platform: true` (schema-enforced; the editor shows a warning), to avoid bricking the system with rules on core OS processes.

### 12.4 Threat model
- In scope: user-level malware, non-admin users, accidental edits, network attackers against sync/companion channels, tampering with on-disk policy files.
- Out of scope: attackers with kernel access, or local admins with physical access willing to boot to Recovery and disable SIP; compromise of the user-hosted controller itself (the controller is the policy authority by design).

## 13. Robustness and error handling

- **ES deadlines**: in-memory decisions only; watchdog default response before the deadline; ES response cache; own processes muted; no calls into services that may themselves trigger AUTH events (directory services, code-signing, XPC, disk).
- **NE**: no slow work in `handleNewFlow`; identity cache misses and ask both use pause/resume.
- **Hostile input**: SNI parser bounds-checked and fuzzed; paths handled as raw bytes (invalid UTF-8 tolerated, displayed escaped).
- **Swift traps avoided**: no force-unwraps on external data, checked indexing, `UInt64` saturating counters. Swift 6 strict concurrency for data races.
- **Bounded memory**: every cache/aggregator capped with eviction.
- **Crashes**: system relaunches extensions. Loss bound ≈ 1 s of aggregated counts; block decisions are never lost (sent immediately). Each restart is recorded as a **protection-gap** event and shown in the Monitor and companion.
- **Graceful stop**: NE `stopFilter` and ES `SIGTERM` handler (dispatch signal source) flush before exit.
- **Daemon down**: extensions keep enforcing from their cached snapshot and buffer deltas in a bounded ring; replay on reconnect.
- **Controller down**: last signed bundle enforced; edits queue (§10.4); telemetry backlog bounded.

## 14. iOS companion

- Server mode: enrolls as `operator` with the controller (QR scan). Serverless: pairs with a Mac (§11). Face ID to open.
- Screens: Devices (online/last seen, mode lock, sync revision, recent protection gaps) → Device activity (overview table → app detail with Files / Network, read-only) → Blocked feed; Policies (view/edit/create, lock/unlock in server mode) using the shared model, validation and matcher (preview of what a rule matches); Unenroll code (server mode, mode-locked Macs).
- Not in v1: push notifications, answering "ask" prompts remotely, on-device network log, CloudKit relay.

## 15. Testing

- **Shared package (Swift Testing)**: matcher (globs, `~`, `except`, action order, tie-break), schema validation, edit decomposition into additions/removals, bundle signature verification and anti-rollback, `user_note` handling.
- **Cross-language conformance**: golden JSON fixtures (valid/invalid policies, bundles, edit logs with expected outcomes) run by both Swift and Go test suites.
- **Fuzzing**: SNI parser, path-byte handling, policy JSON decoding.
- **Extensions**: ES/NE adapters kept thin over pure logic (event → decision, aggregation) tested with synthetic events. VM integration script: a signed test binary performs reads/writes/deletes/renames on protected paths and network calls to chosen hosts; assertions on verdicts and recorded history. Decision-latency benchmark (p99) against the ES deadline.
- **Daemon**: store, history bucketing/pruning, snapshot compilation; sync client against the Go controller in Docker (conflicts, locked policies, replayed SPA/bundles, mode lock, unenroll and recovery codes).
- **Go controller**: unit + integration tests (SPA replay window, mTLS, signing).
- **CI (GitHub Actions)**: macOS — build, shared-package and app unit tests; Linux — Go tests and conformance fixtures. ES/NE integration is a documented manual VM run (needs SIP off).

## 16. Milestones (each gets its own implementation plan)

- **M0 Foundations** — repo, Xcode project + shared package (model, schema, matcher) with tests, VM dev-setup guide.
- **M1 Network first** — NE extension, daemon (store, history, XPC), Monitor UI network-only. Demo-able without the ES entitlement.
- **M2 Endpoint Security** — ES extension (monitor + enforcement + self-protection), Files tab.
- **M3 Editor** — policy editor, rule from selection, test against history, import/export, notifications, ask prompts. **Serverless v1 complete.**
- **M4 Server mode** — Go controller, enrollment, SPA, mTLS, sync with offline overlay, telemetry, mode lock.
- **M5 iOS companion** — controller transport + Mac mini-controller transport and pairing.

## 17. Deferred

CloudKit relay for the companion · SDP perimeter grants (`perimeter`) · rules inherited by child processes · push notifications · remote "ask" answers · device groups / shared policy sets · signing-key rotation · on-device iOS network log (packet tunnel) · controller web UI.
