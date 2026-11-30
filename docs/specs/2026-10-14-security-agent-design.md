# Security Agent — Design Spec

Date: 2026-10-14
Status: rev 8. MVP scope and changes: [`2026-11-30-mvp-design.md`](2026-11-30-mvp-design.md); this spec remains the reference for postponed features.
Decisions and their reasons: [`docs/decisions/`](../decisions/README.md).

## 1. Purpose

A **simple, unbloated** macOS file/network activity monitor that can also enforce per-process restrictions, plus an iOS companion. The author's motivation is that existing tools were overloaded with features and got in the way. Every feature below is checked against that: if it does not serve "see what apps do, and stop what you don't want", it is deferred.

**Positioning:** *see and fence what your tools, dependencies and AI agents do.* Primary audience: Mac developers who run package managers and AI coding agents (supply-chain incidents such as Shai-Hulud, Nx "s1ngularity", GlassWorm and the LiteLLM PyPI compromise all hit this toolchain). Secondary: privacy-minded prosumers. The policy controller and iOS companion are optional layers, not the pitch.

### Goals

- Show which apps are active and roughly what they do with files and the network (overview table).
- Drill into one app: which files it touched and how (read / write / create / delete / rename / exec), which destinations it talked to, bytes sent/received.
- Enforce policies: per process, deny (or alert on, or ask about) network flows via a Network Extension content filter, and file operations via **fenced runs** (commands launched inside a generated macOS sandbox profile, covering the whole process tree) — and system-wide via Endpoint Security once the entitlement is granted.
- Fenced runs produce a per-run report ("what did this `npm install` / agent session do"), with presets for package installers and AI coding agents.
- Policies authored locally in an editor (including "rule from selection" in the monitor) or delivered from a user-hosted controller, kept in sync both ways.
- Work fully offline ("serverless") or with a controller ("server mode").
- iOS companion to view activity and manage policies.

### Non-goals

Kernel extensions, packet capture / deep content inspection, malware detection, MDM features, non-Apple agents, full-text history search/export, enterprise fleet management.

## 2. Platform, distribution, constraints

- **Targets:** macOS 15+ (agent + host app), iOS 18+ (companion). Swift 6 with strict concurrency, SwiftUI. Because of the macOS 15 floor, networking uses `NWConnection`/`NWListener` (not the macOS 26 `NetworkConnection` API).
- **Entitlements:** NE content-filter entitlement is available to any paid account. The Endpoint Security client entitlement is Apple-restricted; the author will request it now, but **ES development is deferred** until approval (and cancelled if denied). Nothing in v1 requires the ES entitlement or SIP changes: file monitoring uses `eslogger`, file enforcement uses fenced runs (§6).
- App must be installed in `/Applications` to activate the NE system extension. The user approves the daemon, the extension and the filter, and grants Full Disk Access to the agent daemon (needed by `eslogger`); all of this is driven by the host app (§4.1).
- The host app and `fence` launcher are **not** App-Sandboxed (a sandboxed process cannot launch arbitrary commands), so Mac App Store distribution is not planned.
- Distribution: Developer ID signed + notarized.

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
              Controller (Go)  ◀── server mode only ──▶  iOS companion
                    ▲  mTLS: signed bundles ↓, summaries ↑
                    │
 Host app (SwiftUI, menu-bar + windows) ◀─XPC─▶ Agent daemon (root, SMAppService)
   - monitor, policy editor                        - policy store, sync client
   - notifications, "ask" prompts                  - SQLite history (WAL)
   - serverless mini-controller for iOS            - live state, aggregation merge
                                                         │
              ┌───────────────────────┬──────────────────┼────────────────────────┐
     fence CLI (user-level)      eslogger (spawned     NE system extension     ES system extension
     - C exec helper applies      by daemon; file +    - NEFilterDataProvider  (only if entitled;
       sandbox profile            process events)      - matcher, aggregator,    replaces eslogger)
     - local proxy (per run)                             ask, cached snapshot
     - XPC to daemon

 Shared Swift package (all Apple targets): Policy model · JSON Schema validation · Matcher ·
 XPC protocols · controller/companion API client · formatting
```

**Component responsibilities**

- **Host app** — a menu-bar app launched at login (`SMAppService.mainApp`); windows (Monitor, Policies) open on demand. Owns everything that needs the user session or acts on the app's own bundle: installation, activation and repair (§4.1), notifications, "ask" prompts, Authorization Services prompts (Touch ID / admin password), and the serverless mini-controller listener. Never enforces anything.
- **Agent daemon** — root LaunchDaemon registered via `SMAppService.daemon`. The always-on hub: policy store, mode/enrollment state, sync with the controller, history database, merging deltas from both extensions, serving the host app. Never on a deadline-critical path. Cannot install or re-enable components itself: it detects and reports, the host app repairs (§4.1).
- **Activity sources and file enforcers** (§6) — two separate daemon-side protocols. `eslogger` is a source (v1); fenced runs are an enforcer for launched process trees (v1); the ES system extension, conditional on the entitlement, is both (system-wide).
- **NE system extension** — network flow monitoring and enforcement. Keeps an on-disk cached policy snapshot so enforcement survives daemon restarts.
- **ES as a separate extension (when built):** failure isolation (an ES crash doesn't drop network filtering), independent activation, and lean deadline-critical processes.

**IPC**
- The daemon is the XPC **client** of both extensions, connecting to their declared Mach services (`NSEndpointSecurityMachServiceName`, `NEMachServiceName`), avoiding sandbox mach-lookup exceptions in the NE extension. Connections are bidirectional (exported objects on both sides) so extensions push deltas.
- The host app and the `fence` CLI connect to the daemon's Mach service.
- **Every XPC listener validates the peer's code-signing requirement** before accepting: team ID + bundle identifier for app components; team ID + signing identifier for the `fence` CLI, which has no bundle (`setCodeSigningRequirement`).
- The daemon also **authorizes per method**: caller UID from the audit token, run ownership (a user can only see and close their own runs), and the Authorization right for mutating methods (§12.1).

### 4.1 Installation and activation (host app)

Every install step is performed by the host app. The APIs act on the calling app's own bundle and need the user session, so the root daemon cannot do them.

**First-run onboarding** (one guided screen per step, each showing its current state). Steps 1, 2, 5 and 6 ship in M1; steps 3 and 4 ship with the network extension in M2.
1. **Location** — verify the app runs from `/Applications`; otherwise offer to move it.
2. **Daemon** — `SMAppService.daemon(plistName:).register()`. If the status is `requiresApproval`, open System Settings → Login Items & Extensions (`SMAppService.openSystemSettingsLoginItems()`).
3. **NE system extension** — `OSSystemExtensionRequest.activationRequest` for the extension embedded in `Contents/Library/SystemExtensions`; the user approves it in System Settings.
4. **Filter** — `NEFilterManager.shared()`: `loadFromPreferences`, set the provider configuration (`filterSockets = true`, `filterDataProviderBundleIdentifier` = the NE extension's identifier) and `isEnabled = true`, then `saveToPreferences`. The system shows its "filter network content" prompt.
5. **Full Disk Access** for the daemon (needed by `eslogger`) — a manual step: the user adds the daemon with "+" in System Settings → Privacy & Security → Full Disk Access (the daemon carries an embedded Info.plist so it shows with a name). The daemon reports when access is confirmed. A LaunchDaemon cannot trigger the prompt itself. Whether the daemon's grant covers the `eslogger` child is verified in S1; if it does not, onboarding instead instructs the user to add `/usr/bin/eslogger` itself to Full Disk Access, which is Apple's documented setup for running `eslogger` from a launch daemon (`man eslogger`).
6. **`fence` CLI** — always shipped inside the app bundle (`Contents/MacOS/fence`); this step only adds it to `PATH` (optional).

**Updates** — on launch after an update, the host app submits the activation request again; the delegate answers `actionForReplacingExtension` with `.replace`. The daemon registration is checked and repeated if needed.

**Uninstall** — an "Uninstall" action in the host app. First it asks the daemon (authorized, §12.1) to delete its root-owned data: policy store, history, diagnostic logs and — unless the user chooses to keep it — the audit log. Then it runs `deactivationRequest` for the extension, `removeFromPreferences` for the filter configuration and `unregister()` for the daemon. With mode lock on, an unenroll or recovery code is asked for (§10.6); in v1 this check is advisory, because without ES nothing stops the user from deleting the app (§12.3).

**Health and repair** — after setup, enforcement does not depend on the host app running. The daemon detects problems and reports them; the host app repairs them:
- the NE extension reports `stopFilter` and its reason (filter disabled or configuration removed by the user) to the daemon before stopping; the daemon also notices when it cannot reach the extension's Mach service. Either is recorded as a protection-gap event;
- **Protection status** (§9) and the menu-bar icon show each step's state; the host app checks the extension (`OSSystemExtensionRequest.propertiesRequest`) and filter configuration at launch and offers **Re-enable**, which needs the user's approval again.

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
      { "path": "/opt/tools/unsigned-bin", "cdhash": "a1b2…" },
      { "fence": "ai-agent" }
    ]
  },
  "file_rules": [{
    "id": "r1",
    "paths": ["~/Documents/finance/**"],
    "except": ["~/Documents/finance/public/**"],
    "ops": ["read", "write", "create", "delete", "rename"],
    "action": "block",
    "audit": false,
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
  }]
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
  - `path` + optional `cdhash` (unsigned/ad-hoc code; the editor encourages pinning `cdhash`),
  - `fence` + label — applies to every process of a fenced run launched with that label (§6.2). Signature/path entries apply system-wide; `fence` entries apply only inside fences.
- `file_rules[]`:
  - `paths`, `except` — glob patterns (`*` within a component, `**` across components). `~` expands to the home directory of the user the process runs as.
  - `ops` ⊆ `read | write | create | delete | rename | exec`.
  - `action` — `block` | `alert`. (`ask` is rejected by the schema for file rules.)
- `network_rules[]`:
  - `dest.hosts` — case-insensitive patterns with label wildcards (`*.example.com`); `"*"` matches every flow, including flows with unknown hostname.
  - `dest.cidrs`, `dest.ports` (empty = any), `dest.protocol` — `tcp | udp | any`.
  - `except` — same shape as `dest` (hosts / cidrs / ports).
  - `direction` — `outbound | inbound | any`.
  - `action` — `block | alert | ask`; `ask` requires `ask.timeout_s` (5–60; a paused connection blocks the client's `connect()`, and most clients give up after 30–75 s) and `ask.default` (`block | allow`). `ask` applies to TCP flows only: a UDP flow matching an `ask` rule gets `ask.default` immediately (the system drops a paused UDP flow after 10 s).
- `audit` — boolean on every file and network rule; absent = `false` (enforce). An audit rule is evaluated normally but **never changes the outcome**: the event is allowed and recorded as **"would have blocked"** (or "would have asked"). New rules created in the editor, from "+ Rule from selection", or on the iOS companion default to `audit: true` with `user_note.mode: "silent"`; built-in fence presets ship enforcing.
- `user_note` — `{ mode: "silent" | "banner" | "alert", message?: string (≤ 200 chars) }`. `silent` = record only; `banner` = rate-limited notification; `alert` = persistent notification requiring a click.

### Evaluation

1. Default **allow**.
2. For an event, collect rules from all enabled policies whose target matches the process and whose criteria match the event (and no `except` matches).
3. Audit rules are evaluated separately: each matching audit rule records a "would have blocked/asked" decision but takes no part in step 4.
4. Among enforcing rules, the strongest action wins: `block` > `ask` > `alert` > allow.
5. Notification uses the `user_note` of the winning rule (ties: first by policy name, then rule id — deterministic). Audit decisions notify only if their `user_note.mode` is not `silent`.
6. Mechanism notes: the NE extension and the fence proxy evaluate audit rules inline; audit file rules are **left out of fence sandbox profiles** and evaluated by the daemon against activity from the `ActivitySource` (so file audit inside fences needs `eslogger` or ES).

### Enforcement mapping by mechanism

| Rule | NE extension | Fenced run | ES extension (conditional) |
|---|---|---|---|
| network `block` / `alert` | ✓ | ✓ (fence proxy; NE records only) | — |
| network `ask` | ✓ (TCP only) | ✓ (proxy waits for the answer) | — |
| file `block` | — | ✓ (sandbox profile; policies targeting the run's fence label only) | ✓ |
| file `alert` | — | recorded via `eslogger` | ✓ |

Without ES, file rules in signature- or path-targeted policies are **not enforced** in v1: they are evaluated against `eslogger` activity and recorded as *would have blocked* only. The editor marks them "not enforced until Endpoint Security".
| scope | process | whole launched process tree | process |

### Sandbox profile mapping (fenced runs)

| op | SBPL operation |
|---|---|
| read | `file-read-data` (metadata stays readable so listing/`stat` keep working) |
| write | `file-write-data` |
| create | `file-write-create` |
| delete | `file-write-unlink` |
| rename | `file-write-unlink` on the source / `file-write-create` on the destination |
| exec | `process-exec` |

Because rename has no SBPL operation of its own, inside fences `create`, `delete` and `rename` collapse: a rule with any of them is compiled as all three (the editor shows this). Other operations: truncate and metadata writes count as `write`; hard links and clones of a read-denied file are denied (verified), and creating a link or clone inside a denied folder counts as `create`; `exchangedata`/swap renames count as `rename`; descriptors opened before the sandbox was applied are not covered (`fence` opens none).

Profiles start from `(allow default)` plus the containment baseline (§6.2). Each `block` rule becomes one `deny` whose filter carries its own exceptions — e.g. `(deny file-read-data (require-all (subpath A) (require-not (subpath A/public))) (with message "run:<id> rule:<id>"))` — so an `except` never reopens a path denied by another rule or policy (globs compile to `subpath` / `regex`). Paths are canonicalized at compile time: glob prefixes go through `realpath` (`/tmp` → `/private/tmp`, verified; symlinked folders resolved), and `~` and the working directory are passed as canonical profile parameters. Exact operation names, the `/Users` firmlink, iCloud folders and cross-policy overlap are S1 acceptance tests.

### ES operation mapping (conditional milestone)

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
- IP/CIDR rules always match. Host rules match only when the hostname is known (`remoteHostname` for Network.framework/URLSession apps, or TLS SNI); otherwise the flow is matched by IP only, so a host-only rule cannot match it (editor shows a warning on host-only rules).
- Outside fences, rules apply to the matched process only, not its children (system-wide subtree rules need ES; §17). Inside a fence the whole launched tree is covered.
- Fences cover only commands launched through `fence`; GUI apps started by Launch Services (Finder, Dock) do not inherit the sandbox. Fence-specific limits (delegated work, nested sandboxes, per-run profiles, system-wide network policies) are listed in §6.2.
- `ask` holds TCP flows only; UDP gets the rule's default at once.
- Without ES, file rules apply only inside fences; elsewhere they are audit-only (see the enforcement mapping above).
- Connections to localhost are neither shown nor enforced by the NE extension; inside fences the proxy handles them.
- Established network flows are not re-evaluated when a policy changes; new flows are.
- The network filter can be turned off in System Settings (Network → Filters) or the extension removed. The daemon detects this and records a protection gap; only the host app can re-enable it, with the user's approval (§4.1).

## 6. Activity sources and file enforcers

Two separate protocols, each with one job. The daemon combines them; the shared aggregation code (key `(process identity, path, op)` → count, first/last seen, verdict; capped per process and globally; 1 s delta flush; `block` events immediate) consumes the output of both.

- **`ActivitySource`** — reports what happened: start/stop, health (`ok | degraded | stopped`), and a stream of normalized process events (exec/fork/exit with identity) and file events (path, op, process).
- **`FileEnforcer`** — blocks file operations: start/stop, health, `coverage` (`systemWide` or `launchedTrees`), `apply(snapshot)` to receive the compiled policy set, and a stream of **decision events** (blocked operation, rule id, process/run) that feed the same aggregation as activity.

| Implementation | `ActivitySource` | `FileEnforcer` | Requires |
|---|---|---|---|
| `eslogger` (v1) | ✓ file + process events, all processes | — | root daemon + Full Disk Access, macOS 13+ |
| Fenced runs (v1) | — | ✓ `launchedTrees`; decisions from the sandbox denial log | nothing extra (user-level) |
| ES extension (M-ES) | ✓ (replaces `eslogger`) | ✓ `systemWide`, plus self-protection | ES entitlement |

Network is handled separately by the NE extension (§7) and the fence proxy (§6.2). A **Protection status** panel lists the active source, the active enforcers with their coverage, and any degraded state or gaps.

### 6.1 `eslogger` activity source (v1)
- The daemon spawns `/usr/bin/eslogger` with the events `exec fork exit open close create unlink rename btm_launch_item_add` and JSON output, reading one JSON object per line. Candidate events, kept if S1 shows the cost is acceptable: `write truncate link clone copyfile uipc_connect xpc_connect`.
- Needs Full Disk Access for the responsible process, granted to the daemon during onboarding (§4.1); coverage of the spawned `eslogger` is verified in S1.
- Tolerant decoder: only required fields are validated; unknown fields ignored. Apple states `eslogger` output is not intended for applications and may change, so: decoder fixtures per macOS version, and if the decode-failure rate crosses a threshold the source reports **degraded** health (shown in Protection status) instead of failing hard.
- Supervised with restart + backoff; each restart is a **monitoring-gap** event.
- `eslogger` suppresses events from its own process group; the daemon drops its own processes and the mute list immediately after decoding. Its CPU cost under heavy load (e.g. an Xcode build) is measured in spike S1; if too high, `open` is dropped and read visibility degrades to writes/creates/deletes/renames only.
- **Delivery guarantee: best effort.** `open`/`close` show which files a process opened for reading or writing and whether it modified them — not every read or write call; operations derived this way are labelled *inferred* in the UI. Decode failures, dropped lines and restarts are counted and recorded as monitoring gaps.
- Process identity (signing ID, team ID, cdhash, platform flag, audit tokens) comes from the event data, same as ES. Fork/exec events maintain the process tree used to attribute activity to fenced runs.

### 6.2 Fenced runs — file enforcer (v1)
- **Entry points:** `fence run [--fence <label>] -- <command> [args…]` (CLI installed by the app; label defaults to `default`), and **"Open fenced terminal"** in the host app (opens Terminal with a shell started via `fence run`, label chosen from a menu). Shell aliases (`alias npm='fence run --fence installers -- npm'`) are documented.
- **Containment baseline** — part of every fence profile, independent of policies (exact rules verified in S1):
  - *Network:* all outbound network is denied, including Unix-domain sockets (`network*` covers both; verified), except the run's proxy port and an explicit socket allowlist: the system resolver socket only when the preset enables resolver access, and the ssh-agent socket (`SSH_AUTH_SOCK`) only in `ai-agent`. This also closes Docker, tmux, emacsclient and ssh ControlMaster sockets. Direct loopback connections are denied too, so local services cannot be used to get around the proxy.
  - *Delegation:* `(deny lsopen)`, `(deny appleevent-send)`, and `mach-lookup` denied for the Launch Services and Apple Events services, so `open -a`, `open <url>` and `osascript` cannot hand work to unfenced processes. Submitting jobs to `launchd` from inside a sandbox is already refused by the system (verified).
  - *Signals* are restricted to the run's own processes (`(target same-sandbox)`); this also denies signal 0 to outside PIDs, so tools that probe a lock-file PID with `kill -0` see `EPERM` (checked in S1).
  - *Inbound:* `network-bind` and inbound connections on loopback are allowed in `ai-agent` (dev servers) and denied in `installers`.
- **Policies:** every enabled policy whose `target.match` contains `{ "fence": "<label>" }`. Built-in presets ship as editable local policies, built from the sensitive-path categories in §9:
  - `installers` — block read/write of **secrets**; block writes to **persistence** paths; writes under `~/.config/**` are `alert`; network: registry hosts allowed, others `ask` (default `block`); resolver access off.
  - `ai-agent` — block read/write of secrets, except read of `~/.ssh/known_hosts` and `~/.ssh/config`; `.env` files outside the working directory blocked; block writes to persistence paths, except the agent's own state and settings (`~/.claude.json`, `~/.claude/settings.json`) and `~/.config/**`, which are `alert` because agents update them during normal work (`~/.claude/settings.json` can define hooks, a persistence route, but SBPL cannot block single JSON keys, so it is alerted and flagged rather than blocked); network `ask` for unknown hosts; resolver access off; ssh-agent socket allowed (keys stay unreadable, but the agent can still authenticate with them — documented).
- **Run-report flags** (not rules, and not part of the global sensitive-path highlighting): writes that persist in the working directory (`.git/hooks/**`, `.envrc`, `.vscode/tasks.json`, `package.json`, project agent config: `.claude/settings*.json`, `.mcp.json`, `.cursor/**`, `AGENTS.md`, `CLAUDE.md`), writes to `~/.claude/settings.json` and new login/background items (`eslogger` `btm_launch_item_add`).
- **Nested sandboxes are impossible:** a process inside a fence cannot apply its own sandbox (`sandbox_apply` fails; verified). Tools that sandbox themselves (Claude Code's sandbox mode, Codex CLI, Bazel/Nix darwin sandboxes) must run with their own sandbox off inside a fence — the fence replaces it. `fence` cannot observe a child's failed `sandbox_init` (nothing reaches the unified log; only the tool's own error output shows it), so the run report flags known self-sandboxing tools by executable name (`claude`, `codex`, `bazel`, `nix`), and the `ai-agent` preset documents how to run each with its own sandbox off. GUI apps and Electron/Chromium apps inside fences are unsupported.
- **Launch sequence:**
  1. `fence` (Developer ID signed, not sandboxed) registers the run with the daemon over XPC: run id, label, command, working directory, user. The daemon returns the compiled profile and the run's network rules. If the host app is not running, `fence` launches it so `ask` prompts can be shown.
  2. `fence` starts a **local proxy** for this run (HTTP CONNECT, plain-HTTP absolute-URI requests, and SOCKS5 on `127.0.0.1`, ephemeral port; rules apply to the CONNECT host, the request host or the SOCKS host respectively) with random per-run credentials.
  3. `fence` spawns a minimal C helper that applies the profile with `sandbox_init_with_parameters` (exported by libSystem but not declared in the public SDK, so the helper declares the prototype itself — the main platform risk the `FileEnforcer` protocol hedges) and `exec`s the command with this environment: proxy variables carrying the credentials (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and lowercase variants, as `http://run:<token>@127.0.0.1:<port>`), `NO_PROXY` cleared, `NODE_USE_ENV_PROXY=1` (Node's built-in `fetch` ignores proxy variables otherwise); in `ai-agent` also `GIT_SSH_COMMAND` with a `ProxyCommand` of `fence connect %h %p`, so git over SSH goes through the proxy. Which tools honour credentials in proxy URLs is verified in S1.
  4. Tools that ignore proxy settings fail closed (the baseline denies direct network).
  5. `fence` stays as the outer parent (outside the sandbox), reports exit status, and closes the run.
- The sandbox is inherited by every descendant and cannot be removed by them.
- **Proxy** — the network enforcer for fenced runs; it applies the policies targeting the run's fence label:
  - **Peer check (required):** for each loopback client the proxy maps the client's ephemeral port to a PID with libproc (`proc_pidinfo(PROC_PIDLISTFDS)` + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`, unprivileged for same-UID processes) and refuses the connection unless that PID is in the run's process tree. Credentials (`Proxy-Authorization` or SOCKS5 username/password) are also required, but they only guard against accidental use: a process's environment is readable by other same-user processes (verified), so the token is not a secret.
  - The proxy resolves the hostname itself, evaluates host and CIDR rules against the hostname and the resolved addresses together (strongest action wins), and connects only to an address it evaluated — no second lookup. IPv4 and IPv6 are handled alike; SOCKS5 requests with a raw IP are matched by CIDR only; SOCKS5 UDP is refused.
  - Local destinations (`127.0.0.0/8`, `::1`) are reachable only through the proxy and matched by normal rules; presets `ask` for them.
  - `ask` answers: **Allow once**, **Allow for this run**, **Block**.
- **Blocks:** every `deny` carries `(with message "run:<id> rule:<id>")`; the daemon follows the unified log for sandbox denials and attributes them by this tag (verified for the run id). The kernel de-duplicates repeated reports, so blocked counts are lower bounds.
- **NE interplay:** proxied traffic leaves the Mac from the `fence` process. The NE extension recognizes the `fence` binary by signing identity and **records these flows without enforcing them**; the daemon merges them with the proxy's log (hostname, run) via the PID → run mapping. This avoids double prompts and double counts.
- **Profile lifetime:** a run keeps the profile and network rules it started with; policy changes apply to new runs.
- **Run record:** run id, label, command, cwd, start/end, exit code, processes, files (from `eslogger`, filtered to the run's tree), destinations (proxy + NE), blocked events, flags. Stored with the history and the same retention.
- **Limits:**
  - only launched process trees; no file `ask` (the profile is static); file `alert` needs `eslogger`;
  - delegated work: the baseline closes the known routes, but anything an already-running, unfenced process does on the run's behalf through a route not covered is outside the fence;
  - system-wide (signature-based) network policies do not apply to traffic inside a fence: the NE sees `fence`, and the proxy applies only fence-label policies;
  - fences protect against code inside the fence, not against the user: commands can be run without `fence`, and `--no-daemon` cached profiles are user-writable;
  - tools that open a browser (OAuth logins) cannot do so inside a fence; run logins outside fences;
  - `sandbox-exec`/`sandbox_init*` are deprecated and SBPL is undocumented — the `FileEnforcer` protocol keeps this replaceable;
  - when a preset enables resolver access, DNS queries are a residual exfiltration channel.

### 6.3 ES system extension — source and enforcer (conditional milestone)

Built only once the entitlement is granted; cancelled if denied. Same snapshot caching as the NE extension.

- **Three ES clients in one extension:**
  - *Enforcement client* — subscribes to the AUTH events in §5; uses **inverted muting** so only processes targeted by some enabled policy deliver events.
  - *Self-protection client* — subscribes to the AUTH events for §12.3 from **all** processes (inverted muting would hide attackers), using inverted target-path muting (`ES_MUTE_INVERSION_TYPE_TARGET_PATH`) so only events whose target is under the agent's own paths arrive.
  - *Monitor client* — subscribes to `NOTIFY_EXEC/FORK/EXIT` (process table) and `NOTIFY_OPEN`, `NOTIFY_CLOSE` (with `modified`), `NOTIFY_CREATE`, `NOTIFY_UNLINK`, `NOTIFY_RENAME` for all processes, minus a configurable mute list of noisy system paths and processes. Our own processes are muted in the enforcement and monitor clients.
- **Process identity** comes directly from `es_process_t` (signing ID, team ID, cdhash, platform flag) and is cached per audit token at exec; no code-signing API calls on the decision path.
- **Decision path rules** (crash/deadline safety, §13): in-memory only; no disk, network, XPC, directory-service or code-signing calls. A watchdog responds with the safe default before `deadline` minus a margin. Allowed results are cached via the ES response cache; `es_clear_cache` is called on every policy snapshot change.
- **Aggregator** — key `(process identity, path, op)` → count, first/last seen, verdict. Capped per process (top N paths + an "other" bucket) and globally. Flushes deltas to the daemon every 1 s; `block` events are sent immediately and individually.
- **Responsible-app grouping**: uses the responsible-process information ES provides where available, falling back to bundle-path heuristics.

## 7. NE system extension

- `NEFilterDataProvider` (socket flows).
- `handleNewFlow`: look up process identity by the flow's audit token in an in-memory cache. On a **cache miss**, `pause()` the flow, resolve identity (`SecCode` lookup) off the callback, cache it, then evaluate and `resumeFlow(_:with:)` — reusing the ask machinery. On a hit, evaluate rules directly:
  - allow → allow verdict with `statisticsReportFrequency` set, so byte counts arrive via `handle(_ report:)`;
  - block → drop;
  - ask (TCP) → `pause()` the flow, send an ask request to the daemon → host app; `resumeFlow(_:with:)` on answer or on timeout with `ask.default`. If the host app is not running, `ask.default` applies after the timeout. UDP flows get `ask.default` immediately.
- When a decision waits for SNI (below), the ask/pause happens in `handleOutboundData` with `NEFilterDataVerdict.pause()` and `resumeFlow(_:with:)` taking an `NEFilterDataVerdict`.
- **Flows from `fence`** (recognized by signing identity) are recorded but not enforced — the fence proxy enforces them (§6.2).
- **Loopback:** the extension applies no loopback rules in `NEFilterSettings`, so loopback flows are never filtered or recorded (the system default). This keeps the fenced-tool → proxy hop invisible to system-wide rules; localhost traffic of unfenced apps does not appear in the Monitor.
- **Hostname**: `remoteHostname` when present (set for Network.framework/URLSession flows); otherwise, only if hostname is needed (a host rule could apply, or for display), peek the outbound bytes up to the end of the first TLS record (at most 16 KiB) and parse the ClientHello SNI with a bounds-checked parser (fuzzed). If the bytes are not a ClientHello or carry no SNI (QUIC has no plaintext SNI; Encrypted Client Hello hides it), the host is unknown: host rules do not match, `*` and CIDR rules do.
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
- **Audit log** — append-only, hash-chained record of protection changes, 90-day retention (§12.5).
- **Live state** — in-memory current window for the Monitor's "Live" view.
- **Sources and enforcers** — supervises `eslogger` and (when present) the ES extension; follows the unified log for sandbox denials; keeps the fenced-run registry (run id ↔ process tree, proxy port) and run records.
- **Host app API** — snapshot + 1 Hz deltas while subscribed; range queries (Live / 5 m / 1 h / 24 h); policy CRUD (requires authorization, §12.1); "test policy against history"; notification and ask relay.
- **Server mode** — sync client (§10), telemetry upload of 5-minute summaries, offline backlog ≤ 24 h (oldest dropped first); audit-log upload (§12.5).

## 9. Host app (macOS UI)

### Monitor window (layout A: table + bottom inspector)
- Toolbar: `Apps · Runs` switch, filter field, `All · Active · Blocked · Would block · Sensitive` segment, time range (`Live`, `5 m`, `1 h`, `24 h`), "Open fenced terminal".
- Overview table, one row per app (helpers grouped): app icon/name, files R/W/Del counts, net ↑/↓ bytes, distinct destinations, blocked count, activity sparkline.
- Bottom inspector for the selected app, resizable, tabs:
  - **Files** — path, ops, count, last seen, verdict;
  - **Network** — destination (host or IP), port/proto, direction, ↑/↓ bytes, flows, verdict;
  - **Process info** — signing identity, team, path, cdhash, PIDs, matched policies.
- **Runs view** (`Runs` in the toolbar switch): one row per fenced run — command, label, started, duration, files touched outside the working directory, hosts contacted, blocked count. Inspector tabs: **Processes** (tree), **Files**, **Network**, **Blocked**.
- **"+ Rule from selection"** on a file or destination row opens a prefilled sheet: scope (this file / this folder `**` / custom pattern; or this host / domain wildcard / IP / CIDR), operations, action, notify mode + message, target policy (existing for this app or new). Shows how many events in history the rule would have matched. New rules start in **audit**; a toggle switches to enforce. Saving requires authorization.

### Sensitive paths
- A built-in, editable list of sensitive locations in two categories:
  - **Secrets:** `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.kube`, `~/.docker/config.json`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.cargo/credentials.toml`, `.env` files, Keychain files (`~/Library/Keychains`), browser profiles (Safari, Chrome, Firefox, Arc, Brave).
  - **Persistence:** shell startup files (`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`), `~/.gitconfig`, `~/.ssh/config`, `~/.cargo/config.toml`, agent and editor settings (`~/.claude/settings.json`, `~/.claude.json`, VS Code `User/settings.json`), `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `/private/var/at`.
- Activity on these paths is **highlighted** (icon + color) in the Files tab, the Runs view and the companion; the overview table gets a "sensitive" count column and an `All · Active · Blocked · Would block · Sensitive` filter option.
- Highlighting is display-only; it never blocks. "+ Rule from selection" on a highlighted row suggests the matching preset rule. The same categories feed the fence presets (§6.2).

### Policy editor window
- Sidebar list with status: remote, 🔒 locked, local pending sync ⏳, ⚠️ conflicted copy (draft, not enforced, with "Resubmit").
- Detail: header (name, enabled, revision, origin), **Applies to** (pick running app, drag an `.app`, manual entry, or a fence label; signing info filled automatically), **File rules**, **Network rules** (with the raw-IP warning), **Test this policy** (replay history against the draft). Each audit rule shows its "would have blocked" count since creation and a **"Start enforcing"** button.
- Toolbar: mode + sync status, New, Import…, Export….
- Locked policies open read-only. Save requires authorization.

### Notifications and prompts
- Delivered per winning rule's `user_note`. `banner` is rate-limited to 1 per (process, rule) per 60 s, with a grouped count.
- Ask prompt: app or run, destination, rule message, **Allow once / Allow for this run** (fenced runs) **/ Block**, countdown to the default.

### Settings
- Mode and enrollment (paste enrollment token; show recovery code once), history retention, monitor mute list, companion access (serverless pairing), launch at login, install `fence` CLI, debug logging per component and **Export diagnostics** (§13.1), **Change log** (§12.5).
- **Protection status**: installation state of the daemon, extension and filter (§4.1), active activity source, active enforcers and their coverage, degraded states, monitoring gaps; also reflected in the menu-bar icon.

## 10. Server mode: sync protocol

### 10.1 Enrollment
- Admin creates a one-time, short-lived **enrollment token** with the controller CLI (string or QR) containing: controller address, TLS port, controller TLS certificate fingerprint, controller policy-signing public key, role (`agent` | `operator`), expiry.
- Device generates a non-exportable key (Mac: System keychain, held by the daemon; iOS: Secure Enclave) and sends a CSR + token over TLS pinned to the token's fingerprint.
- Controller returns: `device_id`, client certificate; for `agent` also a **recovery code** (shown once in the Mac UI; the daemon stores only its hash).

### 10.2 Connection: mutual TLS
- **TLS 1.3, mutual**: client certificate required (except on the enrollment endpoint, which requires a valid enrollment token), server certificate pinned.
- A **WebSocket** carries change notifications (`policies_changed {set_revision}`, `unenroll`); data uses REST. On disconnect: backoff → reconnect. Safety-net poll every 15 min.

### 10.3 Signed policy bundles
- `{device_id, set_revision, issued_at, policies[]}` signed with the controller's Ed25519 policy-signing key (separate from its TLS key). The signature covers the exact transmitted bytes; no canonicalization.
- Accepted only if signature valid, `device_id` matches, and `set_revision` > current (anti-rollback).
- Bundles never expire: when the controller is unreachable, the last bundle stays enforced (never fail open).

### 10.4 Local edits in server mode
- Each edit is recorded as `{op_id, policy_id, base_revision, additions[], removals[]}`. An edit is decomposed at rule level:
  - **Additions** (new rules, new target matchers, a modified rule's new version, switching a rule from audit to enforce) take effect immediately as a local overlay.
  - **Removals / loosening** (deleting or disabling a rule or policy, switching a rule from enforce to audit, `block`→`alert`/`ask`/allow, adding or widening `except`, removing target matchers, the old version of a modified rule) remain enforced until the controller accepts.
  - While pending, both old and new versions are enforced; deny wins, so the device is never less protected than before the edit.
- On connect, the log is sent. Per op the controller:
  - accepts (if `base_revision` is current), increments revision;
  - **conflict** (policy changed since `base_revision`): controller version wins; the device keeps the local version as a **conflicted copy** (draft, not enforced) for the user to resubmit or discard;
  - rejects changes to locked policies (the daemon already prevents these; the controller re-checks).
- The controller replies with a new signed bundle that replaces the overlay. If the controller rejects offline additions, the controller's state is enforced — it is the authority.

### 10.5 Telemetry
- 5-minute summaries (same shape as history buckets). Offline backlog ≤ 24 h, oldest dropped first.
- Audit-log entries (§12.5) are uploaded on the same channel; they are never dropped from the backlog within the audit retention period. The controller stores them per device.

### 10.6 Leaving server mode / mode lock
- Controller setting **mode lock** (per device). With mode lock on, leaving server mode requires one of:
  - **Unenroll code**: `{device_id, nonce, expires}` signed with the controller's policy-signing key, verified offline by the daemon against the key pinned at enrollment (typically read off the iOS companion);
  - **Recovery code**: verified against the stored hash, offline.
- With mode lock off, admin authentication suffices.
- Documented last resort: booting to Recovery and disabling SIP cannot be prevented.

### 10.7 Controller (Go, example implementation)
- Single binary + Docker image; SQLite storage; Ed25519 signing key and TLS key in files (`0600`).
- Admin CLI (subcommands of the controller binary): create enrollment tokens (prints QR in terminal), list devices, edit/copy policy sets, toggle mode lock, issue unenroll codes.
- REST + WebSocket API used by Mac agents and iOS operators (operator role: read device list, summaries, blocked feed; policy CRUD incl. lock/unlock; issue unenroll codes).
- v1: one policy set per device; "copy policy set from device X" helper.

### 10.8 Open issues (deliberately deferred to the M4 spec)
Server mode starts only after the validation gate, so these are resolved in the M4 spec rather than now:
- The offline overlay cannot express policy-level changes (`enabled`, target, `ask` timeouts); several edits on one base revision; no idempotency or acknowledgements.
- "Never fail open" needs recovery rules: atomic bundle + revision persistence, a last-good generation, and behaviour when no valid generation exists.
- Mode lock and the enrollment generation sit outside signed state; unenroll-nonce consumption and recovery-code entropy and throttling are unspecified.
- Certificate and key lifecycle: renewal and revocation.

## 11. Serverless companion channel (Mac as mini-controller)

- Enabled in Settings ("Companion access"); the **host app** (user-level, never the root daemon) runs an `NWListener`, advertised via Bonjour; a manual address is supported for remote access over the user's own VPN (WireGuard, Tailscale).
- **Pairing** (requires admin authorization on the Mac): the Mac shows a QR code with a random 256-bit pairing secret, the Mac's certificate fingerprint and address. The phone sends its Secure-Enclave-backed public key, authenticated with the pairing secret; the daemon stores it as an `operator` key. No passcode-derived TLS-PSK.
- Transport: **TLS 1.3 with mutually pinned certificates**. iOS has no system API to build certificates, so the phone's self-signed pairing certificate (for its Secure Enclave key) and its enrollment CSR (§10.1) are built with swift-certificates.
- API: the same companion API as the controller (same Swift client on iOS), subset relevant to one device: activity (1-minute buckets from local history), blocked feed, policies CRUD. **Every policy change is signed by the phone's operator key** over a fresh nonce issued by the daemon; the host app only relays it, and the daemon verifies the signature against the operator keys it stored at pairing. Pairing registers the key; it gives the host app no standing authority.
- iOS needs `NSLocalNetworkUsageDescription` and `NSBonjourServices`.

## 12. Security model

### 12.1 Authorization of local changes
- Policy edits, mode switches, pairing and settings that weaken protection require an **Authorization Services** right (admin; Touch ID supported). The host app obtains it and passes the external form; **the daemon verifies the right** — the UI is never trusted.
- The right is a custom right registered by the daemon with an admin-authentication rule; whether Touch ID is offered depends on that rule definition, verified with the first authorized change (M1).
- Changes from the iOS companion are authorized by operator signatures instead (§11).

### 12.2 `locked`
- Controller-owned. The daemon rejects any local change to a locked policy, including changing `locked`, and rejects local attempts to set `locked` on any policy. Signed bundle bytes are re-verified on load, so on-disk tampering is detected.

### 12.3 Self-protection
- **Without ES (v1):** the policy store, history and settings are root-owned `0600`, written only by the root daemon. This stops user-level malware and non-admin users, but a local admin can stop the daemon — so in v1, `locked` and mode lock hold against non-admin users and user-level code only (documented).
- **With the ES extension (M-ES):**
  - Deny modification/deletion of the agent's binaries, app bundle, policy store, history and settings by any process other than the daemon.
  - Updating or uninstalling the app goes through an authorized "Prepare for update / uninstall" action that suspends self-protection for a short window (§12.1); with mode lock on it also requires an unenroll or recovery code to uninstall.
  - Deny `AUTH_SIGNAL` (terminating signals) and `AUTH_PROC_SUSPEND_RESUME` targeting agent processes from non-agent processes.
- Policies that target platform binaries (`platform: true`) must set `acknowledge_platform: true` (schema-enforced; the editor shows a warning), to avoid bricking the system with rules on core OS processes.

### 12.4 Threat model
- In scope: user-level malware, non-admin users, accidental edits, network attackers against sync/companion channels, tampering with on-disk policy files, and (inside fences) malicious dependencies and misbehaving AI agents.
- Out of scope: attackers with kernel access, or local admins with physical access willing to boot to Recovery and disable SIP; compromise of the user-hosted controller itself (the controller is the policy authority by design).

### 12.5 Audit log

An append-only record of every change to protection — who changed what, when, and whether it worked. Separate from the activity history (§8) and from diagnostic logs (§13.1).

- **Written only by the daemon**, which is the component that applies every change, so no change path can skip it.
- **Recorded events:**
  - policies: create, edit (rule-level additions/removals summary), delete, enable/disable, audit ↔ enforce switches, import; in server mode, sync results (accepted, conflict, rejected) and new signed bundles applied;
  - modes and enrollment: mode switches, enrollment, unenrollment, mode-lock changes, unenroll-code and recovery-code attempts (including failures);
  - companion: pairing, unpairing, every signed change from a phone;
  - settings that weaken protection (history and audit retention — shortening audit retention is itself recorded —, mute list, presets) and Export diagnostics;
  - protection state: extension or filter disabled/re-enabled, Full Disk Access lost/restored, daemon start, clean stop, and unclean stop (detected at the next start);
- **Entry:** sequence number, UTC time, actor (local user name + UID from the authorization, companion key fingerprint, or controller), source (host app, companion, controller sync), action, target (policy id, setting), revision before/after, result (`ok | denied | failed`), detail (JSON bytes as stored), `prev_hash`, `hash`.
- **Hash:** `hash = SHA-256(encode(seq, time, actor, source, action, target, rev_before, rev_after, result, detail_bytes, prev_hash))`, where `encode` writes each field as a 4-byte little-endian length followed by its UTF-8 bytes (integers as decimal strings, time as ISO 8601 with milliseconds), and the first entry's `prev_hash` is 32 zero bytes. Covered by the cross-language golden fixtures (§15).
- **Tamper evidence:** the chain detects corruption and naive edits or deletions (the daemon verifies it on start and records a break as an entry). It is not proof against an actor with root: without a key, a rewritten chain is self-consistent. In server mode the controller stores each device's latest `hash` and detects rewrites; in serverless mode a root-capable actor can rewrite the log, and a local admin can delete it (§12.3).
- **Storage:** its own table in the daemon's SQLite database (root, `0600`), never pruned with the 24 h history. Retention default 90 days, configurable 30–365.
- **Viewing:** Settings → **Change log** (filter by type and date, JSON export); the iOS companion shows the device's change log.
- **Server mode:** entries are uploaded to the controller with telemetry; unlike telemetry, audit entries are never dropped from the offline backlog within the retention period.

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
- **`eslogger`**: supervised restart with backoff; tolerant decoding; degraded state instead of crashing on format changes.
- **Fences**: if the daemon is unreachable, `fence` refuses to start the command (fail closed) unless `--no-daemon` is given with a cached profile: `~/Library/Caches/<bundle-id>/fence/<label>.json` holds the compiled profile and network rules from the last successful run with that label; `ask` falls back to `ask.default`; the cache is user-writable, so it protects only against code inside the fence; proxy failures close connections rather than bypassing.

### 13.1 Diagnostic logs

Logs about our own components, for debugging — separate from the activity history (§8), which records what monitored apps do. Rationale: ADR 0016.

- **One file per component**, each written only by that component:

  | Component | File | Access |
  |---|---|---|
  | Agent daemon | `/Library/Logs/<bundle-id>/daemon.log` | directory `0750 root:admin`, files and archives `0640 root:admin` |
  | NE extension (and ES extension, if built) | `Library/Logs/` under the extension's container home (`NSHomeDirectory()`), `ne.log` / `es.log`; the extension reports this absolute directory to the daemon on every XPC connect | root |
  | Host app | `~/Library/Logs/<bundle-id>/app.log` | user |
  | `fence` CLI | `~/Library/Logs/<bundle-id>/fence.log` | user |

- **Record** — one line per entry, at least: UTC time with milliseconds, level, component, **PID**, call site (`#fileID:#line #function`; Swift has no automatic class name, and the file normally holds one type), message:
  `2026-10-15T10:22:31.123Z INFO daemon[412] Daemon/Store.swift:142 save(_:) — policy set saved (rev 42)`
- **Levels:** `ERROR`, `WARNING`, `INFO`, `DEBUG`. Default `INFO`; `DEBUG` is switched on per component in Settings. User activity (paths, hosts, commands) is logged only at `DEBUG`. Exact log statements are decided during implementation.
- **Rotation:** when a file reaches **10 MB**, the process holding the component's lock renames it to `<component>.<UTC timestamp>.log`, starts a new file, and compresses the renamed file to `.log.gz` after a short delay (longer than the flush interval). Every writer checks the path's inode before each flush and reopens the file when it has changed, so other writers' lines land in the renamed file or the new one and are not lost. The **10 newest archives** per component are kept; older ones are deleted. Log files are never removed on restart, update or crash (only by Uninstall, §4.1).
- **Two instances at once:** every line carries the PID. On start each process takes an advisory lock on `<component>.lock` next to its log. For the daemon, host app and extensions, a newcomer that finds the lock held by another live process logs a `WARNING` naming the other PID and keeps writing to the same file, so both instances show up interleaved. Several `fence` processes at once are normal and produce no warning. Only the lock holder rotates; if it exits, the next writer takes the lock. Each process logs a start line (version, PID, parent PID) and a stop line.
- **Writing** is asynchronous and buffered (`O_APPEND`; each `write()` contains only whole lines, so concurrent writers interleave by line), flushed on every `ERROR` and at least once a second, so the NE and ES hot paths never wait on disk; a crash loses at most about a second of lower-level lines.
- **Reading:** `fence logs [--component …] [--level …] [--since …] [--follow]` merges the files by timestamp (`fence` is always in the app bundle, §4.1, so this works without the optional `PATH` install). User-level files are read directly; daemon and extension logs are streamed by the daemon over XPC to admin callers only.
- **Export diagnostics** (Settings): the daemon zips all current logs and archives plus a state dump (versions, Protection status, settings without secrets) for bug reports.
- **Go controller:** the same line format to stdout by default (Docker convention), optionally to a file with the same rotation; tokens, keys and recovery codes are never logged.
- One shared logging module in the shared package (Swift) implements format, levels, rotation and locking for all Apple components.

## 14. iOS companion

- Server mode: enrolls as `operator` with the controller (QR scan). Serverless: pairs with a Mac (§11). Face ID to open.
- Screens: Devices (online/last seen, mode lock, sync revision, recent protection gaps, change log) → Device activity (overview table → app detail with Files / Network, read-only) → Blocked feed; Policies (view/edit/create, lock/unlock in server mode) using the shared model, validation and matcher (preview of what a rule matches); Unenroll code (server mode, mode-locked Macs).
- Not in v1: push notifications, answering "ask" prompts remotely, on-device network log, CloudKit relay.

## 15. Testing

- **Shared package (Swift Testing)**: matcher (globs, `~`, `except`, action order, tie-break), schema validation, edit decomposition into additions/removals, bundle signature verification and anti-rollback, `user_note` handling.
- **Cross-language conformance**: golden JSON fixtures (valid/invalid policies, bundles, edit logs with expected outcomes, audit-log entries with expected hashes) run by both Swift and Go test suites.
- **Audit log**: an entry for every change path (policy CRUD, mode, pairing, codes, settings), hash-chain verification and break detection, retention independent of history, backlog never dropped.
- **Diagnostic logging**: line format, level filtering, rotation at 10 MB with several concurrent writers (no lost lines), archive cap of 10, lock handover, the two-instance warning (and its absence for `fence`), merge order in `fence logs`.
- **Fuzzing**: SNI parser, path-byte handling, policy JSON decoding, `eslogger` line decoder, proxy request parsing (HTTP CONNECT, SOCKS5).
- **Fences**: policy → SBPL compiler golden tests; integration tests run real commands under fences and assert denials and proxy decisions, including the S1 escape and nesting matrix as a regression suite — every escape route must stay denied (runs in CI — no root or SIP changes needed); `eslogger` decoder fixtures per macOS version.
- **Extensions**: ES/NE adapters kept thin over pure logic (event → decision, aggregation) tested with synthetic events. VM integration script: a signed test binary performs reads/writes/deletes/renames on protected paths and network calls to chosen hosts; assertions on verdicts and recorded history. Decision-latency benchmark (p99) against the ES deadline.
- **Daemon**: store, history bucketing/pruning, snapshot compilation; sync client against the Go controller in Docker (conflicts, locked policies, replayed bundles, mode lock, unenroll and recovery codes).
- **Go controller**: unit + integration tests (enrollment, mTLS, signing).
- **CI (GitHub Actions)**: macOS — build, shared-package and app unit tests; Linux — Go tests and conformance fixtures. NE (and later ES) integration is a documented manual VM run.

## 16. Milestones (each gets its own implementation plan)

Fences are the core feature and the riskiest part, so they are proven first.

- **M0 Foundations** — repo, Xcode project + shared package (model, schema, matcher, diagnostic logging §13.1) with tests, VM dev-setup guide.
- **S1 Spike (2–3 days, throwaway, before M1)** — a **pass/fail matrix**; any failure in items 1, 3, 4, 5 or 6 sends the design back to this spec before M1:
  1. *Escapes* — `open -a`, `open <url>`, `osascript` → System Events, Docker socket, tmux, ssh ControlMaster, emacsclient, `launchctl submit`: all denied by the containment baseline.
  2. *Nesting* — failure mode for Claude Code sandbox mode and Codex CLI inside a fence built from the real baseline (a pure `(allow default)` outer profile lets nesting succeed and would pass for the wrong reason).
  3. *Proxy* — credentials in proxy URLs honoured by `npm`, `pip`, `git` (HTTPS), `curl`, `cargo`, Node `fetch` with `NODE_USE_ENV_PROXY`, `claude`; git over SSH via `fence connect`; peer-process check for loopback connections.
  4. *Paths and operations* — `/tmp`, the `/Users` firmlink, symlinked folders, iCloud Drive; operation names and coverage (truncate, metadata, links, clones, swaps); per-rule exceptions across overlapping policies.
  5. *Attribution* — `(with message "run:<id> rule:<id>")` in the denial log; de-duplication behaviour.
  6. *`eslogger`* — Full Disk Access with both subjects: the daemon (embedded Info.plist) and `/usr/bin/eslogger` added directly; CPU cost during a heavy build with the candidate events.
  7. *Baseline details* — signal restriction (including `kill -0` to outside PIDs), resolver toggle, loopback bind/inbound for dev servers.
- **M1 Files & fences (CLI-first alpha)** — daemon (store, history, XPC with per-method authorization), onboarding steps for the daemon, Full Disk Access and the `fence` CLI (§4.1), `eslogger` activity source, `fence` CLI + exec helper + proxy, containment baseline, presets, run reports (`fence` prints a summary; JSON export), and a minimal menu-bar host app (onboarding, `ask` prompts, notifications). Published as an alpha.
- **M2 Network & Monitor** — NE extension and its onboarding steps (§4.1), Monitor UI (Apps/Runs, Files and Network tabs, sensitive-path highlighting), Protection status.
- **M3 Editor** — policy editor, rule from selection, audit mode, test against history, import/export. **Serverless v1 complete.**
- **Validation gate (after M3)** — publish serverless v1 (GitHub release, Show HN, r/macapps, Claude Code / Cursor communities) and collect feedback for 6 weeks before starting M4. Initial, revisable targets: ≥ 300 GitHub stars or ≥ 1,000 downloads, and ≥ 5 independent requests for multi-device sync or a phone companion. Outcomes:
  - targets met → continue with M4 and M5 as specified;
  - usage strong but no demand for sync/companion → skip M4/M5, invest in fences and the editor (more presets, better reports) instead;
  - weak usage → stop after v1; M4 is optional.
- **M4 Server mode** — Go controller, enrollment, mTLS, sync with offline overlay, telemetry, mode lock; starts by resolving §10.8.
- **M5 iOS companion** — controller transport + Mac mini-controller transport, pairing and signed changes.
- **M-ES (conditional)** — ES extension as activity source (replaces `eslogger`) and system-wide file enforcer with self-protection. Not scheduled until the entitlement is granted; cancelled if denied.

## 17. Deferred

CloudKit relay for the companion · unusual-behavior detection (new domain, new sensitive path or new persistence item compared with a tool's normal pattern) · **SDP** — perimeter access grants through a gateway (needs a traffic-rerouting extension: transparent proxy or packet tunnel), with SPA in front of the controller and gateways; a `perimeter` policy field would arrive with a new schema version · system-wide child-process rules (needs ES) · evaluate `es_new_descendants_client` (macOS 27; needs the same ES entitlement, so only within M-ES) as a fence backend with file `ask` · push notifications · remote "ask" answers · device groups / shared policy sets · signing-key rotation · on-device iOS network log (packet tunnel) · controller web UI.
