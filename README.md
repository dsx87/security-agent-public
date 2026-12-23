# SecurityAgent

SecurityAgent is a macOS menu-bar app that shows what each app does with the network and files, and blocks the connections you don't want.

- **Network:** per-app hosts, traffic and verdicts. Rules can block a connection, or pause it and ask you.
- **Files:** per-app reads, writes, creates, deletes, renames and launches, with sensitive locations such as `~/.ssh` and keychains highlighted. File rules only record what they *would have* blocked.
- **Protection keeps working when the UI and the daemon don't.** The network filter enforces from its own saved copy of the rules.

It is about Network Extension, Endpoint Security readiness and privileged macOS software.

![Monitor: curl's connections, with example.com blocked](docs/images/monitor-network.png)

<details>
<summary>More screenshots: sensitive files, ask prompt</summary>

![Monitor filtered to sensitive files: cat read a private SSH key](docs/images/monitor-files.png)

![Ask prompt: curl wants to connect to www.wikipedia.org](docs/images/ask-prompt.png)

</details>

## Install

Requires macOS 15 or later on Apple Silicon, and an administrator account.

1. Download the DMG from [Releases](https://github.com/dsx87/security-agent-public/releases) and drag SecurityAgent to Applications.
2. Open it. **Setup** walks through five steps: location, daemon, network extension, filter, Full Disk Access. macOS asks you to approve each one.

To remove it, use **Settings → General → Uninstall…**. It removes the filter, the extension and the daemon, and deletes the policies, history and change log. macOS may finish removing the extension at the next restart.

### Try it

Open **Policies…** from the menu, click **Import…** and choose [`block-example-com.json`](Examples/policies/block-example-com.json). Then:

```sh
/usr/bin/curl -m 5 https://example.com   # fails
/usr/bin/curl -m 5 https://apple.com     # works
```

Both attempts appear in **Monitor**. From there, **+ Rule from selection** turns a row into a new rule. New rules start in audit mode, so you can see what they would block before you enforce them.

## Architecture

```mermaid
flowchart LR
    subgraph user["User session"]
        app["<b>Host app</b><br/>SwiftUI menu bar<br/>setup, monitor, prompts"]
    end
    subgraph root["Root"]
        daemon["<b>Daemon</b><br/>policies, history,<br/>change log"]
        es["/usr/bin/eslogger<br/><i>ActivitySource</i>"]
        state[("State directory<br/>root only")]
    end
    subgraph sysext["System extension"]
        filter["<b>Network filter</b><br/>NEFilterDataProvider"]
        snap[("Saved policy<br/>snapshot")]
    end
    app <-->|"XPC: signature check<br/>+ admin right per change"| daemon
    daemon <-->|"XPC: signature check<br/>policies down, flows up"| filter
    es -->|"file events"| daemon
    daemon --- state
    filter --- snap
```

| Component | Responsibility |
|---|---|
| **Host app** | Installs and repairs the other parts, shows activity, asks you about paused connections. Holds no authority of its own. |
| **Daemon** | Owns all state, checks every request, compiles policies into a snapshot, and reads file activity. |
| **Network filter** | Decides every connection in memory. It pauses a flow while it resolves the app's identity or waits for your answer, and reads the TLS server name when a host rule needs it. |
| **`Packages/AgentCore`** | The logic of all three as a Swift package without UI or system-extension code, so it runs under `swift test`. |

### Trust boundaries

**The daemon does not trust the app.** The app runs in the user's session, where other software can interfere with it.

- **Peers are checked by code signature.** Both ends of both XPC connections require the exact signing identifier and this team's certificate ([`Identifiers.swift`](Packages/AgentCore/Sources/AgentIPC/Identifiers.swift)).
- **Each protected change needs an administrator.** Policy edits, history retention, the mute list and uninstall each carry an Authorization Services right that the daemon verifies itself, before it parses the input ([`DaemonCommands.swift`](Packages/AgentCore/Sources/DaemonCore/DaemonCommands.swift)). The daemon rewrites the right's definition at every start, so a planted permissive one does not survive.
- **You see only your own activity.** Other users' and system activity needs a separate administrator right.
- **State is private to root.** Policies, history and the change log are readable and writable by root only.
- **Changes are recorded.** If a change cannot be written to the change log, it is undone.

**Failure keeps the rules in force.** The filter saves the last policy snapshot and loads it at start. [`m1-check.sh`](Scripts/vm/m1-check.sh) proves this on a VM: it stops the daemon, then also restarts the filter, and checks that blocking continues both times.

**Input from outside is treated as hostile.** The TLS and `eslogger` parsers are bounds-checked and fuzz-tested, and the tables that hold activity have fixed limits.

### Where Endpoint Security fits

Apple grants the Endpoint Security entitlement case by case, and this project does not have it. File activity therefore comes from `/usr/bin/eslogger`, Apple's own tool, which emits the same events as JSON.

- **The seam:** the daemon depends on a small protocol, [`ActivitySource`](Packages/AgentCore/Sources/DaemonCore/ActivitySource.swift). Its one implementation, [`ESLoggerProcess`](SecurityAgent/SecurityAgentDaemon/ESLoggerProcess.swift), supervises `eslogger` and passes decoded events to the [pipeline](Packages/AgentCore/Sources/DaemonCore/FileActivityPipeline.swift).
- **With the entitlement:** an Endpoint Security extension becomes a second `ActivitySource`. App identity, rules, history and the UI stay as they are.
- **Enforcement:** `eslogger` can only observe, so validation rejects file rules that are not audit-only. An Endpoint Security client can deny an operation, and the rule format already has the field for it.

The reasoning is in [ADR 0006](docs/decisions/0006-v1-without-endpoint-security.md) and [ADR 0007](docs/decisions/0007-activity-source-file-enforcer-split.md).

## Limits

- File rules never block anything. They only record what would have been blocked.
- Connections in the first seconds after boot, before macOS attaches the filter, are not filtered.
- An administrator can stop the daemon and change its files. Preventing that needs Endpoint Security.
- Host rules rely on names the system or the TLS handshake reveals. Encrypted Client Hello and QUIC can hide them; IP range rules still apply.
- Full Disk Access has to be granted by hand. Without it there is no file activity.
- It has been tested on macOS 15 and 26, in virtual machines on Apple Silicon.

The [developer guide](docs/dev-setup.md) lists the smaller known limits and the results of each check.

## Build and test

The project needs Xcode 27.

```sh
swift test --package-path Packages/AgentCore
xcodebuild -project SecurityAgent/SecurityAgent.xcodeproj -scheme SecurityAgent build CODE_SIGNING_ALLOWED=NO
```

This compiles everything, but macOS will not load the result. A build that runs needs your own Developer ID certificate and Network Extension profiles; see [Apple account setup](docs/dev-setup.md#apple-account-setup).

### Logs

All components write to the unified log. Hosts and paths are marked private.

```sh
log stream --level debug --predicate 'subsystem == "com.igorpivnyk.SecurityAgent"'

# archive for a bug report
sudo log collect --last 30m --output ~/Desktop/sa.logarchive
```

## Documentation

- [MVP design](docs/specs/2026-11-30-mvp-design.md): what this release covers. The [full design](docs/specs/2026-10-14-security-agent-design.md) also describes later features that are not built.
- [Decision records](docs/decisions/README.md): why it is built this way.
- [Developer guide](docs/dev-setup.md): signing, VM setup, platform findings and test results.

## License

[PolyForm Noncommercial 1.0.0](LICENSE): you may use, change and share the code for noncommercial purposes. Copyright © 2026 Igor Pivnyk.
