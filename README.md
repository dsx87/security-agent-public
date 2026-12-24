# SecurityAgent

SecurityAgent is a macOS menu-bar app that shows what each app does with the network and files, and blocks connections you do not want.

On the network side, it tracks each app's hosts, traffic totals, and rule verdicts. Rules can block a connection outright, or pause a TCP connection and ask you before letting it through. On the file side, it records per-app reads, writes, creates, deletes, renames, and launches, highlighting sensitive locations such as `~/.ssh` and keychains. File rules only record what they would have blocked; they never block file access.

Behind the menu bar, a network system extension enforces rules in memory while a root daemon owns policies and history. Once installed, blocking keeps running even if the app or the daemon stops, because the filter keeps its own saved copy of the rules.

The project focuses on Network Extension, privileged daemons, and Endpoint Security readiness.

![Monitor: curl's connections, with example.com blocked](docs/images/monitor-network.png)

<details>
<summary>More screenshots: sensitive files and ask prompt</summary>

![Monitor filtered to sensitive files: cat read an SSH key](docs/images/monitor-files.png)

![Ask prompt: curl connecting to www.wikipedia.org](docs/images/ask-prompt.png)

</details>

## Install

Requires macOS 15 or later on Apple Silicon and an administrator account.

1. Download the DMG from [Releases](https://github.com/dsx87/security-agent-public/releases) and drag SecurityAgent into Applications.
2. Open the app and click **Install** in **Setup**. That registers the background daemon and requests the network extension.
3. In System Settings under **Login Items & Extensions**, turn on both switches for **SecurityAgent**: the background item and the network extension. macOS asks for an administrator password each time. It also shows an alert for the extension whose **Open System Settings** button takes you straight to that switch. If **Setup** still shows a warning afterwards, click **Install** again to go back to System Settings.
4. The filter then turns itself on, and macOS asks you to confirm it. Click **Allow**.

macOS asks for these approvals and the app cannot skip them. File monitoring is optional: granting **Full Disk Access** in **Setup** lets SecurityAgent record per-app file activity and highlight sensitive paths in the **Files** tab. Without it, **Files** stays empty and everything else works.

Release 1.0 does not have the **Install** button yet. Its **Setup** has a button for each step instead: **Register** for the daemon, **Activate** for the extension, and **Enable** for the filter.

### Try it

Open **Policies…** from the menu bar, click **Import…**, and choose [`block-example-com.json`](Examples/policies/block-example-com.json). Then run:

```sh
/usr/bin/curl -m 5 https://example.com   # fails
/usr/bin/curl -m 5 https://apple.com     # works
```

Both attempts appear in **Monitor**. Select a row and click **+ Rule from selection** to turn it into a rule. Network rules created this way start in audit mode so you can see what they would block before enforcing them; file rules are always audit-only.

### Uninstall

Use **Settings → General → Uninstall…**. It removes the filter configuration, network extension, daemon, and launch-at-login entry, and deletes policies, settings, history, and the change log. Drag SecurityAgent to the Trash afterwards. macOS may wait until the next restart to finish removing the extension, but you can install SecurityAgent again without restarting.

## Architecture

SecurityAgent runs as three processes with separate privileges. Shared logic lives in `Packages/AgentCore`, a Swift package with unit, property-based, and fuzz tests run in [CI](.github/workflows/ci.yml).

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

| Component | Role |
|---|---|
| **Host app** | Installs, updates, and repairs the other components, shows activity, and presents ask prompts. It holds no authority of its own. |
| **Daemon** | Runs as root via `SMAppService`. It owns stored policies, history, and the change log, and checks every privileged request. It also compiles policy snapshots for the filter and supervises `eslogger`. |
| **Network filter** | Runs as an `NEFilterDataProvider` system extension. It decides TCP and UDP connections in memory, pausing a flow while resolving app identity or waiting on an ask prompt, and reads the TLS server name when a host rule needs it. |
| **`Packages/AgentCore`** | Holds the shared Swift logic behind the app, daemon, and filter, kept separate from UI and system-extension code so it runs directly under `swift test`. |

### Trust boundaries

The daemon does not trust the host app, because the app runs in the user's session where other software can interfere with it. Both ends of both XPC connections check the peer's code signature against the exact signing identifier and this team's certificate ([`Identifiers.swift`](Packages/AgentCore/Sources/AgentIPC/Identifiers.swift)). Protected changes (policy edits, history retention, the mute list, and uninstall) each require an Authorization Services right that the daemon verifies itself before parsing any input ([`DaemonCommands.swift`](Packages/AgentCore/Sources/DaemonCore/DaemonCommands.swift)). At every start, the daemon rewrites its right definitions in the authorization database so a permissive rule planted earlier cannot survive ([`SystemAuthorizationChecker.swift`](SecurityAgent/SecurityAgentDaemon/SystemAuthorizationChecker.swift)).

Stored state is private to root, and activity reads are scoped to your own user account; viewing other users' or system activity requires a separate administrator right. Every protected change is recorded in a change log, and if that entry cannot be written, the change does not take effect.

Enforcement continues even if the app or the daemon stops. The filter saves each policy snapshot it applies and reloads it when it starts. [`m1-check.sh`](Scripts/vm/m1-check.sh) checks this in a VM by unloading the daemon, killing the filter process, and confirming that blocking continues both times.

External inputs are treated as hostile. The parsers for TLS handshakes ([`TLSClientHello.swift`](Packages/AgentCore/Sources/FilterCore/TLSClientHello.swift)) and `eslogger` output ([`FileEvent.swift`](Packages/AgentCore/Sources/DaemonCore/FileEvent.swift)) limit what they read and are fuzz-tested, and the tables that hold activity have fixed caps.

### File activity and Endpoint Security

Apple grants the Endpoint Security entitlement case by case, and this project does not have it. File activity therefore comes from `/usr/bin/eslogger`, Apple's own tool, which emits the same Endpoint Security events as JSON.

The daemon reads from a small protocol, [`ActivitySource`](Packages/AgentCore/Sources/DaemonCore/ActivitySource.swift). Its one implementation, [`ESLoggerProcess`](SecurityAgent/SecurityAgentDaemon/ESLoggerProcess.swift), supervises `eslogger` and feeds decoded events into [`FileActivityPipeline`](Packages/AgentCore/Sources/DaemonCore/FileActivityPipeline.swift). With the entitlement, an Endpoint Security extension would slot in as a second `ActivitySource` while app identity, rule matching, history, and the UI stay as they are.

Because `eslogger` can only observe, validation rejects any file rule that is not audit-only ([`PolicyValidation.swift`](Packages/AgentCore/Sources/PolicyModel/PolicyValidation.swift)). The rule format already includes the field an Endpoint Security client would need to deny an operation, though nothing implements file blocking yet. See [ADR 0006](docs/decisions/0006-v1-without-endpoint-security.md) and [ADR 0007](docs/decisions/0007-activity-source-file-enforcer-split.md) for the reasoning.

## Limits

- File rules never block anything; they only record what would have been blocked. Reads and writes are inferred from `open` flags and `close` metadata rather than individual I/O calls.
- Connections in the first seconds after boot, before macOS attaches the filter, pass unfiltered.
- An administrator can stop the daemon and modify its files; preventing that needs Endpoint Security.
- Host rules rely on names revealed by the system resolver or the TLS handshake. Encrypted Client Hello and QUIC can hide those names, though IP and CIDR rules still apply.
- Full Disk Access has to be granted by hand, and without it no file activity is recorded.
- SecurityAgent has only been tested in Apple Silicon virtual machines, on macOS 15 and 26.

Smaller known limits and VM check results are in the [developer guide](docs/dev-setup.md).

## Build and test

Requires Xcode 27.

```sh
swift test --package-path Packages/AgentCore
xcodebuild -project SecurityAgent/SecurityAgent.xcodeproj -scheme SecurityAgent build CODE_SIGNING_ALLOWED=NO
```

This builds every target and runs the package tests, but the result is unsigned, so it will not work as an app: macOS will not load the system extension, and the components refuse to talk to unsigned peers. A working build needs your own Developer ID certificate and Network Extension provisioning profiles; see [Apple account setup](docs/dev-setup.md#apple-account-setup).

All components write to the unified log under `com.igorpivnyk.SecurityAgent`, with hosts and paths marked private:

```sh
log stream --level debug --predicate 'subsystem == "com.igorpivnyk.SecurityAgent"'
sudo log collect --last 30m --output ~/Desktop/sa.logarchive
```

## Documentation

- [MVP design](docs/specs/2026-11-30-mvp-design.md): what this release covers. The [full design](docs/specs/2026-10-14-security-agent-design.md) also describes later features that are not built.
- [Decision records](docs/decisions/README.md): why it is built this way.
- [Developer guide](docs/dev-setup.md): signing, VM setup, platform findings, and test results.

## License

[PolyForm Noncommercial 1.0.0](LICENSE): you may use, change and share the code for noncommercial purposes. Copyright © 2026 Igor Pivnyk.
