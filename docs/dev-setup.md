# Developer setup

How to build, sign, notarize and run SecurityAgent (host app, root daemon, Network Extension content filter) during development.

Identifiers used below: team ID `T` = `FCLYBXX3KC`, bundle prefix `P` = `com.igorpivnyk.SecurityAgent`. Both are project build settings (`DEVELOPMENT_TEAM`, `BUNDLE_ID_PREFIX`); the targets read them at runtime from the Info.plist keys `SATeamID` and `SABundlePrefix`.

| Component | Signing identifier | Notes |
|---|---|---|
| Host app | `P` | installs the daemon and the extension |
| Root daemon | `P.daemon` | launchd label `P.daemon`, Mach service `P.daemon.xpc` |
| NE extension | `P.filter` | app group `T.P`, Mach service `T.P.filter.xpc.<short version>.<CFBundleVersion>` |

## Which loop to use

**Primary loop: Developer ID.** Manual signing with the "Developer ID Application" identity, Developer ID provisioning profiles, NE entitlement value `content-filter-provider-systemextension`, notarized build, macOS 15 VM with SIP **on**. This is what the project is configured for.

**Fallback loop: Apple Development.** Use it only if the primary loop refuses to activate the extension. Development identity and profiles, NE entitlement value `content-filter-provider`, no notarization, VM with SIP **off** and `systemextensionsctl developer on`. See [Signing settings](#signing-settings-for-both-loops) for the switch.

Which loop works is recorded under [Platform facts](#platform-facts-verified) once checked on the VM.

## VM creation (macOS 15 guest)

Never activate the extension on your own Mac during development; use a VM you can throw away.

Either tool works; both use Apple's Virtualization framework.

**Tart** (CLI):

```sh
brew tap openai/tools && brew install tart
tart clone ghcr.io/cirruslabs/macos-sequoia-vanilla:latest sa-dev
tart run --dir=build:"$PWD/build" sa-dev
```

The `--dir` share appears in the guest under `/Volumes/My Shared Files/build`.

**UTM** (GUI): create a new virtual machine → Virtualize → macOS, pick a macOS 15 restore image (IPSW), give it at least 4 CPU cores, 8 GB RAM and 64 GB disk. Use a shared directory or `scp` to move builds in.

After the first boot: finish Setup Assistant, create an admin user, install updates, and take a snapshot (Tart: `tart clone sa-dev sa-dev-clean`) so you can reset after an extension gets stuck.

To see the probe logs' hosts and paths (logged as `privacy: .private`), install a configuration profile in the **VM only** with a `com.apple.system.logging` payload whose `System` dictionary sets `Enable-Private-Data` to `true`. Remove the profile when done.

For the fallback loop only: boot the VM into recoveryOS (see your VM tool's documentation), run `csrutil disable` in Terminal, reboot, then `systemextensionsctl developer on`. Note the VM's provisioning UDID (`system_profiler SPHardwareDataType | grep "Provisioning UDID"`) and register it as a device in the developer portal.

## Apple account setup

In the developer portal (Certificates, Identifiers & Profiles):

1. **Certificate:** "Developer ID Application". Install it in the login keychain. Check: `security find-identity -v -p codesigning` lists `Developer ID Application: … (T)`.
2. **App IDs:**
   - `P` with capabilities System Extension and Network Extensions.
   - `P.filter` with Network Extensions.
   - The app group `T.P` is team-ID-prefixed (the macOS form) and needs no portal registration.
3. **Provisioning profiles** (type Developer ID), named exactly as the project expects:
   - `SecurityAgent Developer ID` for `P`.
   - `SecurityAgent Filter Developer ID` for `P.filter`.

   Download and double-click each to install. The daemon has no profile and no entitlements.
4. **Notarization credentials:** create an app-specific password at account.apple.com, then
   ```sh
   xcrun notarytool store-credentials sa-notary
   ```
   `Scripts/notarize.sh` uses the keychain profile `sa-notary`.

Fallback loop: also create an "Apple Development" certificate and macOS **Development** profiles for `P` and `P.filter` that include the VM's provisioning UDID.

## Signing settings for both loops

All signing settings live in `SecurityAgent/SecurityAgent.xcodeproj/project.xcproj`. The project uses manual signing (`CODE_SIGN_STYLE = Manual`), hardened runtime on every target and `OTHER_CODE_SIGN_FLAGS = --timestamp`. Entitlement files reference `$(NE_ENTITLEMENT)`, so the NE value is changed in one place.

| Setting | Where | Primary (Developer ID) | Fallback (Apple Development) |
|---|---|---|---|
| `CODE_SIGN_IDENTITY` | project | `Developer ID Application` | `Apple Development` |
| `PROVISIONING_PROFILE_SPECIFIER` | `SecurityAgent` target | `SecurityAgent Developer ID` | name of the development profile for `P` |
| `PROVISIONING_PROFILE_SPECIFIER` | `SecurityAgentFilter` target | `SecurityAgent Filter Developer ID` | name of the development profile for `P.filter` |
| `NE_ENTITLEMENT` | project | `content-filter-provider-systemextension` | `content-filter-provider` |
| Notarization | — | required | skip |
| VM | — | SIP on | SIP off, `systemextensionsctl developer on` |

After editing `project.xcproj` by hand, run `xcrun xcprojformatter --update SecurityAgent/SecurityAgent.xcodeproj` (it fails on bad syntax).

`CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO` keeps `get-task-allow` out of Debug builds; notarization rejects binaries that carry it. A debugger cannot attach to these hardened-runtime builds while SIP is on, even as root; debugging needs the fallback loop (SIP off).

## Build, notarize, copy, activate

1. **Build** (on the host):
   ```sh
   xcodebuild -project SecurityAgent/SecurityAgent.xcodeproj -scheme SecurityAgent \
     -configuration Debug -derivedDataPath build build
   ```
   The app is at `build/Build/Products/Debug/SecurityAgent.app` (`build/` is git-ignored).
2. **Check the signatures:**
   ```sh
   APP=build/Build/Products/Debug/SecurityAgent.app
   codesign -dv --entitlements - "$APP"
   codesign -dv --entitlements - "$APP"/Contents/Library/SystemExtensions/*.systemextension
   codesign --verify --deep --strict -v "$APP"
   ```
   Entitlements must show expanded values (`content-filter-provider-systemextension`, `T.P`), never `$(…)`.
3. **Notarize and staple** (primary loop only; uploads to Apple):
   ```sh
   Scripts/notarize.sh build/Build/Products/Debug/SecurityAgent.app
   ```
   It exits non-zero unless the status is `Accepted`. For details on a rejection: `xcrun notarytool log <submission-id> --keychain-profile sa-notary`.
4. **Copy** into the VM's `/Applications` (system extensions activate only from there):
   ```sh
   sudo rm -rf /Applications/SecurityAgent.app
   sudo ditto "/Volumes/My Shared Files/build/Build/Products/Debug/SecurityAgent.app" /Applications/SecurityAgent.app
   ```
5. **Activate** in the VM: open the app from `/Applications`. It is a menu-bar agent and opens **Setup** at launch if location, daemon, extension or filter is not ok.
   - **Move to Applications** shows only outside `/Applications`, where **Install** is disabled.
   - **Install** registers the daemon, opens System Settings → General → Login Items & Extensions and requests the extension. Turn on SecurityAgent in two places there: as a background item and under Network Extensions. The filter turns on once the extension is active; allow it in the system prompt.
   - **File monitoring (optional):** **Open Privacy Settings**, turn on SecurityAgent. See [Manual check (M3 Part A)](#manual-check-m3-part-a).

   At launch, from `/Applications`, the app submits the extension activation and registers the daemon again if it is registered but not enabled. It never turns on the filter then. If the daemon is not registered (a fresh install), launch does nothing: click **Install** in Setup. If the app quits before the extension is approved, click **Install** again after the next launch.

   The menu has Open Monitor, Setup…, Protection Status, Policies…, Settings… and Quit.

   The daemon's launchd plist sets `RunAtLoad` and `KeepAlive`, so launchd starts it as soon as it is registered and approved, and restarts it if it exits.

   Check: `systemextensionsctl list` shows `P.filter` as `[activated enabled]`; `sudo launchctl print system/P.daemon` shows the daemon running.

When an activation replaces an installed extension, the app answers `.replace`. The system compares bundle versions, so bump `MARKETING_VERSION` or `CURRENT_PROJECT_VERSION` for every shipped build (Debug builds stamp a new CFBundleVersion on each build).

The filter's Mach service name ends with both of its versions (`T.P.filter.xpc.<CFBundleShortVersionString>.<CFBundleVersion>`), since the app replaces the extension when either changes: Release takes them from `$(MARKETING_VERSION)` and `$(CURRENT_PROJECT_VERSION)` in the filter's Info.plist, and the filter's Debug stamp phase writes the stamped CFBundleVersion into `NEMachServiceName` too. The filter listens on the name in its own Info.plist. The daemon reads it on each connect from the filter Info.plist inside the app bundle it runs from, and falls back to `T.P.filter.xpc`.

Why (verified 2026-12-17, sa-dev, macOS 15): on `.replace` the system submits the new filter's launchd job about 0.3 s after stopping the old filter, while the old job still holds its Mach service; launchd kills the old filter 5 s later. With one fixed name the new job got no endpoint (`listener failed to activate: xpc_error=[1: Operation not permitted]`), and the daemon's lookups failed (`No such process`) until reboot. Killing the new filter or turning the filter off and on in System Settings did not restore it. With the versioned name, two in-place upgrades in a row reconnected within 1 s, without a reboot.

Trade-off: while a new extension waits for user approval, a daemon from the new bundle looks up the new name and cannot reach the old filter.

## Installer (Release disk image)

```sh
Scripts/make-dmg.sh
```

It does a clean Release build (Developer ID signing, as in [Signing settings](#signing-settings-for-both-loops)), notarizes and staples the app, then packs it with an `Applications` link into `build/dist/SecurityAgent-<MARKETING_VERSION>-<CURRENT_PROJECT_VERSION>.dmg`, signs, notarizes and staples the image. The user drags the app to Applications and clicks **Install** in Setup (step 5 above). There is no `.pkg`: it needs a Developer ID Installer certificate, which is not in the build keychain. Bump `CURRENT_PROJECT_VERSION` before each shipped image, since Release does not stamp a build number.

The Release build is Apple Silicon (arm64) only. Results for 1.0 are in [Release 1.0 smoke test](#release-10-smoke-test-2026-12-23).

Verified 2026-12-20: `SecurityAgent-1.0-2.dmg` (2.4 MB); on sa-26 (macOS 26) with a quarantine flag, `spctl` accepts the image and the app inside as `Notarized Developer ID`.

## Removing the extension

- **Settings → General → Uninstall…** (first choice). It runs in this order: policies, history and change log (deleted when the daemon stops); filter configuration; network extension (with SIP on it may wait for a reboot); daemon; launch at login. A failed step stops the run; **Retry** resumes it. Cancelling the admin prompt for the first step changes nothing.

Manual fallbacks:

- **SIP off** (fallback loop): `systemextensionsctl uninstall T P.filter`.
- **SIP on** (primary loop): `systemextensionsctl uninstall` is refused. Delete `/Applications/SecurityAgent.app` and reboot the VM; the system removes the extension of a deleted app on reboot.
- To stop the daemon: `sudo launchctl bootout system/P.daemon` (killing the process is not enough: `KeepAlive` restarts it). Its registration is dropped once the app is deleted (not checked separately; closed 2026-12-19).
- The filter configuration is listed in System Settings → Network → Filters and can be turned off and on there (verified 2026-12-17, sa-dev). Removing it there was not checked (closed 2026-12-19).
- If anything is stuck, revert the VM to the clean snapshot.

## Logs

All components log with `os.Logger(subsystem: P, category: "app" | "daemon" | "ne")`.

```sh
# live, including the probe logs at .debug
log stream --level debug --predicate 'subsystem == "com.igorpivnyk.SecurityAgent"'

# one component
log stream --level debug --predicate 'subsystem == "com.igorpivnyk.SecurityAgent" AND category == "ne"'

# extension activation problems
log stream --predicate 'process == "sysextd" OR subsystem == "com.apple.sx"'

# archive for later analysis (open with Console or `log show`)
sudo log collect --last 30m --output ~/Desktop/sa.logarchive
log show --debug --predicate 'subsystem == "com.igorpivnyk.SecurityAgent"' ~/Desktop/sa.logarchive
```

Hosts and paths appear as `<private>` unless the private-data profile from [VM creation](#vm-creation-macos-15-guest) is installed.

## Platform facts (verified)

Checked on a macOS 15 VM with the walking skeleton. Closed by the author on 2026-12-19, before M3 Part B: rows 1–2 are confirmed by every VM run since M1; rows 3–6 have no separate record.

| # | Check | Result |
|---|---|---|
| 1 | `systemextensionsctl list` shows the extension `[activated enabled]`; which loop works (and the error text if the primary loop refused) | done: `[activated enabled]` with the primary loop (SIP on, notarized) |
| 2 | The daemon log shows `extension connected, applied revision <n>` after each (re)connect (root daemon reaches the extension's Mach service under its app-group name) | done: logged on every connect and reconnect |
| 3 | A daemon whose code-signing requirement names a different signing identifier is refused by the extension's listener | closed 2026-12-19, no separate record |
| 4 | Token identities for Safari, Chrome, one Electron app (e.g. VS Code) and `curl` to an IP: what the process token and the app token resolve to; which apps need Task 8's `AppBundle.outermost` fallback | closed 2026-12-19, no separate record |
| 5 | `bytesInboundCount` for `curl -o /dev/null` of a known 10 MB file: cumulative per flow or per interval | closed 2026-12-19, no separate record |
| 6 | `remoteHostname` is set for Safari / `nscurl` flows and nil for `curl` flows | closed 2026-12-19, no separate record |

## NE data path (verified 2026-12-07, sa-dbg, macOS 15 guest)

Measured with a throwaway build. Outbound TCP to 443 with no `remoteHostname`: the new flow is paused in `handleNewFlow`, then resumed with `filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: 16389)`, `shouldReport = true`, `statisticsReportFrequency = .medium`.

- Resuming a paused new flow into a data verdict works. `handleOutboundData` gets the first TLS record at offset 0 (301–306 bytes for curl and openssl), not 16389 bytes: NE delivers what is available.
- Returning `NEFilterDataVerdict(passBytes: 0, peekBytes: n)` with `n` at or below the bytes already delivered does not call again with the same bytes. NE waits for more client data. The client then waits for the server, and the flow stalls until the client times out (curl exit 28 after 10 s).
- A data-phase pause resumed with `.allow()` completes normally (curl 302 in 1.2 s). `handle(_:report:)` still delivers statistics and `flowClosed` with byte totals (in 5250, out 563).
- A data-phase pause resumed with `.drop()` fails fast: curl exits 35 (SSL connect error, about 1.6 s including a 1 s pause). `openssl s_client` shows CONNECTED but no "Server certificate".
- A data-phase pause holds only while the server waits for the ClientHello. Quad9 and Google closed the connection about 10 s after connect (curl exit 35 at 12.9 s). `resumeFlow` on a closed flow is harmless: no crash, no error.
- A new-flow pause held for 60 s survives (nc connected after 60.5 s).
- A peeked flow that closes without sending gets `handleOutboundDataComplete(for:)`, followed by `flowClosed` with 0/0 bytes.
- With `withFilterInbound: true` and `peekInboundBytes: 1`, `handleInboundData` fires with the server's first byte when the server speaks first (SMTP on 587), before any client data.

Consequences:

- The adapter asks for more data only when the ClientHello record is incomplete (`n` = record total > bytes delivered); otherwise it decides. SNI peeking needs no fallback.
- An ask prompt raised in the data phase has about 10 s before the server drops the handshake. The answer is still cached, so the app's next attempt gets it. Known limit.
- Peeking 1 inbound byte with the decision in `handleOutboundDataComplete(for:)` covers a peeked flow that never sends. Use no SNI in `handleInboundData`, since a TLS client always speaks first.

## Authorization facts (verified 2026-12-10, sa-dbg, macOS 15 guest)

Measured with a throwaway daemon build. It logged the result of `AuthorizationCopyInfo(authRef, kAuthorizationEnvironmentUsername, &info)` after `AuthorizationCopyRights` with `.interactionAllowed` on `com.igorpivnyk.SecurityAgent.modify-protection`. The app only pre-authorizes without UI and sends the external form; the daemon shows the admin prompt (`SecurityAgent/SecurityAgentDaemon/SystemAuthorizationChecker.swift`, `SecurityAgent/SecurityAgent/Services/AuthorizationClient.swift`).

| Case | CopyRights | CopyInfo `username` |
|---|---|---|
| Admin `admin` approves with own password | 0 (`errAuthorizationSuccess`) | `admin` |
| Standard `std` (uid 502, console user) approves with the admin's name and password | 0 | `admin` |
| Cancel on the prompt | -60006 (`errAuthorizationCanceled`) | `admin` (still succeeds) |

- A Cancel is a daemon-side denial. Read the name only when CopyRights succeeded.
- `username` is the authenticating admin, not the caller. The caller's UID still comes from the XPC audit token.
- Touch ID: not offered in the VM, not tested.

Consequence for M2 Part B1: the audit entry records the caller's UID and name (audit token + `getpwuid_r`), plus `authenticated_as` from CopyInfo, taken only on success.

## VM tests without passwords (verified 2026-12-27, macOS 15.7.7 and 26.6.2)

`Scripts/vm/no-password.sh --vm NAME` (on the host) sets the authorization rules behind the admin prompts to `allow` inside a running VM. The app is unchanged, so this also works with a release image. Use a disposable clone.

- The daemon writes its own two rules again at every start. Run the script after each install, daemon start and reboot.
- The macOS rules survive a reboot. The Full Disk Access switch asks for four rights at once, listed in the script.
- The change log has no `authenticated_as` for changes made this way.
- `tart clone` keeps the daemon, extension, filter and Full Disk Access approvals.
- To test the prompts themselves (Cancel, standard user), use a VM where the script was not run.

Passed with no password on both: clean install, Full Disk Access, uninstall, disabling a policy, **All users** in the change log, the reboot. The script refuses a stopped VM and a machine that is not virtual.

## Notification and uninstall facts (verified 2026-12-15, macOS 15 guests)

Measured with a throwaway build on sa-dbg (SIP off) and a disposable clone of sa-dev (SIP on).

Notifications (sa-dbg, LSUIElement menu-bar app):

- `requestAuthorization([.alert, .sound])` shows the request as a banner ("SecurityAgent Notifications"). The choices sit under Options.
- Clicking the banner body opens System Settings → Notifications → SecurityAgent. The request then completes as denied (`UNErrorDomain` code 1, `authorizationStatus` `.denied`).
- Turning on "Allow notifications" there was enough: later `add` calls showed banners. Default style: Banners.
- Banners appeared while another app (System Settings) was frontmost. A window of our app frontmost (where `willPresent` matters) was not checked; it is in the M2B2 Task 9 manual check.

Uninstall order (clone of sa-dev, SIP on, block policy active):

- `NEFilterManager.removeFromPreferences()`: no prompt; completes in ~10 ms. The provider gets `stopFilter` with reason 1 (`userInitiated`). A blocked host (`curl https://1.1.1.1`) was reachable at once. Reloading shows `providerConfiguration == nil`.
- `OSSystemExtensionRequest.deactivationRequest`: sysextd first refuses with `OSSystemExtensionErrorDomain` code 13 (`authorizationRequired`). The framework then shows the system admin password prompt itself, not our delegate's failure callback. After the admin authenticated, the request finished with result `.completed` (0). The extension then lists as `[terminated waiting to uninstall on reboot]`. This also worked while an older version was already waiting to uninstall. Cancel on that prompt was not tested.
- `SMAppService.daemon(plistName:).unregister()`: launchd sends the daemon SIGTERM at once. The daemon got 5 s before SIGKILL (it logged once a second for 5 s). `unregister()` returns only after the daemon exits (~5 s). Afterwards `launchctl print system/<daemon>` reports "Could not find service". The app's open XPC connection was NOT invalidated before the SIGTERM: the daemon logged SIGTERM and no invalidation for that connection. A later `register()` started the daemon at once, with no new approval on that VM.
- `SMAppService.mainApp.unregister()` with status `.notRegistered` returns without error.
- Left behind after all four steps:
  - `/Library/Application Support/com.igorpivnyk.SecurityAgent/` (audit, history, policies). The daemon's own sweep is what removes it in M2B2.
  - `/private/var/root/Library/Containers/com.igorpivnyk.SecurityAgent.filter/Data/Library/Application Support/snapshot.json`.

Signals and stop reasons (sa-dbg):

- `launchctl kickstart -k system/<daemon>`: SIGTERM, then 5 s before SIGKILL. The restarted daemon re-registers with the running extension.
- Reboot (`shutdown -r now`): the daemon gets SIGTERM. Its log stops within a second (logging shuts down too), so the time left is short but enough for one SQLite append. The filter's `stopFilter` (reason 1) reaches the daemon ~50 ms after the daemon's SIGTERM. At boot, the daemon's `register` with the extension completes ~20 ms before the extension's `startFilter`.
- `stopFilter` reason is 1 (`userInitiated`) in every case seen: filter turned off in System Settings → Network → Filters, configuration removed, extension replaced by an update, and shutdown.
- Filter turned off and on again: the same extension process (same pid) gets `stopFilter`, then `startFilter`. No new XPC connection and no new `register` to the daemon.
- Extension update: the old process gets `stopFilter` (reason 1), the daemon sees the connection lost, and a new process starts.

Consequences:

- Re-enabling the filter is invisible to the daemon's `register`. The extension sends a new `FilterEventsProtocol.filterStarting()` from `startFilter`, deduplicated by the same last-entry rule as `filterStarted`.
- On reboot the daemon appends `daemonStop` and exits before the filter's stop arrives. So the shutdown records no filter stop. At boot the daemon connects ~20 ms before `startFilter`, so `register` reports the filter not running and the extension's `filterStarting` follows: a reboot normally records `daemonStop`, `daemonStart`, `filterStopped` ("not running at connect") and `filterStarted`.
- SIGTERM arrives before the app's connection is invalidated. The owner-tied pending uninstall plus cancel-on-invalidation stays (no 15-minute expiry). The sweep must finish within the 5 s launchd grace.
- The Uninstaller treats a failed deactivation (including code 13 after a cancelled prompt) as a failed step, with Retry.
- Onboarding must tell the user to allow notifications via the banner's Options (or System Settings). Known limit, no code.
- The stale `snapshot.json` stays a known limit.

## End-to-end check (M1 + M2A)

Run in the VM after step 5 (the app is in `/Applications`, the daemon and filter are active). Both scripts need root and print `PASS`/`FAIL` per check.

**From the host:** `Scripts/vm/m1-run.sh [--vm NAME]` (default `sa-dev`, must be running). It copies the four policies and `m1-check.sh` to the VM, seeds the policy store, restarts the daemon, runs `--phase pre`, reboots the VM, runs `--phase post` and prints both results. Exit 0 only if both phases exit 0. It exits 1 on a failed or timed-out phase (600 s each) or a stopped VM, and 64 on bad arguments.

**By hand:**

1. In the app menu, choose **Policies…**, click **Import…** and import the four files in `Examples/policies`:
   - `block-curl-1.1.1.1.json`: block curl to 1.1.1.1 (CIDR).
   - `block-example-com.json`: block curl and nscurl to example.com (host).
   - `ask-default-block.json`: ask for curl and nc to 1.0.0.1 and 9.9.9.9 (Quad9), default block after 5 s.
   - `sni-block-openssl.json`: block openssl to `sni-check.example` (SNI).

   Record the Touch ID and admin prompt behaviour below.
2. Run the pre phase from the directory that contains `Scripts/`, then reboot the VM and run the post phase:
   ```sh
   sudo Scripts/vm/m1-check.sh --yes --phase pre
   sudo Scripts/vm/m1-check.sh --yes --phase post
   ```
   Without `--yes --phase pre|post` the script prints the import steps and exits 64. It exits 1 on any `FAIL` and 0 otherwise. The pre phase writes its start time to `start` next to the script; the post phase reads it.

   Pre phase, in order:
   - **1:** curl to 8.8.8.8 succeeds; curl to 1.1.1.1 is blocked (CIDR rule).
   - **2:** nscurl to example.com is blocked (host rule); curl to example.com is blocked too, because the filter labels curl's flows with the name the system resolver gave.
   - **3a:** curl to 1.0.0.1 is paused in the data phase. It waits for the 5 s timeout, then is blocked with curl exit 35. Root gets no prompt, so the rule's default applies.
   - **3b:** nc to 1.0.0.1:443 is paused as a new flow. It waits for the 5 s timeout, then fails with a nonzero exit.

     Each check 3 case must fail in 4–14 s, not at once.
   - **7:** SNI block. `openssl s_client -servername dns.google` (control) must print `Server certificate`; `-servername sni-check.example` must not. Precondition: no browser or DoH client on the guest resolves `dns.google`. Otherwise the flow is labelled `dns.google`, never peeked, and check 7 fails.
   - **8:** history has, since the pre phase started, a `blocked` decision for `block-1.1.1.1`, an `askTimedOutBlocked` decision for `ask-1.0.0.1` and `flow_buckets` rows. Each row set is polled for up to 5 s, because the filter drains deltas every 1 s.
   - **4:** the daemon is booted out; it stays down, and blocking continues.
   - **5:** the filter process is killed with `-9`; it must restart and stay `[activated enabled]`, and blocking continues with the daemon down. The script sends a flow to 8.8.8.8 while waiting, because the system may restart the filter only on a new flow.

   Post phase:
   - **6:** the daemon is running within 30 s, the filter is `[activated enabled]`, the check 8 history rows survived the reboot, and curl to 1.1.1.1 is still blocked. The script then prints `MANUAL:`: open Protection Status and confirm all green.

   The script does not restore the daemon on exit (it traps INT and TERM only to exit 130). Check 4 leaves it booted out until the VM reboots.
3. Byte totals: with the Monitor open, download a file of known size with curl and compare the Monitor's ↓ for curl with the size:
   ```sh
   curl -o "$TMPDIR/10mb.bin" <URL of a 10 MB file>
   stat -f %z "$TMPDIR/10mb.bin"
   ```
   The ↓ value must be within 1 % of the byte count from `stat`.

### Results (author fills in after the VM run)

- `m1-check` output: `<paste>`
- Byte total: file size `<bytes>`, Monitor ↓ `<value>`, within 1 %: `<yes/no>`
- Policy import: Touch ID offered `<yes/no>`; behaviour `<describe>`
- Admin prompts per import: `<count>`

## Manual check (M2 Part B1)

Run on sa-dev after the M1 + M2A check, with the app in `/Applications` and the daemon and filter active.

1. Run `curl https://example.com`.
2. In Monitor, select the example.com row on the **Network** tab and click **+ Rule from selection**. Choose **This host**, action **Block**, leave **Enforce now** off, click **Save** and authenticate.
3. Open **Policies…** from the app menu. The rule shows **Audit**.
4. Run `curl https://example.com` several times. Reopen the Policies window: **Would have blocked** grows. The window refreshes only on open and after its own changes.
5. Click **Start enforcing**. `curl https://example.com` fails.
6. Click **Back to audit**. `curl https://example.com` succeeds.
7. Untick the policy's checkbox in the sidebar. Click the policy name: it only selects the policy, with no prompt.
8. Click **Delete rule**.
9. Click **Export…** and save the policy. Click **Import…** and open the saved file.
10. Open **+ Rule from selection** again, choose **New policy**, click **Save** and cancel the admin prompt. The sheet stays open and the picker stays on **New policy**.
11. Untick a policy checkbox and cancel the admin prompt. The checkbox returns to its stored state.

Audit log: `/Library/Application Support/com.igorpivnyk.SecurityAgent/audit.sqlite` (set in `SecurityAgent/SecurityAgentDaemon/main.swift`).

```sh
sudo sqlite3 "/Library/Application Support/com.igorpivnyk.SecurityAgent/audit.sqlite" 'select seq,actor_uid,actor_name,authenticated_as,action,rev_before,rev_after,result from entries'
```

- Each successful change adds one `ok` row. Its `action` is `edit` (rule added or deleted), `enforce`, `audit`, `enable`, `disable`, `create` or `import`. Export and selecting a policy add none.
- A cancelled authorization adds one `denied` row. Its `action` is the daemon method (`editPolicy`, `importPolicy` or `deletePolicy`). A second cancel of the same method within 60 s adds none.
- `actor_name` is the caller. `authenticated_as` is the admin who typed the password.
- Checked 2026-12-11 on sa-dev: a change approved by a second admin (`admin2`) while `admin` is logged in records `actor_name` `admin` and `authenticated_as` `admin2`.

## Manual check (M2 Part B2)

Run on sa-dev with a notarized build in `/Applications` (see [Build, notarize, copy, activate](#build-notarize-copy-activate)), the daemon and filter active. Type the admin password yourself at each admin prompt. Steps 2–5 need `Examples/policies/block-curl-1.1.1.1.json` imported under **Policies…**.

1. Allow notifications: on the request banner choose **Options**, or enable notifications for SecurityAgent in System Settings → Notifications.
   Expected: banners for SecurityAgent appear from now on.
2. Run `curl https://1.1.1.1`.
   Expected: curl is blocked; one banner.
3. Run `curl https://1.1.1.1` ten times within 60 s of step 2 (a loop is fine).
   Expected: no banner.
4. Wait until 60 s after step 2, then run `curl https://1.1.1.1` once.
   Expected: one banner, body ending in "(+10 since the last notice)".
5. Choose **Open Monitor** from the menu and keep its window frontmost. Wait 60 s after step 4, then run `curl https://1.1.1.1`.
   Expected: one banner, without a "+N" suffix.
6. In Settings → General, set **Keep network history for** to 6 h, click **Apply** and type the admin password.
   Expected: one `setHistoryRetention` entry in the audit log (step 10), and `sudo cat "/Library/Application Support/com.igorpivnyk.SecurityAgent/settings.json"` shows 6 for the retention.
7. Log in as a standard user and open Settings → Change log.
   Expected: only your own entries and system entries are listed.
8. Tick **All users**.
   Expected: admin prompt. Cancel it.
   Expected: the box is unticked again and the list shows your own entries.
9. Close and reopen Settings.
   Expected: **All users** is unticked. Click **Export JSON…** and save the file.
   Expected: the file is valid JSON with the rows shown.
10. Run the audit query in [Audit log](#audit-log-for-m2-part-b2) after each step below.

    a. `sudo launchctl kill SIGKILL system/com.igorpivnyk.SecurityAgent.daemon`. Expected after the restart: `daemonUncleanStop`, then `daemonStart`.
    b. `sudo launchctl kickstart -k system/com.igorpivnyk.SecurityAgent.daemon`. Expected: `daemonStop`, then `daemonStart`.
    c. Reboot the VM. Expected: `daemonStop`, then `daemonStart`; possibly `filterStopped` (reason `not running at connect`) and `filterStarted`, because the daemon registers about 20 ms before the filter starts.
    d. Turn the filter off in System Settings → Network → Filters. Expected: `filterStopped` with detail `{"reason":"reason 1"}`.
    e. Turn the filter on. Expected: `filterStarted`.
    f. Turn the filter off, then run the kickstart from step b. Expected: no `filterStarted` is written while the filter is off. Turn the filter on again afterwards.

11. Uninstall on a disposable clone: `tart clone sa-dev sa-b2-check`. Install the notarized build, import the block policy, and run each case. Delete `sa-b2-check` afterwards.

    a. Settings → General → **Uninstall…** → **Uninstall**, type the admin password. Expected: `curl https://1.1.1.1` reaches the host at once; every row of the sheet shows done (the done text may add "The network extension is removed when the Mac restarts."); `sudo launchctl print system | grep com.igorpivnyk.SecurityAgent` prints nothing; `systemextensionsctl list` shows the extension gone or `[terminated waiting to uninstall on reboot]`; `/Library/Application Support/com.igorpivnyk.SecurityAgent` does not exist; the sheet shows no "Your data was not deleted" warning.
    b. Relaunch the app from `/Applications`. Expected: Setup opens; `sudo launchctl print system | grep com.igorpivnyk.SecurityAgent` still prints nothing.
    c. Reinstall and activate (see [Build, notarize, copy, activate](#build-notarize-copy-activate)). Start **Uninstall…** → **Uninstall**, cancel the admin prompt. Expected: nothing changes; policies are listed, the daemon runs and the filter is on.
    d. Start **Uninstall…** → **Uninstall**. At the extension-deactivation admin prompt, cancel, then close the sheet. Expected: policies intact; `uninstallCancelled` recorded; Protection Status offers **Re-enable** for the filter. Reboot the VM. Expected: policies still intact.
    e. Reinstall and activate. Start **Uninstall…** → **Uninstall** and wait until the first row shows done. Kill the app with `kill -9`. Expected: `uninstallCancelled` recorded. Run the kickstart from step 10b. Expected: `/Library/Application Support/com.igorpivnyk.SecurityAgent` still exists.

### Audit log for M2 Part B2

```sh
sudo sqlite3 "/Library/Application Support/com.igorpivnyk.SecurityAgent/audit.sqlite" 'select seq,actor_uid,action,result,detail from entries order by seq'
```

### Results (author fills in after the VM run)

- Notifications, steps 1–5 (2026-12-16, sa-dev): pass. Three notices from 12 blocked curls; the third read "1.1.1.1:443 · M1 check: block curl to 1.1.1.1 · block-1.1.1.1 (+9 since the last notice)". Banner with Monitor frontmost: `<yes/no>`
- Retention in `settings.json` (2026-12-16, sa-dev): 6; one `setHistoryRetention` entry `{"after":6,"before":24}`. The admin prompt read "wants to change protection policies" (retention and Uninstall share the policy right); since changed to "wants to change its protection settings".
- Change log: as admin, system entries shown with details; standard user not run (no standard account on sa-dev); admin prompt for **All users**: yes, Cancel keeps it off and records `readAllActivity` `denied`, reopening Settings resets it off; Export JSON valid: yes (30 rows)
- Daemon and filter entries (2026-12-16, sa-dev): SIGKILL → `daemonUncleanStop`, `daemonStart`; `kickstart -k` → `daemonStop`, `daemonStart`; reboot → `filterStopped` ("not running at connect"), `filterStarted`; filter off → `filterStopped` (`reason 1`); filter off + `kickstart -k` → `daemonStop`, `daemonStart`, no `filterStarted`; filter on → `filterStarted`, blocking resumed.
- Uninstall cases (2026-12-16, on sa-dev, not a clone): full Uninstall passed twice (blocked host reachable, extension `[terminated waiting to uninstall on reboot]`, daemon and state directory gone, no warning); relaunch opens Setup with nothing registered: pass; Cancel at the admin prompt: not run on its own; cancel at the extension-removal prompt, `kill -9` after step 1 and reboot-keeps-policies: not run (stopped by the author).

## eslogger facts (verified 2026-12-16, sa-dbg/sa-dev macOS 15, sa-26 macOS 26.6.2)

The daemon runs `/usr/bin/eslogger exec open close create unlink rename` with an empty environment (`SecurityAgent/SecurityAgentDaemon/ESLoggerProcess.swift`). The decoder is `Packages/AgentCore/Sources/DaemonCore/FileEvent.swift`.

Output:

- JSON `version` is 9 on macOS 15 and 10 on macOS 26. `schema_version` is 1.
- `audit_token` and `parent_audit_token` have `pid`, `pidversion` and `euid`. `exec` bumps `pidversion`.
- `start_time` is ISO 8601 with microseconds. It equals the sysctl `p_starttime` exactly.
- `cdhash` is uppercase hex. The decoder lowercases it; all zeros means no cdhash.
- `fflag` is a number; `FREAD` is `1`. `close.modified` is a bool.
- `destination_type` is 0 (`existing_file`) or 1 (`new_path`). In practice `create` is `existing_file`.
- JSON escapes `/` as `\/`.
- `exec` also carries `args` and `env`. The decoder ignores both.
- Line size: p50 2.0 KiB, max 4.5 KiB.
- Event rate: about 2,600/s on sa-dbg, mostly Spotlight (`mdsync` about 60 %); about 930/s during a release build on sa-dev.
- First line: 0.03–0.4 s after launch; 4.9 s after boot.
- Read is `open` with `FREAD`; write is `close` with `modified`. Both are inferred from these fields.
- eslogger shows no events from processes of its own SSH session. Capture file operations from a separate session.

Lineage (ad-hoc test tool, verified through the exec caller and parent tokens):

```
tool -> sh -> bash -> touch, rm
```

- eslogger runs in its own process group (Foundation `Process`), not the daemon's. `FileActivityPipeline` drops events whose pid is the daemon's own.
- After `kill -9` of the daemon, no eslogger is left. On sa-dev, `launchctl kill SIGKILL` left none; it was gone within 1 s.

Full Disk Access (sa-dev, SIP on):

- The responsible process is the app bundle `SecurityAgent`. Grant that, not `/usr/bin/eslogger`. After the first refused launch, macOS lists `SecurityAgent` by itself, turned off.
- Without the grant, eslogger exits with status 1 in 0.05–0.17 s. Stderr: `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`. The daemon retries every 10 s.
- The exit is collected with `Process.terminationHandler`, not `waitUntilExit()`. On macOS 15.7.7 the daemon hung in `waitUntilExit()` after eslogger had exited, so the retries stopped and a later grant went unnoticed. Release 1.0 has this bug. Stress test in the VM: `waitUntilExit()` hung once in 2 134 runs, `terminationHandler` never in 43 686.
- The first grant asks for the admin password. Revoking does not.
- Revoking while eslogger runs: it keeps running until it exits. The next launch fails.
- Re-grant: the daemon picks it up within about 10 s, with no restart and no password.
- Reinstalling a notarized build with the same signature keeps the grant.
- SIP off (sa-dbg): no grant is needed; eslogger runs from the daemon with no grant at all.

Identity parity:

- curl: the NE identity equals the eslogger identity (path, cdhash, uid, signing id). The responsible pid is not curl, so attribution goes to the enclosing bundle.
- Safari and WebKit: `CodePath.normalized` maps `/System/Volumes/Preboot/Cryptexes/OS/` and `/System/Volumes/Preboot/Cryptexes/Incoming/OS/` to `/`. The NE reports WebKit.Networking under `/System/Library/Frameworks`. The Safari.app cryptex path is identical on both sides and is not mapped.
- Platform flag: on stock macOS 26 (sa-26), Safari, WebKit.Networking and Finder have platform identifier 26 and `is_platform_binary` true. The host 26.7.3 reads differently (see [Known limits (M3 Part A)](#known-limits-m3-part-a)).
- Chrome helpers: not checked here; file access checked later, see [Known limits (M3 Part B)](#known-limits-m3-part-b).

Fixtures: 9 per macOS version in `Packages/AgentCore/Tests/DaemonCoreTests/Fixtures/eslogger/15` and `.../26`. The decoder tests pass on both.

## Manual check (M3 Part A)

Run on sa-dev with the daemon and the app from the same M3A build, in `/Applications` (see [Build, notarize, copy, activate](#build-notarize-copy-activate)).

1. Before the grant: Setup shows the instructions under **File monitoring (optional)**. The menu-bar shield does not warn; Protection Status shows "No Full Disk Access".
2. Click **Open Privacy Settings** and turn on SecurityAgent.
   Expected: Full Disk Access shows "Granted" within about 15 s; the audit log has `fullDiskAccessLost`, then `fullDiskAccessRestored`; Protection Status shows File activity running.
3. In `~/Documents`, run `touch`, `cat`, `mv` and `rm`.
   Expected: the Files tab shows the right ops under the same app row as that app's network flows (Safari and curl).
4. Run `bash -c "touch ~/Documents/x; rm ~/Documents/x"` from the spike tool (Task 1).
   Expected: the `touch` and `rm` rows are launched by the tool, and searching its name finds them. The same commands in Terminal show no launcher. If Claude Code is installed, run one shell command through it and check the same.
5. Import a file rule with path `~/Documents/**` and ops `write delete` under **Policies…**.
   Expected: would-block counts in the Files tab and the Policies window.
6. Log in as a standard user. Expected: only your own file rows are listed. Tick **All users**: admin prompt.
7. `sudo launchctl kill SIGKILL system/com.igorpivnyk.SecurityAgent.daemon`.
   Expected: no eslogger is left; the daemon restarts and eslogger runs again.
8. Revoke Full Disk Access while eslogger runs.
   Expected: eslogger keeps running until it exits; the daemon logs "lacks Full Disk Access"; one `fullDiskAccessLost` is recorded.

CPU check (sa-dev):

1. Sample the CPU of the daemon and eslogger with `ps` once per second.
2. Run a clean `swift build -c release` of `Packages/AgentCore` (the VM has Command Line Tools, not Xcode). Record the event rate.
3. Pass if the two averages sum to at most 30 % of one core. Above 30 %: remove `open` from the eslogger arguments in `ESLoggerProcess.swift`, log a ruling, and re-measure. Without `open`, reads are not seen and `read` rules never match.

### Results

- `m1-run.sh`: pre and post phases exit 0 after reboot; network unchanged; eslogger runs again after boot.
- Grant: step 5 shows "Granted". Re-grant gives "eslogger running" within about 10 s, with `fullDiskAccessRestored`.
- Files: `curl` write and create in `~/Documents` show on curl's network row. `touch` rows from the spike tool show.
- `launchctl kill SIGKILL`: the old eslogger is gone within 1 s; the daemon and eslogger restart; `lsof` count 24.
- Seeded file rule (`touch`, `rm`; `~/Documents/**` write create delete): `file_buckets` would-block 1 for create and delete of `~/Documents/x`; `rule_hits` `docs-write-delete` would-block 2.
- Revoke: the result is in the facts above, with one `fullDiskAccessLost`.
- CPU: daemon average 7.1 %, eslogger average 8.9 %, sum 16.0 % of one core (under 30 %). Peaks about 56 % and 71 %. About 930 events/s. `open` is kept.
- Search: "spiketool" (1 h) lists bash, rm, sh, spiketool, touch and zsh. `touch` rows run by the spike tool show it as launcher; the same `touch` run over SSH shows "—".
- Policies window: the seeded rule shows would-have-blocked 8, enforced 0 (Audit).
- Safari (wikipedia.org): the Safari process and WebKit.Networking each have network and file rows under one origin.
- Standard user `tester`: Monitor shows only tester's file rows. **All users** opens the admin prompt; after it, each app is listed once per user and admin's `~/Documents` rows show. The prompt text then said "network activity"; it now says "network and file activity", and with **All users** each app name ends with its account ("Safari — tester").
- `cat` gives a read row, `mv` a rename row on the old and the new path. `touch` and `rm` run from Terminal.app show no launcher.
- Payload (debug build, 20 000 file rows, 200 origins with three identities each): a full snapshot is 17.9 MB of JSON, 0.28 s to encode and 0.29 s to decode. `recordFiles` holds the history lock 0.25–0.28 s for 20 000 rows. A 1 h history read takes 0.09 s.
- Row count: after about an hour of light use, sa-dev had 59 919 distinct file keys in the last hour, so the 20 000 row cap is reached in normal use.
- Step 1 not checked: `sudo tccutil reset SystemPolicyAllFiles com.igorpivnyk.SecurityAgent` removes the entry, but eslogger keeps launching, even after a daemon restart. Only the Settings toggle (entry set to off) makes launches fail.
- Not run: Claude Code launched-by (Claude Code is not installed in the VM).
- Not recorded: step 1 (shield warning before the grant); `mv` and `cat` rows.
- Found: after an in-place filter upgrade (no reboot), the new extension's Mach service is not registered in launchd. The daemon logs `extension register failed: Couldn't communicate with a helper application` every 30 s and records no flows until a reboot. The filter keeps enforcing. Not caused by M3A.
- Tart GUI: menu-item clicks don't land (open the menu, then use the arrow keys and Return); typed text arrives as "a" (send one key press per letter).

## Known limits (M3 Part A)

- `fork` and `exit` are not subscribed. Candidate events `truncate`, `link` and `clone` are not seen.
- Read and write are inferred (see [eslogger facts](#eslogger-facts-verified-2026-12-16-sa-dbgsa-dev-macos-15-sa-26-macos-2662)).
- Muted activity never counts toward rules (see the Settings note in [Known limits (M3 Part B)](#known-limits-m3-part-b)).
- Path matching is case-insensitive.
- Safari's WebKit processes get their own row.
- Launched-by is for file rows only. It skips platform binaries (shells, `touch`, `rm`), so a non-platform interpreter shows as the launcher. It stops at ancestors that exited unseen.
- The sysctl fallback cannot detect a parent that exec'd between the event and the lookup.
- The fallback identity (static code by path) may differ from eslogger's for Rosetta slices or for binaries replaced on disk; launcher rows then split.
- Subshells without `exec` are not seen.
- Monitoring gaps are not persisted, and kernel drops are not counted.
- The first line arrives about 4.9 s after boot, so earlier file activity is not recorded.
- Full Disk Access can only be granted by hand.
- Safari file and flow rows can split on hosts like 26.7.3, where the platform flag reads false.
- Full Disk Access in Setup shows "checking" forever if eslogger fails for a non-Full-Disk-Access reason.
- A second executable in an app's `Contents/MacOS` is attributed to the app on the file side only. The NE side keeps the executable path.
- Search filters apps, not rows. Searching `claude` shows the `rm` app, whose Files tab lists all its rows, including ones not launched by claude.

## Manual check (M3 Part B)

Run on sa-dev with the M3B build of the daemon and app (see [Build, notarize, copy, activate](#build-notarize-copy-activate)).

1. `Scripts/vm/install.sh --vm sa-dev`, then `Scripts/vm/m1-run.sh --vm sa-dev`. Expected: both phases exit 0.
2. Noise check: use Safari for 5 minutes, open three Terminal shells, and run `git config --global`, `ssh -V` and `security find-identity`. Expected: the **Sensitive** filter lists no app for Safari's profile or the Keychain. Run on sa-dev, then sa-26. Until it holds, adjust owners and ops, and log each change as a `Ruling:`.
3. `cat ~/.ssh/id_ed25519` and `echo >> ~/.zshrc` show highlighted rows. Expected: **Sensitive** lists only those apps, the overview counts match, and a new shell (which reads `.zshrc`) adds no count.
4. One `cat` of 250 files in `~/Documents`, then `cat ~/.ssh/id_ed25519`. Expected: the folded row shows a sensitive count in Live and in 1 h history.
5. From a `~/Documents/x` write row, **+ Rule from selection** (This folder, write). Expected: an audit rule `~/Documents/**` is saved, the history count shows, then the would-block counts. As a standard user, the rule is written with that user's `~`.
6. Settings mute list: add `~/Documents/**`. Expected: the admin prompt appears, new `~/Documents` events stop, and the Change log has `editMuteList` with the added entry. Remove it: events resume.
7. **Mute app** on Terminal's row. Expected: only its file activity is muted.
8. As a standard user without admin, the mute list cannot be changed. Expected: the denied entry is recorded.

CPU check (sa-dev):

1. Run a clean `swift build -c release` of `Packages/AgentCore` (the VM has Command Line Tools, not Xcode). Sample the CPU of the daemon and eslogger with `ps` once per second.
2. Pass if the two averages sum to at most 30 % of one core. Above 30 %: log a ruling before changing anything.

### Results

- `m1-run.sh`: pre and post phases exit 0. An in-place upgrade from a pre-M3A-merge build needed a reboot and reopening the app in the console session before the new extension activated.
- Noise check, round 1 (Apple signing-id owners): too noisy. 11 Apple platform daemons read the login Keychain (networkserviceproxy 1 339 events, identityservicesd, accountsd, sharingd, and others), and 14 hit Safari's data (WebKit.Networking, WebKit.GPU, cfprefsd, containermanagerd, cloudd, Safari agents in the App cryptex, and others).
- Noise check, round 2 (owner = platform process outside `/bin` and `/usr/bin`; 5 min Safari, 3 shells, `git config --global`, `ssh -V`, `security find-identity`): too loose. Command Line Tools `git` and `python3` (`/Library/Developer/CommandLineTools`) read `~/.ssh/id_ed25519` unflagged. The only sensitive row in the noise run was `/usr/bin/security` reading the login keychain, kept on purpose since it can be aimed at the keychain. Shells reading `.zshrc` add no count.
- Round 3 (allow-list `/System`, `/usr/libexec`, `/usr/sbin`): review found leaks. `/usr/bin/tclsh` resolves to a platform binary under `/System`, and `sftp-server`, `jsc` and `PlistBuddy` can be aimed at the files there.
- Final (explicit `.platform` signing-id owner lists for Keychains and Safari data, from the daemons seen on sa-dev, matched on the process only; see [Sensitive list (M3 Part B)](#sensitive-list-m3-part-b)). Final sa-dev noise recheck, on the round 3 build before the explicit lists (the lists cover every reader recorded on sa-dev that day, checked offline against history): only `security` (keychain), `cat` and CLT `git` (private key) and `sshd-session` (`authorized_keys`, from the test's own SSH logins) flagged. `m1-run.sh` passed pre and post on that build. Final build (877dfbf) on sa-dev: `m1-run.sh` pre and post exit 0; noise check (5 sites in Safari over 5 min, 3 zsh and 3 bash shells, `git config --global`, `ssh -V`, `security find-identity`) flagged only `security` (login keychain) and `sshd-session` (`authorized_keys`); 7 origins touched Safari data or Keychains 835 times with no other sensitive count.
- `cat ~/.ssh/id_ed25519` gives a sensitive read row. `echo >> ~/.zshrc` gives sensitive create and write rows for zsh. A new shell's read is not sensitive.
- One `cat` of 250 files, then a new `~/.ssh` file: 200 named rows, plus `(other)` with count 57 and sensitive 1 in history.
- CPU, first run (clean release build of `Packages/AgentCore`, Debug app build): daemon 23.1 % + eslogger 9.9 % = 33.0 %, over 30 %. A sample put `SensitivePaths.isSensitive` at about 89 % of the pipeline. Ruling: `PathGlob.Prepared` and a pre-check, about 7.7× faster per path in a Debug microbenchmark.
- CPU, re-measure: 9.8 % + 11.4 % = 21.2 % (pass). Peaks 79.9 % (daemon) and 96.1 % (eslogger).
- Final build: `cat ~/.ssh/id_ed25519` and `>> ~/.zshrc` flagged, a new shell's `.zshrc` read not flagged; `cat` of 250 files then the key: 200 named rows plus `(other)` count 57, sensitive 1. CPU 8.3 % + 10.1 % = 18.4 % (pass).
- GUI, final build on sa-dev: **Sensitive** filter lists bash, cat, find, security, sed, sshd-session (test commands) and `StorageManagementService` (Apple's storage scanner, which listed `~/.ssh` before this build; since made a disk-scanner owner). Shield shown on the `~/.ssh` row and the folded `(other)` row in Live.
- Rule from selection on a `cat` read of `~/Documents/m3b/f48`: the sheet showed the audit-only note and a history count that updated with the choice (This folder: at least 194 events). Save asked for admin; the policy `cat` (platform `com.apple.cat`, rule `sel-file`, `~/Documents/m3b/**` read, audit) was written and audited as `create`; a later `cat` of a file there counted would-block 1.
- Mute list: adding `~/Documents/m3b/**` asked for admin and was audited as `editMuteList` (entry in the Change log after reopening Settings); new events there stopped while `~/Documents` outside it was still recorded. Removing it asked for admin, was audited, and events resumed. The Change log did not reload after an edit in the open window; fixed (it reloads after each settings edit); on the fix build, removing Terminal from the mute list showed the new entry in the open window. The audit detail shows entries in Swift's default enum form (`{"path":{"_0":"…"}}`).
- Mute app on Terminal: asked for admin, audited as `editMuteList` with `{"platform":true,"signing_id":"com.apple.Terminal"}`; Terminal then recorded nothing while zsh, cat and syspolicyd kept recording. Unmuted afterwards.
- Standard user (`tester`): adding a mute path asked for an administrator name and password; Cancel showed "Not authorized", left the mute list unchanged and was audited as `editMuteList` `denied` for uid 503.
- sa-26 (macOS 26.6.2, Release build 1.0 (2) from `SecurityAgent-1.0-2.dmg`, 2026-12-20): the quarantined app showed the "downloaded from the Internet … checked for malicious software" prompt; Setup's five steps completed. M1 regression (`m1-run.sh --vm sa-26`): pre and post phases all PASS. Step 3: `cat ~/.ssh/id_ed25519`, `ssh-keygen` and bash appending to `~/.zshrc` were sensitive; zsh reading `~/.zshrc` was not. Noise (5 Safari sites over about 5 minutes, 3 zsh and 3 bash shells, `ssh -V`, `security find-identity`): sensitive only for `sshd-session` on `authorized_keys`, `/usr/bin/security` on the login keychain, and two new macOS 26 daemons: `studentd` read the login keychain once, and `apfsd` walked the whole file system (43,838 reads in 9 s, folded into `(other)`) with 1 sensitive path. Nine other origins (Safari, WebKit Networking, networkserviceproxy and six daemons) touched Safari data or Keychains 249 times with no sensitive count. GUI checks and CPU not run on sa-26 (no command line tools there; the VM window does not take computer-use clicks).

## Sensitive list (M3 Part B)

The built-in list in `PolicyEngine/SensitivePaths.swift` (`SensitivePaths.builtIn`). `~` is the event user's home. Ops `change` = write, create, delete, rename; `every` = read, write, create, delete, rename, exec. Display only.

| Pattern | Ops | Owners (not sensitive when matched) |
|---|---|---|
| `~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.gitconfig`, `~/.cargo/config.toml`, `~/.claude/settings.json`, `~/.claude.json`, `~/Library/Application Support/Code/User/settings.json`, `~/Library/LaunchAgents/**`, `/Library/LaunchAgents/**`, `/Library/LaunchDaemons/**`, `/private/var/at/**` | change | disk scanners |
| `~/.ssh/**`, `~/.aws/**`, `~/.config/gcloud/**`, `~/.kube/**`, `~/.docker/config.json`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.cargo/credentials.toml`, `**/.env`, `**/.env.*` | every | disk scanners |
| `~/Library/Keychains/**` | every | Keychain list (platform), disk scanners |
| `~/Library/Safari/**`, `~/Library/Containers/com.apple.Safari/**` | every | Safari list (platform), disk scanners |
| `~/Library/Application Support/Google/Chrome/**` | every | `com.google.Chrome`, `com.google.GoogleUpdater`, team `EQHXZ8M8AV`; disk scanners |
| `~/Library/Application Support/Firefox/Profiles/**` | every | `org.mozilla.firefox`, team `43AQ936H96`; disk scanners |
| `~/Library/Application Support/Arc/**` | every | `company.thebrowser.Browser`, team `S6N382Y83G`; disk scanners |
| `~/Library/Application Support/BraveSoftware/**` | every | `com.brave.Browser`, team `KL8N8XSYF4`; disk scanners |

Platform owners match the process signing ID only (see [Known limits (M3 Part B)](#known-limits-m3-part-b)). Chrome, Firefox and Brave are checked on a VM; Arc is not (same section).

- Keychain list: `com.apple.securityd`, `com.apple.secd`, `com.apple.trustd`, `com.apple.networkserviceproxy`, `com.apple.identityservicesd`, `com.apple.accountsd`, `com.apple.sharingd`, `com.apple.talagent`, `com.apple.assistantd`, `com.apple.dataaccess.dataaccessd`, `com.apple.security.XPCKeychainSandboxCheck`, `com.apple.Spotlight`, `com.apple.Safari`, `com.apple.ScopedBookmarkAgent`, `com.apple.studentd`.
- Disk scanners (owners of every entry): `com.apple.StorageManagement.Service` (storage sizes for System Settings), `com.apple.apfsd` (APFS maintenance).
- Safari list: `com.apple.Safari`, `com.apple.Safari.History`, `com.apple.Safari.PasswordBreachAgent`, `com.apple.SafariBookmarksSyncAgent`, `com.apple.WebKit.Networking`, `com.apple.WebKit.GPU`, `com.apple.WebKit.WebContent`, `com.apple.cfprefsd`, `com.apple.containermanagerd`, `com.apple.cloudd`, `com.apple.deleted`, `com.apple.syncdefaultsd`, `com.apple.UserEventAgent`, `com.apple.localizationswitcherd`, `com.apple.ScopedBookmarkAgent`, `com.apple.appkit.xpc.openAndSavePanelService`, `com.apple.runningboardd`, `com.apple.Safari.SafariLinkExtension`, `com.apple.Safari.SafariWidgetExtension`, `com.apple.Safari.SearchHelper`, `com.apple.AuthenticationServicesCore.AuthenticationServicesAgent`.

The lists were taken from the daemons seen on sa-dev (macOS 15, 2026-12-19) and sa-26 (macOS 26, 2026-12-20). Unlisted daemons show as sensitive (see [Known limits (M3 Part B)](#known-limits-m3-part-b)).

## Known limits (M3 Part B)

- The sensitive list is built in and not editable (MVP §4). Sensitive is display only: recording, rules and would-block counts are the same with or without it.
- The Arc owner is unverified: its signing and team ids come from the vendor's published signature (`SensitivePaths.swift`). Chrome, Firefox and Brave were checked on macOS 26.6.2 (2026-12-27): two sites in each, and none of their own profile accesses, helpers included, counted as sensitive. `cat` and `find` on the same profiles did.
- Google's updater (`com.google.GoogleUpdater`, installed in `~/Library/Application Support/Google`, outside the Chrome app) reads `Chrome/Crashpad/settings.dat`. It is a Chrome owner since 2026-12-27, so none of its accesses to the Chrome profile count as sensitive.
- An Apple daemon missing from the owner lists (for example on macOS 26, or with iCloud signed in) shows as sensitive.
- `sshd-session` reading `authorized_keys` shows at each SSH login. `security` reading the keychain shows (deliberate).
- `~` is the home of the event's user (the process uid). `sudo cat /Users/alice/.ssh/id_ed25519` (root) or another user reading alice's keys is not counted.
- A `.platform` owner or app mute entry matches the process only, never through the enclosing app. A copied Apple tool stays a platform binary, and **Mute app** on a platform app does not mute its in-bundle platform helpers. A `.signed` entry through the app needs the process to have the same team.
- The app bundle's signature is read without a validity check (`CodeIdentity.identity(of:uid:)`). A muted app's helper signed by another team is not muted.
- Claude Code's own `~/.claude.json` writes show as sensitive.
- A folded row shows that sensitive activity happened, not which file. LRU eviction at the global caps can drop sensitive rows like any other.
- A literal `*` in a path acts as a wildcard in a rule from selection, since `PathGlob` has no escape. Rule-from-selection counts are lower bounds.
- Muting applies to file activity only and never counts toward rules (the Settings note: "Muted file activity is not recorded and never counts toward file rules."). A `**` mute entry mutes all file activity (admin only, audited).
- Mute and policy edits from two windows are applied in arrival order. The Settings list does not refresh after **Mute app** until the next edit or reopen. A failed **Mute app** error stays until the next load.
- `MuteEntry` has a hand-written `Codable` with a fixed shape: `{"path":"…"}` or `{"app":{…target…},"name":"…"}` (the target in the same form as policy rules). `settings.json` and the `editMuteList` audit detail use it. The earlier `{"path":{"_0":"…"}}` form no longer loads: on a VM that ran an M3B build with saved mutes (sa-dev, sa-26), delete `/Library/Application Support/com.igorpivnyk.SecurityAgent/settings.json` before installing, or the whole file falls back to the defaults.

## Daemon update (verified 2026-12-26, sa-dev, macOS 15.7.7)

launchd keeps the old daemon running after the app is replaced. At launch, the app compares the running daemon's version and build with the daemon in its own bundle. If they differ, it calls `unregister()`, then `register()` (`InstallSteps.replaceOutdatedDaemon`).

- Right after `unregister()`, `register()` failed every time with "Operation not permitted", although macOS still listed the daemon as allowed. The retry 1 s later worked, with no new approval. The app tries up to 10 times.
- In-place updates from the released 1.1 to build 5, and from build 5 to 4: the new daemon started about 1.1 s after the old one stopped, and the extension reconnected within 0.1 s of that. Policies were kept.
- App killed between `unregister()` and `register()`: no daemon ran until the app was opened again, which registered it. The app keeps a marker (`replacingDaemon` in its defaults) until the daemon is registered; an uninstall clears it.
- Opening the same version again left the daemon running.
- Debug builds of one `CURRENT_PROJECT_VERSION` have the same daemon version, so `Scripts/vm/install.sh` still restarts the daemon itself.
- macOS 26.6.2 (2026-12-27), 1.0 (4) to 1.1 (5): same result, a gap of about 1.1 s, no prompt, policies kept, extension reconnected. Still correct after a restart.
- Standard user (2026-12-27, macOS 15.7.7 and 26.6.2, stock authorization rules): the app replaced as root, then opened by a user without admin rights. The daemon was replaced with no prompt, after a gap of 0.9 s and 1.4 s.
- **Re-enable** (26, 2026-12-27), with a 1.0 daemon behind a running 1.1 app: Protection Status shows "Still running version 1.0…", and the button replaces the daemon in about 1.1 s.
- Uninstall during a replacement (26, 2026-12-27): `Uninstaller` waits for `replaceOutdatedDaemon` before its first step. Before this fix it took the daemon for removed and showed every step as "Removed", and the replacement then registered the daemon again with its data. Checked with the daemon's plist hidden from the bundle: for 3.5 s, the uninstall waited and then removed the daemon and the data; for 6 s, macOS asked for the daemon's approval again, and the uninstall stopped at step 1 with **Retry**.

## Release 1.2 (2026-12-27)

`SecurityAgent-1.2-6.dmg`, built from the code tagged `v1.2`, SHA-256 `dff33727b717d5b81466fefb4be27b51b5ef4a1089093ede23aa4fca27c07ab5`. Tested on a clone of sa-dev (macOS 15.7.7):

- `spctl` accepted the quarantined image and the app inside as `Notarized Developer ID`. The app was opened without the quarantine flag.
- Update from the released `SecurityAgent-1.1-5.dmg`: the daemon was replaced about 1.2 s after the app opened, the extension went from 1.1 (5) to 1.2 (6), the five policies were kept, and no restart or approval was needed.
- `m1-run.sh`: pass, both phases, including the reboot.

This image was not installed on macOS 26. The daemon update was checked there with earlier builds (see [Daemon update](#daemon-update-verified-2026-12-26-sa-dev-macos-1577)).

## Release 1.1 (2026-12-25)

`SecurityAgent-1.1-5.dmg`, built from 7a55cf5, SHA-256 `66207b2a7096ff7f30d3df7d73e8ee5eb90891a66c1da83a864ec74763289e19`. The signature, notarization and Gatekeeper were checked on the build Mac. The image was not installed in a VM: its code is the same as the Debug build tested in [Setup approvals](#setup-approvals-verified-2026-12-24-macos-1577-and-2662-clean-vms), apart from the version number.

## Release 1.0 smoke test (2026-12-23)

Each image was copied to the VM with a quarantine flag, and `spctl` accepted it as `Notarized Developer ID`. Images and builds:

- `SecurityAgent-1.0-3.dmg`: tested on `sa-rel`, a fresh clone of `sa-dev-clean` (macOS 15.7.7).
- `SecurityAgent-1.0-4.dmg`, built from the last code change before `v1.0`, SHA-256 `edab055415415c3902f217f2c2dec4cfe20d4256cbfebb69ade12ffedfc8c9fb`: tested on sa-26 (macOS 26.6.2). It differs from build 3 only in the uninstall sheet. **This is the released 1.0 image.**

| Check | macOS 15, build 3 | macOS 26, build 4 |
|---|---|---|
| Gatekeeper, Setup | pass | pass |
| `m1-run.sh` | pass, both phases | not repeated: it passed on 1.0 (2) and the network code has not changed |
| `block-example-com.json` | covered by `m1-run.sh` | `/usr/bin/curl` to `example.com` blocked, `apple.com` allowed |
| Mute entry after a daemon restart | kept; the muted file is not recorded, one outside is | same |
| Disk and keychain daemons not sensitive | `apfsd`: 91,838 events, 0 sensitive | `studentd`: 213 events including keychains, 0 sensitive; `apfsd` was not seen |
| Uninstall | data and daemon removed, extension removed at the next restart; **Quit** did nothing (fixed in build 4) | data and daemon removed, extension removed at the next restart, **Quit** closes the app |

Found and fixed: **Quit** in the finished Uninstall sheet did nothing, on sa-26 (1.0 (2)) and sa-rel (build 3). AppKit ignores `terminate` while a sheet is open (`preventsApplicationTerminationWhenModal`), which would also block the menu's **Quit** and a restart of the Mac. `UninstallView` clears the flag once the uninstall is done. The fix was checked on macOS 26 only.

## Setup approvals (verified 2026-12-24, macOS 15.7.7 and 26.6.2, clean VMs)

- `SMAppService.daemon` reports `.notFound`, not `.notRegistered`, before the first registration.
- `register()` throws "Operation not permitted" while the status is `.requiresApproval`. macOS also shows a banner ("Background Items Added" on 15, "App Background Activity" on 26).
- `openSystemSettingsLoginItems()` opens Login Items & Extensions with the daemon's switch in view, under **Allow in the Background** (15) or **App Background Activity** (26).
- The extension request shows an alert on top of Settings: **OK** (default) or **Open System Settings**. The second opens the Network Extensions sheet with the extension's switch, over the same page; **Done** returns to the daemon's switch.
- Each switch asks for the admin password. The order does not matter.
- On a small screen the banners can cover the switches.
- `OSSystemExtensionRequest.deactivationRequest` always asks for the admin password: its right, `com.apple.system-extensions.admin`, is `authenticate-admin-nonshared`, so a password entered for another right does not count.

One-button Setup, Debug builds of 2026-12-24:

- First install (both): the filter prompt appears by itself within 0.1 s of the extension's approval. Two passwords (daemon, extension) and one **Allow**. The icon does not warn without Full Disk Access.
- Settings visits: one is enough if both switches are turned on in it. Otherwise **Install** opens Settings again; that happened on 15.
- App quit before any approval, daemon approved while it was closed (26): the app opens Setup at the next launch, and **Install** opens Settings for the extension. macOS shows no second extension alert then: use **By Category** → **Network Extensions** ⓘ.
- Uninstall, then **Install** without a restart (15): works. The new extension copy activates next to the old one, which stays `[terminated waiting to uninstall on reboot]`. The daemon needs no new approval and Full Disk Access is kept.
- Filter turned off in Settings, then a newer build installed (15): the filter stays off, the icon warns, and **Re-enable** turns it on with no prompt.
- Restart after the install (26): daemon, extension and filter come back, and Setup stays closed without Full Disk Access.
- Full Disk Access (both): Setup shows "Granted" and Files lists activity. On 26 the running daemon picked it up 4 s after the grant. macOS offers to quit and reopen the app; **Later** works too.
- **Don't Allow** in the filter prompt (15, 2026-12-27): the Filter row shows "Not configured (Could not save the configuration: permission denied)", and **Install** asks again.
- App quit before any approval, daemon approved while it was closed (15, 2026-12-27): as on 26. Setup opens at the next launch, **Install** opens Settings, and the extension's switch is under **Network Extensions** ⓘ. The filter prompt then appears by itself.

## Known limits

- A peeked flow completes its TCP handshake before the decision, and the server may send data before it (see [NE data path](#ne-data-path-verified-2026-12-07-sa-dbg-macos-15-guest)).
- SNI is sent by the client. A client that lies about its SNI can spoof an `except.hosts` entry.
- An ask answer for an SNI-derived host covers any IP that claims that name, for 10 minutes.
- Root flows never prompt; they get the rule's default at timeout.
- Hostnames are not peeked just for display; a peek happens only when a rule's verdict depends on the hostname.
- A prompt raised in the data phase has about 10 s before the server drops the handshake. The answer is cached for the next attempt.
- Flows in the first seconds after boot pass unfiltered.
- Match counts judge each history row by its endpoint label; rows do not keep the resolved IP. `history(.day)` returns the 20 000 most recently seen keys at most, so counts can be low on a busy history.
- Host rules never count host rows on port 53, since the evaluator ignores the hostname there.
- Rows whose endpoint is an IP offer no host rule from selection.
- The domain choice has no public-suffix list: for `a.co.uk` it offers `co.uk` and `*.co.uk`.
- `ruleHits` checks no authorization, so any caller reads the rule hit counts.
- Hit clearing on a rule change and hit writes from reports are separate calls. A report already in flight can add hits to a re-added rule.
- A daemon crash between the store write and the audit entry leaves a stored change without an entry.
- The Policies window refreshes only on open and after its own changes.
- If the audit log is corrupt, it is moved aside and a fresh one started. If the `auditLogReset` append then fails, or the daemon dies first, the reset has no entry. The moved-aside file is kept.
- If `PolicyStore.put` throws after the atomic write landed (setting file attributes), the change is not undone: it keeps only a `failed` entry and is published by the next change or start.
- Delete rule and Delete policy ask for no confirmation beyond the admin prompt.
- Rule from selection targets the flow's app. On sa-dev a `curl` row in Terminal targeted `curl` (checked 2026-12-11).

## Known limits (M2 Part B2)

- Root flows are not notified.
- No notification is posted while the app is not running.
- A reset or deleted audit log hides the previous run's unclean stop.
- A failed `daemonStop` append reads as an unclean stop at the next start.
- An invalid `settings.json` falls back to the defaults and writes only a fault log, no audit entry.
- A shorter retention applies at the next prune, at most 10 minutes later.
- The Change log shows the newest 5 000 entries.
- Change log export is not audited.
- Rebooting while the Uninstall sheet is open after step 1 deletes the data.
- A stale extension `snapshot.json` may enforce old policies briefly after a reinstall.
- A sweep failure is only logged.
- A policy change landing during the uninstall sweep can make the sweep fail (nothing recreates the state directory afterwards); the Uninstall sheet then warns that the data was not deleted.
- Uninstall stops at step 1 when the daemon is registered but unreachable or awaiting approval (Retry only).
- A 25–72 h retention keeps data that no Monitor range shows (the longest range is 24 h).

## VM checklist

Items only a VM can confirm. The results of platform checks 1–6 are in the table above.

- Does notarization accept the Debug build, which embeds `SecurityAgent.debug.dylib`? If not, use a Release build.
- Pre-create the authorization right as `allow`, start the daemon, and check that the right is reset to `authenticate-admin`.
- Does a flow resumed before its pause verdict is recorded still complete? The paused-map entry is registered before `newFlow` is called.
- Does a burst of 20+ flows from an uncached app all complete when the extension starts from an older `snapshot.json`? Count flows with a nil endpoint.
- For a bundled app, does `SecCodeCopyPath` return the bundle directory, so path targets match `/Applications/Foo.app`? Does a sandboxed app under `/Users` resolve?
- Where does the admin prompt come from? Is it one prompt per import, and is Touch ID offered?
- At launch, does the menu-bar label's `onChange` open Setup once? Does quarantine removal stop re-translocation after Move to Applications?
- If `propertiesRequest` never replies, does `needsSetup` stay nil and Setup stay on "Checking…"?
- Does a helper process fold into its app's row in the Monitor (exact `origin.app` identity)?
- Does ticking **All users** prompt for admin, and does a denial revert the view to own traffic?
- Does closing and reopening the Monitor show own traffic only, without a prompt?
