# Developer setup

How to build, sign, notarize and run SecurityAgent (host app, root daemon, Network Extension content filter) during development.

Identifiers used below: team ID `T` = `FCLYBXX3KC`, bundle prefix `P` = `com.igorpivnyk.SecurityAgent`. Both are project build settings (`DEVELOPMENT_TEAM`, `BUNDLE_ID_PREFIX`); the targets read them at runtime from the Info.plist keys `SATeamID` and `SABundlePrefix`.

| Component | Signing identifier | Notes |
|---|---|---|
| Host app | `P` | installs the daemon and the extension |
| Root daemon | `P.daemon` | launchd label `P.daemon`, Mach service `P.daemon.xpc` |
| NE extension | `P.filter` | app group `T.P`, Mach service `T.P.filter.xpc` |

## Which loop to use

**Primary loop: Developer ID.** Manual signing with the "Developer ID Application" identity, Developer ID provisioning profiles, NE entitlement value `content-filter-provider-systemextension`, notarized build, macOS 15 VM with SIP **on**. This is what the project is configured for.

**Fallback loop: Apple Development.** Use it only if the primary loop refuses to activate the extension. Development identity and profiles, NE entitlement value `content-filter-provider`, no notarization, VM with SIP **off** and `systemextensionsctl developer on`. See [Signing settings](#signing-settings-for-both-loops) for the switch.

Which loop works is recorded under [Platform facts](#platform-facts-verified) once checked on the VM.

## VM creation (macOS 15 guest)

Never activate the extension on your own Mac during development; use a VM you can throw away.

Either tool works; both use Apple's Virtualization framework.

**Tart** (CLI):

```sh
brew install cirruslabs/cli/tart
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
5. **Activate** in the VM: open the app and press, in order:
   - **Register daemon** — approve in System Settings → General → Login Items & Extensions (the app opens it).
   - **Activate extension** — approve in System Settings → General → Login Items & Extensions → Network Extensions.
   - **Enable filter** — allow the content filter in the system prompt.

   The daemon's launchd plist sets `RunAtLoad` and `KeepAlive`, so launchd starts it as soon as it is registered and approved, and restarts it if it exits.

   Check: `systemextensionsctl list` shows `P.filter` as `[activated enabled]`; `sudo launchctl print system/P.daemon` shows the daemon running.

On the next **Activate extension** the app answers `.replace` when the system asks whether to replace the active extension. Expected (not yet checked): the system compares bundle versions, so bump `CURRENT_PROJECT_VERSION` when the extension changes.

## Removing the extension

- **SIP off** (fallback loop): `systemextensionsctl uninstall T P.filter`.
- **SIP on** (primary loop): `systemextensionsctl uninstall` is refused. Delete `/Applications/SecurityAgent.app` and reboot the VM; the system removes the extension of a deleted app on reboot.
- To stop the daemon: `sudo launchctl bootout system/P.daemon` (killing the process is not enough: `KeepAlive` restarts it). Expected (not yet checked): its registration is dropped once the app is deleted.
- Expected (not yet checked): the filter configuration is listed, and can be removed, in System Settings → Network → Filters.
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

Checked on a macOS 15 VM with the walking skeleton. Nothing below is verified yet.

| # | Check | Result |
|---|---|---|
| 1 | `systemextensionsctl list` shows the extension `[activated enabled]`; which loop works (and the error text if the primary loop refused) | pending — author runs on VM |
| 2 | The daemon log shows `extension connected, applied revision <n>` after each (re)connect (root daemon reaches the extension's Mach service under its app-group name) | pending — author runs on VM |
| 3 | A daemon whose code-signing requirement names a different signing identifier is refused by the extension's listener | pending — author runs on VM |
| 4 | Token identities for Safari, Chrome, one Electron app (e.g. VS Code) and `curl` to an IP: what the process token and the app token resolve to; which apps need Task 8's `AppBundle.outermost` fallback | pending — author runs on VM |
| 5 | `bytesInboundCount` for `curl -o /dev/null` of a known 10 MB file: cumulative per flow or per interval | pending — author runs on VM |
| 6 | `remoteHostname` is set for Safari / `nscurl` flows and nil for `curl` flows | pending — author runs on VM |
