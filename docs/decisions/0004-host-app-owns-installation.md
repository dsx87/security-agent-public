# 0004 — The host app installs, activates and repairs; the daemon detects

- Status: Accepted · Date: 2026-10-15 · Spec: §4.1

## Context
`SMAppService.daemon().register()`, `OSSystemExtensionRequest.activationRequest` and `NEFilterManager.saveToPreferences` act on the calling app's own bundle and need the user session and user approval. A root daemon has neither. The user can also turn the filter off in System Settings.

## Decision
All install, update, uninstall and re-enable steps run in the host app, through a guided onboarding (one screen per step). After setup, enforcement does not depend on the host app. The daemon detects problems (extension `stopFilter` reason, unreachable Mach service) and records protection gaps; the host app offers **Re-enable**, which needs the user's approval again.

## Consequences
- Mode lock and self-protection cannot stop a user from disabling the filter; it is detected and reported, not prevented (Known limits).
- Full Disk Access for the daemon is a manual step (a LaunchDaemon cannot prompt).

## Alternatives rejected
- Daemon-driven installation — not possible with these APIs.
