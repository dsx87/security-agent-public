# 0002 — Developer ID distribution, not the Mac App Store

- Status: Accepted · Date: 2026-10-14 · Spec: §2

## Context
The host app and the `fence` launcher must start arbitrary commands, which an App-Sandboxed process cannot do. Apps using Endpoint Security cannot ship on the Mac App Store either.

## Decision
Distribute outside the App Store: Developer ID signed and notarized. The app must be installed in `/Applications` (required to activate system extensions).

## Consequences
- Updates are our responsibility (no App Store updater).
- No App Store discovery; distribution through GitHub releases and community channels (0014).

## Alternatives rejected
- Mac App Store — impossible for the unsandboxed launcher and for ES.
