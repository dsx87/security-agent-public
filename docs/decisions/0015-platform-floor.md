# 0015 — macOS 15+ / iOS 18+, Swift 6

- Status: Accepted · Date: 2026-10-14 · Spec: §2

## Context
The author develops on macOS 26 with Xcode 27. Supporting the previous OS release widens the audience.

## Decision
Targets: macOS 15+ (agent and host app), iOS 18+ (companion). Swift 6 with strict concurrency, SwiftUI.

## Consequences
- Networking uses `NWConnection`/`NWListener`, not the macOS 26 `NetworkConnection` API.
- macOS 27-only APIs (e.g. `es_new_descendants_client`) can only be optional.

## Alternatives rejected
- macOS 26+ only — newer APIs, smaller audience.
