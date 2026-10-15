# 0003 — Host app + root daemon hub + separate system extensions

- Status: Accepted · Date: 2026-10-14 · Spec: §4

## Context
Something must run while the window is closed: hold policies, write history, sync with the controller. Extensions have deadline-critical paths (ES must answer AUTH events in time; NE must not stall flows).

## Decision
- **Host app** (menu-bar + windows): UI, notifications, `ask` prompts, authorization prompts, installation (0004). Never enforces.
- **Agent daemon** (root LaunchDaemon via `SMAppService`): the hub — policy store, history, sync, aggregation merge. Never on a deadline-critical path.
- **NE system extension** and, if entitled, a **separate ES system extension**: enforce and aggregate only; each keeps a cached policy snapshot so enforcement survives daemon restarts.
- A shared Swift package holds the policy model, schema validation, matcher and XPC protocols.

## Consequences
- Slow disk and network work never runs next to time-limited decisions.
- Network filtering works without ES (0006); an ES crash doesn't drop network filtering.
- More components to install and supervise (0004).

## Alternatives rejected
- ES extension as the hub — slow work next to deadline-critical decisions.
- One combined system extension — a single crash takes down both file and network protection.
