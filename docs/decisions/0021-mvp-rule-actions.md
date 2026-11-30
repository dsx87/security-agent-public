# 0021 — MVP rule actions, ask scope and read access

- Status: Accepted · Date: 2026-11-30 · Spec: MVP design §4 · Amends: 0009

## Context
0009 defined `block | alert | ask` plus per-rule `user_note`. Without ES, file rules cannot be enforced. The MVP must stay small, and per-connection `ask` prompts would flood the user for browsers. With fenced runs gone, the daemon lost its per-user read rule (run ownership).

## Decision
- Network rules: `block | ask`, plus the `audit` flag. No `alert`, no `user_note`; enforced blocks post a notification rate-limited to 1 per (app, rule) per 60 s.
- File rules: `action: block` with `audit: true` required — "would have blocked" only, until ES.
- A target matches a process if the process **or its responsible app** matches, so rules on an app cover its helpers.
- An `ask` answer settles all paused flows from the same app to the same destination and is remembered for 10 minutes, cleared on any policy change; timeout defaults are not cached.
- Reads are scoped by caller UID; other users' and system activity needs the admin right.

## Consequences
- MVP policy files stay valid when `alert`, `user_note` and enforcing file rules return.
- The NE extension needs a pending-ask table and a bounded decision cache.
- History rows carry the process UID.

## Alternatives rejected
- Per-connection ask answers — prompt floods.
- Any signed host-app session reads everything — weak multi-user privacy.
