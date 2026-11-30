# 0009 — Rule actions block / alert / ask, audit by default

- Status: Amended by 0021 · Date: 2026-10-14 · Spec: §5, §9

## Context
A rule needs to block, merely watch, or let the user decide. File decisions can't wait for a person (ES deadlines; fence profiles are static), and a paused UDP flow is dropped after 10 s. New rules risk breaking apps before the user knows what they match.

## Decision
- Actions per rule: `block`, `alert`, `ask`. `ask` is network-only and TCP-only; UDP gets `ask.default` immediately.
- How the user is told is a per-rule `user_note` `{mode: silent | banner | alert, message}`.
- Per-rule `audit` flag: evaluated but never changes the outcome; recorded as "would have blocked". New rules (editor, rule from selection, companion) default to audit + silent; built-in fence presets ship enforcing.
- Strongest enforcing action wins: block > ask > alert > allow.

## Consequences
- Users can try a rule against real traffic before enforcing it ("Start enforcing").
- "Test this policy" replays history against a draft.

## Alternatives rejected
- Block + notify only — no way to watch without blocking.
- `ask` for files — impossible within ES deadlines and static fence profiles.
