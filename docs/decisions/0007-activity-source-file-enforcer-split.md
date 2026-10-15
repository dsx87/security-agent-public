# 0007 — Separate `ActivitySource` and `FileEnforcer` protocols

- Status: Accepted · Date: 2026-10-14 · Spec: §6

## Context
An earlier "FileProvider" abstraction mixed two jobs: reporting what happened and blocking operations. In v1 these come from different mechanisms (`eslogger` reports, fences block); ES would do both.

## Decision
Two daemon-side protocols, each with one job:
- `ActivitySource` — reports process and file events, with health.
- `FileEnforcer` — applies compiled policies, reports decisions, declares `coverage` (`systemWide` or `launchedTrees`).

Both feed the same aggregation. A **Protection status** panel shows which source and enforcers are active and any gaps.

## Consequences
- Implementations can be swapped or combined (`eslogger` + fences now; ES later as both).
- The UI can be honest about coverage instead of implying system-wide protection.

## Alternatives rejected
- One combined provider — forces every implementation to do both jobs.
