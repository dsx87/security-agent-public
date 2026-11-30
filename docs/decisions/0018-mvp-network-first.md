# 0018 — MVP: network first, fences postponed

- Status: Accepted · Date: 2026-11-30 · Spec: MVP design §1, §5 · Supersedes: the milestone order in 0014

## Context
The author wants a working MVP as soon as possible, built around the Network Extension, Endpoint Security readiness and a secure macOS app. A fences-first, CLI-first alpha has none of these, and fences roughly double the MVP (proxy, profile compiler, escape matrix).

## Decision
- MVP = host app + root daemon + NE system extension, with file activity from `eslogger` behind `ActivitySource`.
- Milestones: M0 foundations → M1 network vertical slice → M2 network complete → M3 files → notarized release.
- Fenced runs (0008) are the first milestone after the MVP, starting with the S1 spike. M-ES stays conditional (0006). The validation gate in 0014 still governs server mode and the iOS companion.
- Postponed: server mode, Go controller, iOS companion, form-based policy editor, "Test this policy", JSON Schema file.

## Consequences
- The first demo is a blocked host that stays blocked with the daemon killed.
- The "AI agent fence" differentiator from 0001 arrives after the MVP.

## Alternatives rejected
- No daemon (host app ↔ NE extension only) — no file activity (`eslogger` needs root; the extension is sandboxed), nowhere for ES to plug in, thinner authorization story.
- Fences in the MVP — too slow for the goal.
