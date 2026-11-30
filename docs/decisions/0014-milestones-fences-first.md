# 0014 — Fences first, S1 pass/fail matrix, validation gate

- Status: Order superseded by 0018 · Date: 2026-10-15 · Spec: §16

## Context
Fences are the core differentiator (0001) and the riskiest mechanism (deprecated API, escape routes, nesting, proxy behaviour). Both reviewers recommended proving them before building the NE extension. Server mode and the companion are expensive and only worth it with real demand.

## Decision
- **S1** is a 2–3 day throwaway spike run as a **pass/fail matrix** (escapes, nesting, proxy credentials, paths/operations, attribution, `eslogger` Full Disk Access and cost). Failures in the critical items send the design back to the spec.
- Order: M0 foundations → S1 → **M1 fences + `eslogger` (CLI-first alpha with a minimal menu-bar app)** → M2 NE + Monitor → M3 editor.
- **Validation gate** after M3: 6 weeks public; ≥ 300 stars or ≥ 1,000 downloads, plus ≥ 5 requests for sync or a companion, before M4 (server) and M5 (iOS).
- M-ES is not scheduled until the entitlement is granted.

## Consequences
- The riskiest assumption is tested before most code is written.
- An early alpha reaches the primary audience sooner.

## Alternatives rejected
- Network first (the earlier order) — builds the less novel part first and leaves the core risk for later.
