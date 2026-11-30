# 0017 — Hash-chained audit log of protection changes

- Status: Amended by 0020 · Date: 2026-10-15 · Spec: §12.5

## Context
A security tool must answer "who weakened protection, and when?". Activity history (24 h) and diagnostic logs (rotated, for debugging) don't serve that: they expire quickly and aren't designed as evidence.

## Decision
The daemon keeps an append-only audit log of every protection change (policies, modes, enrollment, codes, pairing, weakening settings, extension/filter state), with actor, source, revisions and result. Entries are hash-chained (spec §12.5 defines the encoding), kept 90 days by default, shown as **Change log** in Settings and on the companion, and uploaded to the controller in server mode without being dropped from the backlog.

## Consequences
- Every change path must go through the daemon (already true) and emit an entry; tests cover each path.
- The hash chain (fixed length-prefixed encoding, zero genesis, in the cross-language fixtures) detects corruption and naive edits. Without a key it is not proof against root: in serverless mode a root-capable actor can rewrite or delete the log; in server mode the controller keeps each device's latest hash and detects rewrites.

## Alternatives rejected
- Reusing the activity history — 24 h retention and different shape.
- Reusing diagnostic logs — rotated away, not structured, not tamper-evident.
