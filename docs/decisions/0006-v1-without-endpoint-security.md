# 0006 — v1 without Endpoint Security; ES is a conditional milestone

- Status: Accepted · Date: 2026-10-14 · Spec: §2, §6, §16

## Context
The Endpoint Security client entitlement is Apple-restricted and hard to get for individual developers; the author will request it but expects denial. Apple's `es_new_descendants_client` (macOS 27) needs the same entitlement, so it is no way around it.

## Decision
v1 needs no ES entitlement and no SIP changes:
- file and process **monitoring** via `/usr/bin/eslogger`, spawned by the root daemon (needs Full Disk Access);
- file **enforcement** via fenced runs (0008), covering launched process trees.

The ES extension is milestone **M-ES**: started if the entitlement is granted, cancelled if denied. It would replace `eslogger` as the source and add system-wide enforcement and self-protection.

## Consequences
- No system-wide file blocking in v1; only fenced runs are enforced.
- `eslogger` output is not a stable API: tolerant decoding, per-version fixtures, "degraded" health instead of failing.
- Without ES, `locked` and mode lock hold only against non-admin users and user-level code.

## Alternatives rejected
- Waiting for the entitlement before building — blocks the project on an uncertain approval.
