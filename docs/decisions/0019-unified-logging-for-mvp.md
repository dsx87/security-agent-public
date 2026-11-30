# 0019 — Unified logging for the MVP

- Status: Accepted · Date: 2026-11-30 · Spec: MVP design §7 · Supersedes: 0016

## Context
0016 specified per-component rotated text files with locking, inode checks and a merge command. That is real work that shows nothing the MVP is meant to show.

## Decision
All Apple components log with `os.Logger` (subsystem = bundle identifier, one category per component). User activity is logged at `.debug` with `privacy: .private`. The README documents `log stream` and `sudo log collect`. Export diagnostics is postponed.

## Consequences
- No custom logging module to build or test.
- The trade-offs 0016 named come back: system-controlled retention, redaction, admin needed to collect logs.

## Alternatives rejected
- Keeping 0016's files — cost without enough value at this stage; can return if bug reports need it.
