# 0008 — Fenced runs: Seatbelt profile + authenticated per-run proxy

- Status: Accepted · Date: 2026-10-14, revised 2026-10-15 (review fixes) · Spec: §5, §6.2

## Context
Without ES (0006) there is no system-wide file blocking. The primary risk (0001) is commands the developer launches: package installs and AI agents. The Seatbelt API `sandbox_init_with_parameters` works without any entitlement and is inherited by every descendant process, but it is deprecated and SBPL is undocumented. Reviews and tests on macOS 26 found escape routes, impossible nesting and proxy weaknesses.

## Decision
- `fence run -- <cmd>` applies a generated profile through a small C helper and runs a **local proxy per run**.
- Every profile includes a **containment baseline**: no direct network (including Unix sockets) except the proxy and an explicit socket allowlist; Launch Services, Apple Events and their Mach services denied; signals restricted to the run.
- The proxy requires **per-run credentials**, evaluates hostname and resolved IP together, and connects only to the address it evaluated.
- The **proxy is the network enforcer** for fenced traffic; the NE extension only records it (no double prompts or counts).
- Each deny compiles with its own exceptions and a `run:<id> rule:<id>` message for attribution; paths are canonicalized at compile time.
- Presets `installers` and `ai-agent` ship enforcing.

## Consequences
- Covers only launched process trees; no file `ask` (profiles are fixed per run).
- Nested sandboxes are impossible: self-sandboxing tools must run with their own sandbox off inside a fence.
- System-wide (signature-based) network policies don't apply inside fences.
- Fences protect against code inside the fence, not against the user.
- The `FileEnforcer` protocol (0007) keeps the deprecated mechanism replaceable.

## Alternatives rejected
- ES-based enforcement — needs the restricted entitlement (0006).
- NE-only network control for fences — would leave file access unenforced and attribute traffic to individual processes, not runs.
