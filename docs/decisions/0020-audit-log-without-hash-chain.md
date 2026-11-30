# 0020 — Audit log without a hash chain until the controller

- Status: Accepted · Date: 2026-11-30 · Spec: MVP design §6 · Amends: 0017

## Context
0017 adds a hash chain whose only strong guarantee comes from the controller keeping each device's latest hash. Serverless, a root-capable actor can rewrite the chain anyway.

## Decision
The MVP keeps the daemon-written, append-only audit table (no update or delete paths except 90-day pruning) and the Change log view, without the hash chain or its encoding. The chain returns with the controller.

## Consequences
- Corruption and naive edits are not detected in the MVP.
- No cross-language encoding fixtures needed yet.

## Alternatives rejected
- Building the chain now — little security value without a verifier outside the Mac.
