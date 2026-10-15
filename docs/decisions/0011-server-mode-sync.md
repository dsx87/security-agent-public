# 0011 — Server-mode sync: controller authority, tighten now, loosen on acceptance

- Status: Accepted · Date: 2026-10-14 · Spec: §3, §10, §12.2

## Context
The author wants policies synced both ways (local edits update the controller and vice versa), with some policies kept cloud-only so local changes can't override them. Devices may be offline.

## Decision
- Two modes: **serverless** (default, local store only) and **server** (controller is the source of truth).
- Per-policy `locked` flag, owned by the controller; the daemon rejects any local change to a locked policy, including to `locked` itself.
- Offline edits are split into rule-level additions and removals: **additions apply immediately**, **removals/loosening wait** for the controller. Deny wins, so a device is never less protected than before an edit.
- Conflicts: the controller's version wins; the local version is kept as a **conflicted copy** (draft, not enforced).
- **Mode lock**: leaving server mode needs a controller-signed unenroll code or the device's recovery code.

## Consequences
- No need to decide whether one glob is "stricter" than another.
- Open protocol issues (overlay expressiveness, fail-open recovery, signed mode-lock state, certificate lifecycle) are deferred to the M4 spec (spec §10.8).

## Alternatives rejected
- Last-writer-wins — would let an offline device loosen controller policy.
- Holding all offline edits until reconnect — delays tightening for no benefit.
