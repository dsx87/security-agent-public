# 0001 — Positioning: a simple tool for Mac developers

- Status: Accepted · Date: 2026-10-14 · Spec: §1

## Context
The author used file/network monitors that were bloated and got in the way. A product review found the gap is a single per-app view of file **and** network activity; Little Snitch, Tiny Shield and Santa/Workshop each cover only part of it. Recent supply-chain incidents (Shai-Hulud, Nx "s1ngularity", GlassWorm, LiteLLM on PyPI) hit developer toolchains and AI coding agents.

## Decision
Position the app as *"see and fence what your tools, dependencies and AI agents do"*. Primary audience: Mac developers running package managers and AI agents; secondary: privacy-minded prosumers. Every feature must serve "see what apps do, and stop what you don't want"; anything else is deferred. The controller and iOS companion are optional layers, not the pitch.

## Consequences
- Fenced runs and run reports are the core differentiator (0008), so they are built first (0014).
- Feature requests are checked against the scope rule; deferrals go to spec §17.

## Alternatives rejected
- General-purpose firewall (Little Snitch territory) — crowded, and network-only.
- Enterprise EDR / fleet management — out of scope for a simple tool and a solo author.
