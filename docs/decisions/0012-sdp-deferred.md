# 0012 — SDP deferred; server mode is mTLS + signed bundles

- Status: Accepted · Date: 2026-10-15 · Spec: §10, §17 · Supersedes the SDP/SPA design in spec rev 1–5

## Context
Rev 5 put Single Packet Authorization (SPA) in front of the controller and reserved a `perimeter` field. In practice SPA only hid the controller's port: a userspace listener still completes the TCP handshake (true hiding needs firewall integration), enrollment can't send SPA before it has a key, and NAT/shared IPs and UDP-blocking networks add fragility. mTLS with device certificates already restricts the controller to enrolled devices. Real SDP value — gateway-mediated access to protected resources — needs a traffic-rerouting extension, a separate product direction.

## Decision
Server mode uses **TLS 1.3 mutual authentication + Ed25519-signed policy bundles**, no SPA. The `perimeter` field is removed from schema v1. "SDP perimeter (gateway + SPA)" is listed under Later; a `perimeter` field would arrive with a new schema version.

## Consequences
- Simpler M4; review findings about SPA enrollment and replay no longer apply.
- If SDP returns, it is built properly as the perimeter feature, likely with a transparent proxy or packet tunnel (0005).

## Alternatives rejected
- Keeping SPA — cost and fragility outweigh a stealth-only benefit.
