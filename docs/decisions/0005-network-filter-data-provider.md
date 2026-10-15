# 0005 — Network enforcement with `NEFilterDataProvider`

- Status: Accepted · Date: 2026-10-15 · Spec: §7

## Context
Three Network Extension options exist: a packet filter (`NEFilterPacketProvider`: packets, no app identity), a data filter (`NEFilterDataProvider`: flows with app identity, verdicts only), and a transparent proxy (`NETransparentProxyProvider`: flows with app identity, but the extension terminates and re-originates every claimed connection). Our features are destination-based rules (allow / block / ask) and per-app monitoring.

## Decision
Use `NEFilterDataProvider`. It sees every TCP/UDP flow with the source app's audit token, gives allow / drop / pause verdicts while the kernel moves the bytes, and reports byte counts.

## Consequences
- Low overhead; a bug or stall in our extension doesn't sit in the data path of every connection.
- Coexists with VPNs and other filters.
- Cannot throttle, modify or reroute traffic; content inspection of TLS is impossible (non-goal).
- `ask` holds TCP only: a paused UDP flow is dropped after 10 s.
- Host rules depend on knowing the hostname (`remoteHostname` or SNI); IP/CIDR rules always match.

## Alternatives rejected
- Transparent proxy — our process would carry every byte; worth it only for rerouting or throttling. It may return later as a separate extension for SDP perimeter (0012).
- Packet filter — no app identity.
