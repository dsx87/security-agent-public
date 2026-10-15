# 0013 — iOS companion via controller or the Mac; changes signed per request

- Status: Accepted · Date: 2026-10-14, revised 2026-10-15 (review fixes) · Spec: §11, §14

## Context
The companion views activity and manages policies. In server mode it can talk to the controller. In serverless mode there is no server; comparable products (Little Snitch Mini, iStat Server) use the Mac itself. Reviews found that "authorization granted at pairing" made the host app a confused deputy.

## Decision
- **Server mode:** the phone enrolls with the controller as an `operator`.
- **Serverless:** the **Mac acts as a mini-controller** over the local network — host app `NWListener`, Bonjour, QR pairing, TLS 1.3 with mutually pinned certificates; remote access over the user's own VPN.
- Same companion API in both modes, so the phone has one client.
- **Every policy change is signed by the phone's Secure-Enclave operator key** over a daemon nonce; the host app only relays and the daemon verifies. Pairing registers the key; it grants no standing authority.

## Consequences
- A listening port on the Mac and the iOS local-network permission prompt.
- A CloudKit relay ("anywhere without a VPN") stays a later option.

## Alternatives rejected
- No companion in serverless mode — loses the feature for the default mode.
- CloudKit relay first — more moving parts; added later if wanted.
