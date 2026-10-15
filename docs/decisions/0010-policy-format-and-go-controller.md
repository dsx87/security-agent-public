# 0010 — JSON + JSON Schema policies; Go controller

- Status: Accepted · Date: 2026-10-14, reasons revised 2026-10-15 · Spec: §5, §10.7

## Context
Policies are used by Swift (Mac, iOS) and by the controller. The controller (M4, after the validation gate) needs mTLS with client certificates, CSR-based enrollment, Ed25519 signing, REST + WebSocket, SQLite, a single binary / Docker image, and an admin CLI. It also implements policy logic the Mac daemon has too: schema validation, applying offline edit logs, conflict detection, `locked` enforcement, bundle assembly.

## Decision
- The controller is written in **Go**, because:
  - Go's standard library is the best fit for the job (`crypto/tls`, `crypto/x509` incl. CSRs, `crypto/ed25519`, `net/http`), with trivial static binaries and small images;
  - it is one of the main backend languages and widespread among people who self-host and extend such tools;
  - if SDP returns (0012), the controller is extended rather than rewritten.
- Policies are JSON validated by a versioned **JSON Schema** (`schema/policy.v1.json`), the single source of truth for the model in both languages.
- **Golden fixtures** run in both the Swift and Go test suites: valid/invalid policies, bundles, and edit logs with their expected results (accepted / conflict / rejected, resulting policy set). Edit and conflict semantics are specified by these fixtures, not only by prose.
- Signatures cover the exact transmitted bytes, so the two languages never need to agree on canonical JSON.

## Consequences
- Policy logic is implemented twice; drift is caught by the schema and shared fixtures, which must cover every edit/conflict rule.
- Two toolchains and two CI jobs (macOS for Swift, Linux for Go).
- Import/export uses the same JSON format in every mode.

## Alternatives rejected
- **Swift server (Hummingbird/Vapor)** — would share the policy logic and remove drift, but a smaller server ecosystem.
- **Rust** — strong TLS and safety, but slowest to write for an example controller; logic duplicated anyway.
- **TypeScript/Node** — logic duplicated, heavier deployment, and awkward for a product that warns about npm supply-chain attacks.
- **Java/Kotlin** — capable, but a JVM (or GraalVM native-image) is heavier to self-host than a static binary, and keystore-based mTLS is clumsier than Go's `crypto/tls`.
- **C++** — no memory safety for a network-facing security service, no standard HTTP/TLS stack, slow to develop.
- **Python/FastAPI** — logic duplicated and a weaker fit for a security service.
