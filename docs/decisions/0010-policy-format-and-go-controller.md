# 0010 — JSON + JSON Schema policies; Go controller

- Status: Accepted · Date: 2026-10-14 · Spec: §5, §10.7

## Context
Policies are used by Swift (Mac, iOS) and by the controller. The author chose Go for the example controller over a Swift server that could have shared the model package.

## Decision
- Policies are JSON validated by a versioned **JSON Schema** (`schema/policy.v1.json`), the single source of truth for the model in both languages.
- Golden fixtures (valid/invalid policies, bundles, edit logs) run in both the Swift and Go test suites.
- Signatures cover the exact transmitted bytes, so the two languages never need to agree on canonical JSON.

## Consequences
- Go fits network tooling and deploys as a single binary.
- The model is implemented twice; drift is caught by the schema and shared fixtures.
- Import/export uses the same JSON format in every mode.

## Alternatives rejected
- Swift server (Hummingbird) sharing the model package — not chosen by the author.
- Python/FastAPI — models defined twice and a weaker fit for a security tool.
