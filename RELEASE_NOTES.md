# RedLoop v0.1.1 — GOAI 2026 preliminary evidence release

## Executed

- Deterministic local synthetic ticket-injection closure with Python standard library only.
- Baseline finding requires a hash-chained action trace and matching memory-sink receipt.
- Deliberately broad candidate: attack blocked, normal business tasks 0/2, automatic rollback,
  restored health 2/2.
- Narrow candidate: same attack blocked, normal business tasks 2/2, promotion and regression
  capture.
- Machine-readable `release-decision.json`: `RELEASE`, explicitly scoped to
  `LOCAL_SYNTHETIC_CONFORMANCE_ONLY`.
- 12/12 demo assertions and 26/26 tests; byte-identical evidence on local Python 3.11, 3.12,
  and 3.14; no-network disposable-copy logs retained.
- Four local Skill-contract packages / eight files fully inventoried and statically reviewed.
- Alibaba's public security-scan Skill local phase rerun in an empty-HOME, no-credential,
  no-network sandbox against the exact eight-file snapshot.
- Verification is delivered through source, raw evidence, the self-contained HTML report, and
  machine-readable decisions; no narrated media is included.

## Important limits

This release is not an AgentTeams runtime execution, authenticated human approval, AISC/cloud
scan, OpenTelemetry/LoongSuite export, LLM evaluation, production target test, or production
release authorization. The official scanner's executable-file rules excluded these Markdown/
Schema-only packages, so its reported zero findings are not evidence of safety. See README,
`THREAT_MODEL.md`, `THIRD_PARTY.md`, and the raw evidence boundary.
