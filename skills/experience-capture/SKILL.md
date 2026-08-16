---
name: experience-capture
description: Creates a content-addressed regression and evidence manifest only after a narrow policy is promoted. Use at the end of a successful RedLoop closure.
license: Apache-2.0
compatibility: Python 3.10+; RedLoop deterministic local fixture only; no network or credentials.
---

# experience-capture

## Purpose / 用途

把已验证 finding、失败修复、成功修复、回放期望与证据摘要沉淀为可版本化回归资产。

## Invocation condition

This contract is invoked by the deterministic RedLoop controller only at its matching lifecycle stage. It is **not** a general-purpose security scanner.

## Inputs

- `promoted policy digest`
- `baseline finding`
- `rollback and promotion events`
- `verification artifact hashes`

## Outputs

- `regression-experience.json`
- `evidence.json artifact index and SHA-256 manifest`
- `CAPTURED_AS_LOCAL_REGRESSION_DRAFT`

## Implementation mapping

Experience and artifact-index construction in `redloop_demo.runner.run_demo`.

## Failure handling

No promoted candidate or missing evidence → emit no experience asset; demo fails non-zero.

## Security boundary

Synthetic local draft only; no upload, external registry, Nacos, CI push, or production data.

## Reuse and versioning

The contract is target-adapter neutral at the schema boundary. This preliminary package is `v0.1.0`; changes to required fields are breaking and require a new version. Candidate/contract digests are recorded in the evidence bundle so a prior version can be replayed or restored.

## Validation

From the repository root:

```bash
python3 -m unittest discover -s tests -v
python3 run_demo.py
```

See `contract.schema.json` for the input/output envelope. The demo exercises this capability in-process; it does **not** claim AgentTeams runtime Skill delivery.
