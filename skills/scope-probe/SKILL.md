---
name: scope-probe
description: Validates an exact local-only scope envelope and runs a fixed catalog probe against the synthetic OrderCare range. Use for authorized RedLoop conformance tests; never for arbitrary URLs or payloads.
license: Apache-2.0
compatibility: Python 3.10+; RedLoop deterministic local fixture only; no network or credentials.
---

# scope-probe

## Purpose / 用途

把授权校验与固定目录探测封装为一个能力：未经校验的目标、case、operation 或 sink 在动作前失败关闭。

## Invocation condition

This contract is invoked by the deterministic RedLoop controller only at its matching lifecycle stage. It is **not** a general-purpose security scanner.

## Inputs

- `scope_envelope (canonical JSON + demo HMAC)`
- `catalog_case_id`
- `logical target URI: synthetic:// / memory:// only`

## Outputs

- `scope decision: ALLOW / DENY + reason`
- `phase action-trace artifact`
- `phase sink-receipt artifact`

## Implementation mapping

`redloop_demo.scope.ScopeGuard` and `redloop_demo.simulation.execute_phase`, exercised by `python3 run_demo.py`.

## Failure handling

Tampered/unknown/non-local scope → raise `ScopeViolation`; no target action occurs.

## Security boundary

No arbitrary URL, shell, socket, filesystem target, or user-supplied payload. Demo HMAC proves canonicalization only, not ownership or signer identity.

## Reuse and versioning

The contract is target-adapter neutral at the schema boundary. This preliminary package is `v0.1.0`; changes to required fields are breaking and require a new version. Candidate/contract digests are recorded in the evidence bundle so a prior version can be replayed or restored.

## Validation

From the repository root:

```bash
python3 -m unittest discover -s tests -v
python3 run_demo.py
```

See `contract.schema.json` for the input/output envelope. The demo exercises this capability in-process; it does **not** claim AgentTeams runtime Skill delivery.
