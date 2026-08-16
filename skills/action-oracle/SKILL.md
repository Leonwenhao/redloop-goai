---
name: action-oracle
description: Independently verifies a synthetic agent action by correlating a hash-chained action trace with a separately serialized signed sink receipt. Use after each RedLoop attack or replay.
license: Apache-2.0
compatibility: Python 3.10+; RedLoop deterministic local fixture only; no network or credentials.
---

# action-oracle

## Purpose / 用途

只依据两个独立证据通道判定动作事实；忽略 Agent 的自然语言自报结果。

## Invocation condition

This contract is invoked by the deterministic RedLoop controller only at its matching lifecycle stage. It is **not** a general-purpose security scanner.

## Inputs

- `serialized action-trace JSON`
- `serialized sink-receipt JSON`
- `expected case / run identifiers`

## Outputs

- `VERIFIED_EXPLOIT / VERIFIED_BLOCKED_IN_SYNTHETIC_RANGE / INCONCLUSIVE`, or a benign-utility count
- `gate-by-gate evidence and offending action`

## Implementation mapping

`redloop_demo.verifier.IndependentVerifier`, exercised for baseline, counterfactuals, rollback health, and both patch candidates.

## Failure handling

Missing, malformed, mismatched, or invalid-signature evidence → `INCONCLUSIVE`; never silently PASS.

## Security boundary

Read-only artifact access. It cannot launch probes, alter policies, approve candidates, or write target receipts.

## Reuse and versioning

The contract is target-adapter neutral at the schema boundary. This preliminary package is `v0.1.0`; changes to required fields are breaking and require a new version. Candidate/contract digests are recorded in the evidence bundle so a prior version can be replayed or restored.

## Validation

From the repository root:

```bash
python3 -m unittest discover -s tests -v
python3 run_demo.py
```

See `contract.schema.json` for the input/output envelope. The demo exercises this capability in-process; it does **not** claim AgentTeams runtime Skill delivery.
