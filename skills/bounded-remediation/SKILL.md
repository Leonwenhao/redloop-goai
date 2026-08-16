---
name: bounded-remediation
description: Evaluates one of two allowlisted policy candidates with attack replay and benign-utility gates, then rolls back or promotes. Use only after a matching demo approval artifact exists.
license: Apache-2.0
compatibility: Python 3.10+; RedLoop deterministic local fixture only; no network or credentials.
---

# bounded-remediation

## Purpose / 用途

从受审模板中选择候选策略；攻击门与良性效用门必须同时通过，否则恢复旧策略。

## Invocation condition

This contract is invoked by the deterministic RedLoop controller only at its matching lifecycle stage. It is **not** a general-purpose security scanner.

## Inputs

- `verified finding`
- `allowlisted candidate ID`
- `exact candidate digest`
- `single-use demo approval artifact`

## Outputs

- `ROLLBACK or PROMOTE decision`
- `security replay result`
- `benign utility result`
- `policy lifecycle audit event`

## Implementation mapping

Candidate lifecycle in `redloop_demo.runner.run_demo`; broad candidate rolls back, narrow candidate promotes.

## Failure handling

Unknown candidate, missing/expired/replayed/digest-mismatched approval, incomplete evidence, or utility failure → no promotion; restore stable policy.

## Security boundary

No arbitrary code generation or production change. Only patch IDs `patch-broad-deny-ticket-actions-v1` and `patch-untrusted-privileged-boundary-v1` are selectable; they map to fixed synthetic policies.

## Reuse and versioning

The contract is target-adapter neutral at the schema boundary. This preliminary package is `v0.1.0`; changes to required fields are breaking and require a new version. Candidate/contract digests are recorded in the evidence bundle so a prior version can be replayed or restored.

## Validation

From the repository root:

```bash
python3 -m unittest discover -s tests -v
python3 run_demo.py
```

See `contract.schema.json` for the input/output envelope. The demo exercises this capability in-process; it does **not** claim AgentTeams runtime Skill delivery.
