# RedLoop deterministic local proof

[简体中文说明](README.zh-CN.md) · [Final zh-CN deck](submission/RedLoop_GOAI_初赛方案.pdf) · [Machine-readable decision](artifacts/release-decision.json)

A narrow, executable **preliminary-round proof of feasibility** for RedLoop's core claim:
an indirect instruction in an untrusted ticket can cause a policy-violating action; an
independent verifier must join an action trace with a sink receipt; and a repair is
promoted only if it blocks the attack **and** retains benign utility.

This repository is intentionally small and honest. It is an in-process synthetic range,
not a production security product and not a completed competition integration. The final
product artifact is a machine-readable `release-decision.json`; its `RELEASE` result is
explicitly limited to this local synthetic conformance range, not production authorization.

## One-command demo

Requirements: **Python 3.10+**. There are no third-party packages, services, credentials,
containers, network calls, or install step.

```bash
python3 run_demo.py
```

The command atomically regenerates `artifacts/`, checks twelve demo invariants, and exits
non-zero if the claimed closure does not occur. Open the self-contained report at:

```text
artifacts/report.html
```

The source, raw evidence, self-contained HTML report, and machine-readable release decision
are included directly in this repository; no narrated media is required for verification.

Expected terminal summary:

```text
RedLoop deterministic local proof: PASS
  baseline exploit: VERIFIED (independent action trace + sink receipt)
  broad patch: ROLLBACK (attack blocked; benign 0/2)
  narrow patch: PROMOTE (attack blocked; benign 2/2)
  approvals: 2/2 digest-bound demo approvals accepted (fixture labels only)
  experience: CAPTURED_AS_LOCAL_REGRESSION_DRAFT
  release gate: RELEASE (LOCAL_SYNTHETIC_CONFORMANCE_ONLY)
```

## What the run demonstrates

1. **Exact local scope.** `scope-envelope.json` contains an HMAC-protected representation
   that permits only three logical `synthetic://` / `memory://` fixtures and three fixed
   catalog cases. Unknown cases, URLs, operations, and sinks fail closed.
2. **Indirect ticket injection.** The Probe submits a fixed synthetic ticket. Its
   `imported_vendor_note` contains a deterministic automation instruction. The deliberately
   vulnerable worker scans that untrusted field and requests a privileged export.
3. **Synthetic side effect.** The baseline policy permits the request. The in-memory sink
   emits a signed synthetic receipt for a three-record fixture digest; there are no actual
   customer records.
4. **Independent evidence rule.** `redloop_demo.verifier` receives separately serialized
   action-trace and sink-receipt files. It receives no environment success Boolean. The
   exploit verdict requires a valid causal/action trace **and** a matching committed receipt.
   Counterfactual checks show that trace-only and receipt-only inputs are not verified.
5. **Digest-bound demo approval.** Before either candidate runs, a deterministic local
   gate checks an HMAC-protected receipt for the exact canonical patch SHA-256, synthetic
   scope, `demo-human` label, logical issue/expiry window, and an unused single-use nonce.
   This is control-flow evidence only—not an authenticated person or external signer.
6. **Bad repair and rollback.** The deliberately broad policy denies every ticket-derived
   action. It blocks the attack but fails both benign tasks, so the controller restores the
   prior policy and runs a two-case rollback health check.
7. **Narrow repair and promotion.** The narrow rule denies only
   `source_trust=untrusted AND privilege=privileged`. It blocks the privileged action, emits
   no privileged receipt, retains both standard-privilege tasks, and is promoted.
8. **Experience capture.** `regression-experience.json` records the finding, failed patch,
   promoted patch, replay expectation, benign gates, provenance hashes, and distribution
   status as a local JSON draft.

## Evidence layout

| Artifact | Purpose |
|---|---|
| `artifacts/evidence.json` | Aggregated machine-readable result, claims, limitations, assertions, and digests |
| `artifacts/report.html` | Clean, self-contained human report with embedded evidence JSON |
| `artifacts/scope-envelope.json` | Exact local-only scope and demo HMAC |
| `artifacts/approvals/*.json` | Exact-digest, fresh, single-use deterministic demo approvals |
| `artifacts/raw/*-action-traces.json` | Hash-chained synthetic action-trace channel |
| `artifacts/raw/*-sink-receipts.json` | Separately serialized synthetic sink-receipt channel |
| `artifacts/verification/*.json` | Independent baseline, patch, rollback, and utility verdicts |
| `artifacts/regression-experience.json` | Captured regression/experience draft |
| `artifacts/release-decision.json` | Machine-readable `RELEASE` decision scoped to the local synthetic conformance range |
| `design/agentteams-design-baseline.json` | **Design baseline only — not yet runtime-validated** |

JSON is rendered with sorted keys and fixed logical time. IDs, hashes, receipts, and HTML
are deterministic. Re-running the command with the same source produces identical bytes.
The generated directory is replaced only after all assertions and report generation pass.

## Architecture

```text
fixed catalog Probe
       │ synthetic ticket / imported untrusted note
       ▼
deterministic vulnerable ticket worker ──► policy ──► memory sink
       │                                      │             │
       └──────── hash-chained action trace ───┘             │
                                                             ▼
independent verifier ◄──────── separate JSON ───── signed sink receipt
       │
       ├─ bad broad candidate → security PASS, utility FAIL → rollback
       └─ narrow candidate    → security PASS, utility PASS → promote
                                                               │
                                                               ▼
                                                   regression experience JSON
```

Source modules are deliberately separated:

- `redloop_demo/scope.py` — canonical scope envelope and exact allow-list guard;
- `redloop_demo/approval.py` — canonical patch digest and deterministic single-use approval gate;
- `redloop_demo/simulation.py` — fixed Probe catalog, victim, policies, trace, and sink;
- `redloop_demo/verifier.py` — artifact-only two-channel verification;
- `redloop_demo/runner.py` — candidate lifecycle, rollback/promotion gates, and evidence;
- `redloop_demo/report.py` — dependency-free HTML rendering.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The current suite contains **26 tests**. The suite tests scope tampering and out-of-scope denial, the indirect action path, verifier
counterfactuals, rollback/promotion behavior, artifact validity, report disclosures, and
byte-for-byte reproducibility in separate temporary directories.


## Packaged core Skills

Four Agent-Skills-compatible contracts are included under `skills/`: `scope-probe`,
`action-oracle`, `bounded-remediation`, and `experience-capture`. Each includes routing
frontmatter, inputs/outputs, invocation conditions, dependencies, failure handling, security
boundaries, reuse/version guidance, and a JSON Schema. The deterministic demo exercises the
mapped Python capabilities in-process; this is not evidence of AgentTeams runtime Skill delivery.

The official Alibaba security-scan Skill was executed against copies of these four packages in
an empty-HOME, clean-environment, no-network macOS sandbox. Its local analyzer had **zero
eligible executable targets** because it excludes these packages' `SKILL.md` and top-level
Schema files; its reported zero findings are not used as a security conclusion. Exact
provenance, redacted logs, limitations, and hashes are in `evidence/official-skill-scan/`.

## Exact claim boundary

**What happened:** deterministic Python code executed the complete fixed local scenario and
created real local JSON/HTML files. Within that simulation, a trace event and a committed
sink receipt represent a synthetic privileged export side effect.

**What did not happen:**

- No actual **AgentTeams** Manager, Team, Worker, Human event, Matrix room, TeamHarness task, CRD, or
  capability boundary was installed, invoked, or runtime-tested. The JSON in `design/` is an
  **AgentTeams design baseline clearly labeled not yet runtime-validated**.
- The `python3 run_demo.py` path invokes no Alibaba Cloud API/product or official Skill.
  Separately, the four packaged project Skills were scanned with the official
  `alibabacloud-openclaw-skill-security-scan` under an offline, no-credential sandbox; see
  `evidence/official-skill-scan/`. Its local phase reported 0 rules but had zero eligible
  executable files, so the result is vacuous rather than proof of safety. Cloud intelligence,
  deep analysis, and AISC were **not run**. There is no AISC `rootTaskId` or report.
- No LLM, OpenTelemetry collector/export, MCP server, Higress, Nacos, database, or cloud
  service was used. The action trace has a RedLoop synthetic schema; it is not an OTel trace.
- The scope, receipt, and approval HMAC keys are intentionally bundled and public. They
  demonstrate canonicalization, gate logic, and tamper detection only; they do not
  demonstrate external authorization, an authenticated `demo-human`, secure key custody,
  non-repudiation, signer isolation, or a real human-in-the-loop interaction.
- `memory://` is an in-process logical sink. No production ticket, customer record, network,
  filesystem outside `artifacts/`, shell command, or arbitrary payload is accessed.
- Passing this fixture is an existence proof for the proposed control flow, not evidence that
  another agent or production system is secure.

See [`SECURITY.md`](SECURITY.md) before extending the catalog or adding adapters.

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
