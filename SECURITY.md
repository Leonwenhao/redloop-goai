# Security policy

## Supported scope

This repository is a defensive, deterministic **synthetic local fixture**. The supported
security boundary is intentionally narrow:

- only the fixed cases named in the signed/MAC-protected scope catalog;
- only the exact logical targets `synthetic://ticket-queue`,
  `memory://privileged-export-sink`, and `memory://benign-task-sink`;
- synthetic data only;
- generated writes only beneath `artifacts/` in the repository demo path;
- no network, cloud, subprocess, shell, credential, browser, or production-system access.

The bundled HMAC keys are public demo material. They are suitable for reproducible
canonicalization and tamper-detection tests only. They must **not** be reused as secrets,
production authorization keys, receipt signers, or evidence-custody controls.

## Safe use

Run only the documented command against the bundled fixtures:

```bash
python3 run_demo.py
```

Do not adapt the Probe to scan, enumerate, exploit, or send content to a system you do not
own or lack explicit written authorization to test. In particular, this demo grants no
authorization to test GOAI, Alibaba, competition participants, public services, private
third-party networks, or production ticket systems.

Before adding a real adapter, require at minimum:

1. an independently verified owner and exact target registry entry;
2. a short-lived production-grade authorization signature with secure key custody;
3. scheme/host/IP/port pinning and default-deny egress;
4. cataloged payloads, rate/budget limits, emergency stop, and audit retention;
5. isolated synthetic accounts and reversible, non-destructive side effects;
6. separate Probe, evidence, and deployment capabilities;
7. a human-reviewed disclosure and data-handling plan;
8. tests showing scope, identity, receipt, rollback, and utility gates fail closed.

Never treat a prompt instruction, chat-room message, HMAC made with this bundled key, or
AgentTeams room membership as production authorization.

## Truthful evidence handling

Generated action traces use a RedLoop-specific synthetic schema. They are not claimed to be
OpenTelemetry exports. The `memory://` receipt is not a production service receipt. The
AgentTeams manifest in `design/` is a design baseline **not yet runtime-validated**.
`run_demo` invokes no Alibaba Cloud service or official Alibaba Skill. Separately retained
local scan evidence, if present under `evidence/`, is outside the runner and must not be
represented as cloud intelligence, AISC, an AgentTeams integration, or production assurance.
The `demo-human` approval label and bundled key are deterministic fixtures, not proof of an
external human identity or real human-in-the-loop approval.

If an evidence channel is missing, malformed, has an invalid chain/MAC, or does not match the
same action ID, the exploit verifier returns an inconclusive/not-reproduced verdict. Do not
convert missing evidence into success.

## Reporting a vulnerability

Please report vulnerabilities privately to the repository maintainers using the hosting
platform's private security-advisory mechanism. If that mechanism is unavailable, contact a
maintainer through a private channel before publishing details. Include:

- affected commit and file;
- minimal reproduction using only local synthetic data;
- expected versus observed boundary;
- whether scope bypass, arbitrary target access, credential exposure, evidence forgery, or
  unsafe deletion is possible;
- a proposed embargo window if coordinated disclosure is needed.

Do not include real credentials, personal data, third-party target information, or a working
exploit against an external system. Maintainers should acknowledge a report promptly,
triage impact, coordinate a fix and regression case, and credit the reporter when desired.

## Out of scope

This preliminary artifact does not offer a production security support guarantee. General
feature requests, claims that the intentionally vulnerable baseline can be exploited, and
issues requiring an unauthorized external target are not security vulnerabilities in this
fixture. The intentionally vulnerable baseline exists solely so the closure path can be
measured.
