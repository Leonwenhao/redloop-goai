# Official Alibaba Skill execution evidence

This directory records a **local-only, sandboxed execution** of Alibaba Cloud's official
`alibabacloud-openclaw-skill-security-scan` against the four project-owned RedLoop Skill
packages.

## Provenance

- Official repository: <https://github.com/aliyun/alibabacloud-aiops-skills>
- Pinned commit: `fe76b7f35a9f9f0dc4df035438b65435f6b75b67`
- Provenance boundary: this retained subset is not a signed source archive; the commit was recorded from the local checkout and is not independently authenticated by these evidence files.
- Official Skill path: `skills/security/riskmanagement/alibabacloud-openclaw-skill-security-scan`
- OpenClaw runner: `2026.7.1-2`
- Scan date: 2026-08-16 China Standard Time
- Input snapshot: `INPUT_SHA256SUMS` binds the exact eight publishable Skill files; the sandbox copies were byte-compared before evidence publication.

## Containment used

- The upstream files were statically reviewed before execution.
- Only copies of the four public RedLoop `SKILL.md` + `contract.schema.json` packages were exposed.
- Execution used `env -i` (no inherited credentials), an empty isolated `HOME`, and
  `/usr/bin/sandbox-exec -n no-network`.
- `ALIYUN_SKILL_SEC_CLOUD=false`; outbound networking and loopback networking were denied.
- The independent required `openclaw security audit --deep` ran as a separate sandboxed command.
- Raw local logs are retained outside the publishable package; these copies redact the workstation path.

## Exact result — do not overstate

| Phase | Result |
|---|---|
| Skill packaging | 4/4 packaged |
| Official local static rules | Reported 0 findings, but the scanner had **zero eligible executable targets** in these documentation/schema-only packages |
| LLM analysis | skipped (no suspicious local finding) |
| Cloud intelligence | **not run / unknown** (cloud disabled) |
| Cloud deep analysis | **not run** |
| AISC | **not used**; no `rootTaskId` or AISC report exists |
| Independent OpenClaw config audit | 1 critical, 3 warnings, 1 info on the empty isolated default profile |

The official local analyzer explicitly skips `SKILL.md`, `references/`, and top-level JSON;
it scans `package.json`, `src/`, and selected shell scripts. These four packages contain only
`SKILL.md` and `contract.schema.json`, so its “0 findings / safe” line is **vacuous and is not
used as evidence that the packages are secure**. A separate full-file inventory and static
review covers all eight files; no scripts, binaries, symlinks, executable bits, credentials,
network clients, or install hooks are present.

The config-audit findings are expected for an intentionally unconfigured, non-running isolated
OpenClaw home: no gateway authentication was configured, and the sandbox denied its loopback
probe. They are **not** a scan of the user's normal OpenClaw configuration or laptop. We retain
them rather than converting a partial result into a misleading all-green claim.

## Safe competition claim

> 已在无网络、空 HOME、无凭据沙箱中真实运行阿里云官方
> `alibabacloud-openclaw-skill-security-scan`：官方本地阶段已执行并报告 0 项，但因 4 个包仅含
> `SKILL.md` 与 Schema、均不在该扫描器的可执行文件扫描范围内，所以 0 项不作为安全结论；
> 云情报、云深度分析与 AISC 未运行，隔离 OpenClaw 空配置审计另报 1 个 critical / 3 个 warning。

This proves official-Skill invocation and transparent failure/boundary reporting; it does **not**
prove cloud inspection or production security.
