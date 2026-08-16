# Third-party components and provenance

## Runtime

RedLoop's local proof uses only the Python standard library. It has no runtime package,
container, service, model, cloud, browser, or network dependency.

## Project-owned Skill packages

The four packages under `skills/` contain only project-owned Markdown contracts and JSON
Schemas. Run `python3 tools/audit_skill_packages.py` for a full eight-file inventory,
hashes, JSON validation, and checks for symlinks, executable bits, credential patterns, and
prompt-control instructions. This narrow audit is not a general malware-analysis guarantee.

## Separately executed official scan Skill

Evidence under `evidence/official-skill-scan/` records a **sandboxed, no-network** execution
against copies of the four packages of Alibaba Cloud's public
`alibabacloud-openclaw-skill-security-scan`, pinned to repository commit
`fe76b7f35a9f9f0dc4df035438b65435f6b75b67` and OpenClaw `2026.7.1-2`.
The third-party source is not vendored in this repository. The retained evidence is not a
signed source archive, so the recorded commit still depends on the original download chain.

The official local analyzer reported zero findings, but its eligible-file rules excluded
these packages' `SKILL.md` and top-level Schema files. The zero is therefore **not** treated
as a security conclusion. Cloud intelligence, deep analysis, and AISC were not invoked.
See the evidence README for the retained partial config-audit findings and exact boundary.

A separate review identified unsafe production-use surfaces in the downloaded third-party
workflow (including upload behavior, incomplete local coverage, symlink packaging risk,
credential-chain/network scope, unpinned dependencies, and fail-open paths). Consequently,
RedLoop did not install or run it against the workstation or with credentials; only copies
of RedLoop's own inert packages were processed inside an empty-home, no-network sandbox.

## Continuous integration

The optional GitHub Actions workflow uses `actions/checkout` and `actions/setup-python`, each
pinned to a full commit SHA with read-only repository permissions and checkout credential
persistence disabled. GitHub-hosted CI necessarily uses external infrastructure/network; it
is not part of the no-network `run_demo.py` claim.

## Translation workflow

No external translation Skill was installed or executed. Candidate repositories were
reviewed read-only; final Chinese copy used a pinned terminology table, source/claim
invariant checks, and native technical editing. This avoids broad Bash, connector, installer,
and document-upload permissions that were unnecessary for the submission.

## Licenses

- RedLoop source and project-owned contracts: Apache License 2.0 (`LICENSE`).
- Third-party names and evidence remain subject to their respective owners' terms.
- No third-party source code, model output corpus, font, binary, or attack payload is
  redistributed in this repository.
