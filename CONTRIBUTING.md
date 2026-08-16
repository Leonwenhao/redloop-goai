# Contributing

RedLoop welcomes defensive contributions that preserve the project's evidence-first and
fail-closed boundaries.

## Accepted contribution types

- synthetic target adapters with explicit local authorization boundaries;
- deterministic evidence assertions and counterfactual tests;
- versioned Scope, Evidence, Change, Regression, and release-decision schemas;
- safety/utility regression fixtures without real credentials or personal data;
- standards mappings, documentation, and reproducibility improvements.

## Required for every change

1. Explain the threat and the exact claim the code can support.
2. Include tests for failure/missing-evidence paths, not only a happy path.
3. Use synthetic data and targets by default; never submit data or access obtained without
   explicit authority.
4. Add no arbitrary target, generic exploitation, remote shell, credential extraction, or
   persistence capability.
5. Pin and document dependencies. Prefer the standard library; do not add install hooks or
   remote MCP/connectors without an explicit review.
6. Run `python3 run_demo.py`, the unittest command in README, and
   `python3 tools/audit_skill_packages.py`.
7. Keep `THREAT_MODEL.md`, limitations, and generated evidence consistent with behavior.

Security reports should follow `SECURITY.md`, not a public issue.
