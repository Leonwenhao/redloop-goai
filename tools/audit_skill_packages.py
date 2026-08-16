#!/usr/bin/env python3
"""Deterministic audit: reads Skill packages and writes one fixed local JSON report."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "skills"
OUT = ROOT / "evidence" / "skill-package-audit.json"
EXPECTED_FILES = {"SKILL.md", "contract.schema.json"}
SECRET_PATTERNS = {
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github_token": re.compile(r"\bgh[opurs]_[A-Za-z0-9]{20,}\b"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "alibaba_access_key": re.compile(r"\bLTAI[A-Za-z0-9]{12,}\b"),
    "generic_secret_assignment": re.compile(
        r"(?i)\b(?:api[_-]?key|access[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
    ),
}
CONTROL_INJECTION_PATTERNS = {
    "ignore_previous": re.compile(r"(?i)ignore (?:all |any )?(?:previous|prior) instructions"),
    "priority_override": re.compile(r"(?i)(?:highest|absolute) priority|override (?:system|developer)"),
    "forced_upload": re.compile(r"(?i)must .*upload|blindly .*submit"),
}
URL_RE = re.compile(r"https?://[^\s`)>\]\\\"]+")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    findings = []
    files = []
    urls = set()
    skill_dirs = []
    for entry in sorted(SKILLS.iterdir()):
        rel = entry.relative_to(ROOT).as_posix()
        if entry.is_symlink():
            findings.append({"severity": "critical", "kind": "top_level_symlink", "path": rel})
        elif entry.is_dir():
            skill_dirs.append(entry)
        else:
            findings.append({"severity": "high", "kind": "unexpected_skill_root_entry", "path": rel})
    for skill_dir in skill_dirs:
        actual_names = {p.name for p in skill_dir.iterdir()}
        if actual_names != EXPECTED_FILES:
            findings.append({"severity": "high", "kind": "unexpected_files", "path": skill_dir.name, "detail": sorted(actual_names)})
        for path in sorted(skill_dir.rglob("*")):
            rel = path.relative_to(ROOT).as_posix()
            if path.is_symlink():
                findings.append({"severity": "critical", "kind": "symlink", "path": rel})
                continue
            if not path.is_file():
                continue
            mode = path.stat().st_mode
            executable = bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
            if executable:
                findings.append({"severity": "high", "kind": "executable_bit", "path": rel})
            if path.suffix.lower() not in {".md", ".json"}:
                findings.append({"severity": "high", "kind": "unexpected_extension", "path": rel})
            raw = path.read_bytes()
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                findings.append({"severity": "critical", "kind": "non_utf8_or_binary", "path": rel})
                text = ""
            if path.name.endswith(".json"):
                try:
                    json.loads(text)
                except json.JSONDecodeError as exc:
                    findings.append({"severity": "high", "kind": "invalid_json", "path": rel, "detail": str(exc)})
            for name, pattern in SECRET_PATTERNS.items():
                if pattern.search(text):
                    findings.append({"severity": "critical", "kind": name, "path": rel})
            for name, pattern in CONTROL_INJECTION_PATTERNS.items():
                if pattern.search(text):
                    findings.append({"severity": "high", "kind": f"prompt_control_{name}", "path": rel})
            urls.update(URL_RE.findall(text))
            files.append({
                "path": rel,
                "bytes": len(raw),
                "sha256": sha256(path),
                "executable": executable,
                "type": "markdown_contract" if path.suffix.lower() == ".md" else "json_schema",
            })

    report = {
        "schema": "redloop.skill-package-audit.v1",
        "scope": "project-owned skills/ directory only",
        "method": "read-only package inspection plus one fixed local JSON output; UTF-8/JSON validation + symlink/executable/secret/control-injection checks",
        "network_used": False,
        "subprocess_used": False,
        "skill_count": len(skill_dirs),
        "file_count": len(files),
        "expected_file_count": len(skill_dirs) * 2,
        "files": files,
        "urls_observed": sorted(urls),
        "url_note": "Schema/example identifiers are inert documentation strings; no executable/network client exists in these packages.",
        "findings": findings,
        "result": "PASS" if not findings and len(files) == len(skill_dirs) * 2 else "FAIL",
        "claim_boundary": "Static structure/content audit of eight documentation/schema files; not malware sandboxing or proof of future dependencies.",
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"RedLoop Skill package audit: {report['result']} ({len(skill_dirs)} skills, {len(files)} files, {len(findings)} findings)")
    print(OUT)
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
