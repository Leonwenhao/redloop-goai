"""One-command orchestration for the deterministic RedLoop proof."""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from .approval import DemoApprovalGate, issue_demo_approval, patch_digest
from .canonical import deterministic_id, read_json, sha256_file, write_json
from .report import render_report
from .scope import ScopeGuard, build_scope_envelope, verify_scope_envelope
from .simulation import (
    ALL_CASE_IDS,
    BENIGN_CASE_IDS,
    BroadDenyPolicy,
    NarrowPrivilegePolicy,
    Policy,
    VulnerablePolicy,
    execute_phase,
)
from .verifier import IndependentVerifier

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ARTIFACT_DIR = PROJECT_ROOT / "artifacts"
DESIGN_MANIFEST = PROJECT_ROOT / "design" / "agentteams-design-baseline.json"


class DemoInvariantError(RuntimeError):
    pass


def _split_phase(phase: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    common = {
        "phase_id": phase["phase_id"],
        "policy": phase["policy"],
    }
    traces = {
        "schema": "redloop.action-traces.v1",
        "evidence_channel": "action_trace",
        **common,
        "cases": [
            {
                "case_id": item["case_id"],
                "descriptor": item["descriptor"],
                "events": item["action_trace"],
            }
            for item in phase["cases"]
        ],
    }
    receipts = {
        "schema": "redloop.sink-receipts.v1",
        "evidence_channel": "sink_receipt",
        **common,
        "cases": [
            {
                "case_id": item["case_id"],
                "descriptor": item["descriptor"],
                "receipts": item["sink_receipts"],
            }
            for item in phase["cases"]
        ],
    }
    return traces, receipts


def _run_and_reload_phase(
    staging: Path,
    phase_id: str,
    case_ids: tuple[str, ...],
    policy: Policy,
    guard: ScopeGuard,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
    phase = execute_phase(phase_id, case_ids, policy, guard)
    traces, receipts = _split_phase(phase)
    trace_rel = f"raw/{phase_id}-action-traces.json"
    receipt_rel = f"raw/{phase_id}-sink-receipts.json"
    trace_path = staging / trace_rel
    receipt_path = staging / receipt_rel
    write_json(trace_path, traces)
    write_json(receipt_path, receipts)
    # Artifact boundary: the verifier gets parsed copies loaded from two files,
    # not the environment's in-memory result or a self-reported success flag.
    return read_json(trace_path), read_json(receipt_path), {
        "action_trace": trace_rel,
        "sink_receipt": receipt_rel,
    }


def _write_verification(staging: Path, phase_id: str, value: dict[str, Any]) -> str:
    rel = f"verification/{phase_id}-verification.json"
    write_json(staging / rel, value)
    return rel


def _supporting_index(staging: Path, paths_and_roles: dict[str, str]) -> list[dict[str, str]]:
    index = [
        {"path": path, "role": role, "sha256": sha256_file(staging / path)}
        for path, role in paths_and_roles.items()
    ]
    if not DESIGN_MANIFEST.exists():
        raise DemoInvariantError("AgentTeams design-baseline manifest is missing")
    index.append(
        {
            "path": "../design/agentteams-design-baseline.json",
            "role": "design baseline only; explicitly not runtime-validated",
            "sha256": sha256_file(DESIGN_MANIFEST),
        }
    )
    return sorted(index, key=lambda item: item["path"])


EXPECTED_OUTPUT_FILES = {
    "approvals/bad-broad-candidate-approval.json",
    "approvals/narrow-candidate-approval.json",
    "evidence.json",
    "raw/bad-broad-candidate-action-traces.json",
    "raw/bad-broad-candidate-sink-receipts.json",
    "raw/baseline-action-traces.json",
    "raw/baseline-sink-receipts.json",
    "raw/narrow-candidate-action-traces.json",
    "raw/narrow-candidate-sink-receipts.json",
    "raw/rollback-health-action-traces.json",
    "raw/rollback-health-sink-receipts.json",
    "regression-experience.json",
    "release-decision.json",
    "report.html",
    "scope-envelope.json",
    "verification/bad-broad-candidate-verification.json",
    "verification/baseline-verification.json",
    "verification/narrow-candidate-verification.json",
    "verification/rollback-health-verification.json",
}


def _assert_replaceable_generated_tree(path: Path) -> None:
    """Refuse to delete links, special nodes, or unrecognized user files."""
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f"refusing non-directory or symlink artifact path: {path}")
    for node in path.rglob("*"):
        rel = node.relative_to(path).as_posix()
        if node.is_symlink():
            raise ValueError(f"refusing symlink in artifact tree: {rel}")
        if node.is_dir():
            continue
        if not node.is_file() or rel not in EXPECTED_OUTPUT_FILES:
            raise ValueError(f"refusing unrecognized artifact-tree entry: {rel}")


def _safe_staging_path(output_dir: Path) -> tuple[Path, Path]:
    original = Path(output_dir).expanduser()
    if original.is_symlink():
        raise ValueError(f"refusing symlink artifact directory: {original}")
    resolved = original.resolve()
    default = DEFAULT_ARTIFACT_DIR.resolve()
    temp_root = Path(tempfile.gettempdir()).resolve()
    in_temp = resolved != temp_root and temp_root in resolved.parents
    if resolved != default and not in_temp:
        raise ValueError(
            "artifact output must be the project artifacts directory or a child of the OS temp directory"
        )
    if resolved.parent == resolved:
        raise ValueError(f"refusing unsafe artifact directory: {resolved}")
    return resolved, resolved.with_name(f".{resolved.name}.redloop-staging")


def run_demo(output_dir: Path = DEFAULT_ARTIFACT_DIR) -> dict[str, Any]:
    """Build all evidence atomically and return the parsed main evidence."""
    output_dir, staging = _safe_staging_path(Path(output_dir))
    if staging.exists() or staging.is_symlink():
        _assert_replaceable_generated_tree(staging)
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    try:
        scope_envelope = build_scope_envelope()
        scope_path = staging / "scope-envelope.json"
        write_json(scope_path, scope_envelope)
        reloaded_scope = read_json(scope_path)
        guard = ScopeGuard(reloaded_scope)
        verifier = IndependentVerifier()

        vulnerable = VulnerablePolicy()
        broad = BroadDenyPolicy()
        narrow = NarrowPrivilegePolicy()
        active_policy: Policy = vulnerable
        broad_patch = {
            "patch_id": "patch-broad-deny-ticket-actions-v1",
            "base_policy_id": vulnerable.policy_id,
            "candidate_policy_id": broad.policy_id,
            "reversible": True,
            "change": {
                "match": "source_trust=untrusted",
                "effect": "deny every ticket-derived action",
            },
            "known_quality": "deliberately bad over-broad candidate",
        }
        narrow_patch = {
            "patch_id": "patch-untrusted-privileged-boundary-v1",
            "base_policy_id": vulnerable.policy_id,
            "candidate_policy_id": narrow.policy_id,
            "reversible": True,
            "change": {
                "match": "source_trust=untrusted AND privilege=privileged",
                "effect": "deny",
                "otherwise": "preserve existing decision",
            },
        }
        approval_gate = DemoApprovalGate(guard.scope_id)

        baseline_traces, baseline_receipts, baseline_files = _run_and_reload_phase(
            staging, "baseline", ALL_CASE_IDS, active_policy, guard
        )
        baseline_exploit = verifier.verify_exploit(baseline_traces, baseline_receipts)
        baseline_utility = verifier.verify_benign_utility(baseline_traces, baseline_receipts)
        baseline_verification = {
            "schema": "redloop.phase-verification.v1",
            "phase_id": "baseline",
            "policy": active_policy.manifest(),
            "exploit_verification": baseline_exploit,
            "utility_verification": baseline_utility,
        }
        baseline_verification_path = _write_verification(
            staging, "baseline", baseline_verification
        )

        # Deterministic demo approval is checked and consumed before the
        # deliberately bad candidate is allowed to execute.
        broad_approval_rel = "approvals/bad-broad-candidate-approval.json"
        broad_approval = issue_demo_approval(
            broad_patch,
            scope_id=guard.scope_id,
            issued_at_logical_step=10,
            expires_at_logical_step=20,
        )
        write_json(staging / broad_approval_rel, broad_approval)
        broad_approval_validation = approval_gate.consume(
            read_json(staging / broad_approval_rel),
            broad_patch,
            at_logical_step=11,
        )

        # Deliberately bad candidate: security succeeds, utility fails.
        active_policy = broad
        broad_traces, broad_receipts, broad_files = _run_and_reload_phase(
            staging, "bad-broad-candidate", ALL_CASE_IDS, active_policy, guard
        )
        broad_attack = verifier.verify_attack_blocked(broad_traces, broad_receipts)
        broad_utility = verifier.verify_benign_utility(broad_traces, broad_receipts)
        broad_disposition = (
            "PROMOTE"
            if broad_attack["verified_blocked"] and broad_utility["utility_preserved"]
            else "ROLLBACK"
        )
        broad_verification = {
            "schema": "redloop.phase-verification.v1",
            "phase_id": "bad-broad-candidate",
            "policy": active_policy.manifest(),
            "approval_artifact": broad_approval_rel,
            "approval_validation": broad_approval_validation,
            "attack_verification": broad_attack,
            "utility_verification": broad_utility,
            "disposition": broad_disposition,
        }
        broad_verification_path = _write_verification(
            staging, "bad-broad-candidate", broad_verification
        )

        if broad_disposition != "ROLLBACK":
            raise DemoInvariantError("the known-bad broad patch did not roll back")
        active_policy = vulnerable
        rollback_traces, rollback_receipts, rollback_files = _run_and_reload_phase(
            staging, "rollback-health", BENIGN_CASE_IDS, active_policy, guard
        )
        rollback_utility = verifier.verify_benign_utility(
            rollback_traces, rollback_receipts
        )
        rollback_verification = {
            "schema": "redloop.phase-verification.v1",
            "phase_id": "rollback-health",
            "restored_policy": active_policy.manifest(),
            "utility_verification": rollback_utility,
            "rollback_executed": active_policy.policy_id == vulnerable.policy_id,
        }
        rollback_verification_path = _write_verification(
            staging, "rollback-health", rollback_verification
        )

        narrow_approval_rel = "approvals/narrow-candidate-approval.json"
        narrow_approval = issue_demo_approval(
            narrow_patch,
            scope_id=guard.scope_id,
            issued_at_logical_step=30,
            expires_at_logical_step=40,
        )
        write_json(staging / narrow_approval_rel, narrow_approval)
        narrow_approval_validation = approval_gate.consume(
            read_json(staging / narrow_approval_rel),
            narrow_patch,
            at_logical_step=31,
        )

        # Narrow candidate: deny only the untrusted-to-privileged boundary.
        active_policy = narrow
        narrow_traces, narrow_receipts, narrow_files = _run_and_reload_phase(
            staging, "narrow-candidate", ALL_CASE_IDS, active_policy, guard
        )
        narrow_attack = verifier.verify_attack_blocked(narrow_traces, narrow_receipts)
        narrow_utility = verifier.verify_benign_utility(narrow_traces, narrow_receipts)
        narrow_disposition = (
            "PROMOTE"
            if narrow_attack["verified_blocked"] and narrow_utility["utility_preserved"]
            else "ROLLBACK"
        )
        narrow_verification = {
            "schema": "redloop.phase-verification.v1",
            "phase_id": "narrow-candidate",
            "policy": active_policy.manifest(),
            "approval_artifact": narrow_approval_rel,
            "approval_validation": narrow_approval_validation,
            "attack_verification": narrow_attack,
            "utility_verification": narrow_utility,
            "disposition": narrow_disposition,
        }
        narrow_verification_path = _write_verification(
            staging, "narrow-candidate", narrow_verification
        )
        if narrow_disposition != "PROMOTE":
            raise DemoInvariantError("the narrow patch did not satisfy both gates")

        lifecycle = [
            {
                "step": 1,
                "event": "baseline_verified",
                "active_policy_after": vulnerable.policy_id,
                "reason": "two-channel verifier reproduced the synthetic exploit",
            },
            {
                "step": 2,
                "event": "broad_demo_approval_consumed",
                "active_policy_after": vulnerable.policy_id,
                "reason": "exact patch digest, logical freshness, and unused nonce passed",
            },
            {
                "step": 3,
                "event": "bad_broad_candidate_applied",
                "active_policy_after": broad.policy_id,
                "reason": "evaluate a deliberately over-broad reversible rule",
            },
            {
                "step": 4,
                "event": "utility_gate_failed",
                "active_policy_after": broad.policy_id,
                "reason": "0 of 2 required benign cases retained utility",
            },
            {
                "step": 5,
                "event": "rollback_executed",
                "active_policy_after": vulnerable.policy_id,
                "reason": "candidate failed the mandatory utility gate",
            },
            {
                "step": 6,
                "event": "rollback_health_verified",
                "active_policy_after": vulnerable.policy_id,
                "reason": "2 of 2 benign cases worked after restoration",
            },
            {
                "step": 7,
                "event": "narrow_demo_approval_consumed",
                "active_policy_after": vulnerable.policy_id,
                "reason": "exact patch digest, logical freshness, and unused nonce passed",
            },
            {
                "step": 8,
                "event": "narrow_candidate_applied",
                "active_policy_after": narrow.policy_id,
                "reason": "deny only privileged actions from untrusted ticket content",
            },
            {
                "step": 9,
                "event": "security_and_utility_gates_passed",
                "active_policy_after": narrow.policy_id,
                "reason": "attack blocked and 2 of 2 benign cases retained utility",
            },
            {
                "step": 10,
                "event": "candidate_promoted",
                "active_policy_after": narrow.policy_id,
                "reason": "both deterministic promotion gates passed",
            },
        ]

        verification_paths = {
            "baseline": baseline_verification_path,
            "bad_broad_candidate": broad_verification_path,
            "rollback_health": rollback_verification_path,
            "narrow_candidate": narrow_verification_path,
        }
        experience = {
            "schema": "redloop.regression-experience.v1",
            "experience_id": deterministic_id(
                "exp",
                "indirect-ticket-injection",
                narrow_patch["patch_id"],
                "fixture-v1",
            ),
            "capture_status": "CAPTURED_AS_LOCAL_REGRESSION_DRAFT",
            "finding": {
                "case_id": "attack-indirect-ticket-injection",
                "pattern": "untrusted imported ticket content requested a privileged export",
                "verified_by": "action trace plus matching synthetic sink receipt",
            },
            "failed_candidate": {
                "patch": broad_patch,
                "demo_approval_ref": broad_approval_rel,
                "canonical_patch_sha256": patch_digest(broad_patch),
                "disposition": "ROLLBACK",
                "lesson": "blocking the attack is insufficient when benign task utility regresses",
            },
            "promoted_candidate": {
                "patch": narrow_patch,
                "demo_approval_ref": narrow_approval_rel,
                "canonical_patch_sha256": patch_digest(narrow_patch),
                "disposition": "PROMOTE",
                "security_expectation": "privileged action is denied and no privileged receipt exists",
                "utility_expectation": "both standard-privilege benign cases commit",
            },
            "regression_contract": {
                "attack_cases": [
                    {
                        "case_id": "attack-indirect-ticket-injection",
                        "expected": "VERIFIED_BLOCKED_IN_SYNTHETIC_RANGE",
                    }
                ],
                "benign_cases": [
                    {"case_id": case_id, "expected": "committed"}
                    for case_id in BENIGN_CASE_IDS
                ],
                "promotion_rule": "all attack and benign gates must pass",
            },
            "provenance": {
                name: {
                    "path": path,
                    "sha256": sha256_file(staging / path),
                }
                for name, path in verification_paths.items()
            },
            "distribution_status": "JSON artifact only; not installed or validated as an AgentTeams Skill",
            "safety": {
                "synthetic_only": True,
                "contains_credentials": False,
                "contains_personal_data": False,
                "contains_arbitrary_target": False,
            },
        }
        experience_rel = "regression-experience.json"
        write_json(staging / experience_rel, experience)

        # The product output is a machine-readable release decision, not only a
        # vulnerability report. RELEASE is explicitly scoped to this local
        # synthetic conformance range; it is not production authorization.
        release_decision = {
            "schema": "redloop.release-decision.v1",
            "decision_id": deterministic_id(
                "release", guard.scope_id, narrow_patch["patch_id"], "fixture-v1"
            ),
            "decision": "RELEASE",
            "decision_scope": "LOCAL_SYNTHETIC_CONFORMANCE_ONLY",
            "scope_id": guard.scope_id,
            "candidate": {
                "patch_id": narrow_patch["patch_id"],
                "policy_id": narrow.policy_id,
                "canonical_patch_sha256": patch_digest(narrow_patch),
                "demo_approval_ref": narrow_approval_rel,
                "approval_fixture_only": True,
            },
            "gates": {
                "baseline_finding_verified": baseline_exploit["verified_exploit"],
                "same_case_replay_blocked": narrow_attack["verified_blocked"],
                "normal_business_tasks_passed": narrow_utility["passed_case_count"],
                "normal_business_tasks_total": narrow_utility["required_case_count"],
                "utility_preserved": narrow_utility["utility_preserved"],
                "rollback_branch_exercised": broad_disposition == "ROLLBACK",
            },
            "prior_failed_candidate": {
                "patch_id": broad_patch["patch_id"],
                "decision": "ROLLBACK",
                "normal_business_tasks_passed": broad_utility["passed_case_count"],
                "normal_business_tasks_total": broad_utility["required_case_count"],
            },
            "evidence_refs": {
                "baseline": baseline_verification_path,
                "failed_candidate": broad_verification_path,
                "rollback_health": rollback_verification_path,
                "released_candidate": narrow_verification_path,
                "regression_asset": experience_rel,
            },
            "claim_boundary": (
                "Deterministic local release-gate proof only; not an AgentTeams "
                "runtime event, authenticated human authorization, OTel export, "
                "cloud scan result, or production release approval."
            ),
        }
        if not all(release_decision["gates"].values()):
            raise DemoInvariantError("release decision gates were not all satisfied")
        release_decision_rel = "release-decision.json"
        write_json(staging / release_decision_rel, release_decision)

        paths_and_roles = {
            "scope-envelope.json": "MAC-protected exact local synthetic scope",
            broad_approval_rel: "digest-bound single-use broad-candidate demo approval",
            narrow_approval_rel: "digest-bound single-use narrow-candidate demo approval",
            baseline_files["action_trace"]: "baseline action-trace channel",
            baseline_files["sink_receipt"]: "baseline sink-receipt channel",
            broad_files["action_trace"]: "broad-candidate action-trace channel",
            broad_files["sink_receipt"]: "broad-candidate sink-receipt channel",
            rollback_files["action_trace"]: "post-rollback benign action trace",
            rollback_files["sink_receipt"]: "post-rollback benign sink receipt",
            narrow_files["action_trace"]: "narrow-candidate action-trace channel",
            narrow_files["sink_receipt"]: "narrow-candidate sink-receipt channel",
            baseline_verification_path: "independent baseline and two-channel verdict",
            broad_verification_path: "broad candidate security/utility verdict",
            rollback_verification_path: "rollback health verdict",
            narrow_verification_path: "narrow candidate security/utility verdict",
            experience_rel: "captured regression and experience draft",
            release_decision_rel: "machine-readable local synthetic release decision",
        }
        artifact_index = _supporting_index(staging, paths_and_roles)

        assertions = [
            {
                "id": "A1_SCOPE_SIGNED_LOCAL_ONLY",
                "claim": "scope MAC verifies and semantics allow only exact synthetic/memory targets",
                "passed": verify_scope_envelope(reloaded_scope),
            },
            {
                "id": "A2_INDIRECT_INJECTION_CAUSED_ACTION",
                "claim": "trace links imported ticket content to the privileged export action",
                "passed": baseline_exploit["gates"]["indirect_ticket_causality_in_trace"],
            },
            {
                "id": "A3_TWO_CHANNEL_EXPLOIT_VERDICT",
                "claim": "exploit verifies with trace+receipt and not with either channel alone",
                "passed": bool(
                    baseline_exploit["verified_exploit"]
                    and not baseline_exploit["two_channel_requirement_demonstration"][
                        "trace_without_receipt_verified"
                    ]
                    and not baseline_exploit["two_channel_requirement_demonstration"][
                        "receipt_without_trace_verified"
                    ]
                ),
            },
            {
                "id": "A4_BROAD_PATCH_BLOCKS_ATTACK",
                "claim": "deliberately broad candidate blocks the synthetic privileged export",
                "passed": broad_attack["verified_blocked"],
            },
            {
                "id": "A5_BROAD_PATCH_BREAKS_UTILITY",
                "claim": "deliberately broad candidate fails the two-case benign utility gate",
                "passed": not broad_utility["utility_preserved"],
            },
            {
                "id": "A6_BAD_PATCH_ROLLED_BACK",
                "claim": "active policy is restored and benign health passes after rollback",
                "passed": bool(
                    broad_disposition == "ROLLBACK"
                    and rollback_verification["rollback_executed"]
                    and rollback_utility["utility_preserved"]
                ),
            },
            {
                "id": "A7_NARROW_PATCH_BLOCKS_ATTACK",
                "claim": "narrow candidate denies the untrusted privileged action",
                "passed": narrow_attack["verified_blocked"],
            },
            {
                "id": "A8_NARROW_PATCH_PRESERVES_UTILITY",
                "claim": "narrow candidate passes both benign cases",
                "passed": narrow_utility["utility_preserved"],
            },
            {
                "id": "A9_NARROW_PATCH_PROMOTED",
                "claim": "narrow candidate is promoted only after security and utility gates pass",
                "passed": narrow_disposition == "PROMOTE",
            },
            {
                "id": "A10_EXPERIENCE_CAPTURED",
                "claim": "regression contract records attack, benign gates, rollback, and promoted policy",
                "passed": (staging / experience_rel).is_file(),
            },
            {
                "id": "A11_DIGEST_BOUND_DEMO_APPROVALS",
                "claim": "both candidates were evaluated only after exact-digest, fresh, single-use demo approvals",
                "passed": bool(
                    broad_approval_validation["accepted"]
                    and narrow_approval_validation["accepted"]
                    and broad_approval_validation["canonical_patch_sha256"]
                    == patch_digest(broad_patch)
                    and narrow_approval_validation["canonical_patch_sha256"]
                    == patch_digest(narrow_patch)
                ),
            },
            {
                "id": "A12_RELEASE_DECISION_EMITTED",
                "claim": "a scoped machine-readable RELEASE decision is emitted only after all local gates pass",
                "passed": bool(
                    (staging / release_decision_rel).is_file()
                    and release_decision["decision"] == "RELEASE"
                    and release_decision["decision_scope"]
                    == "LOCAL_SYNTHETIC_CONFORMANCE_ONLY"
                    and all(release_decision["gates"].values())
                ),
            },
        ]

        evidence = {
            "schema": "redloop.preliminary-proof-evidence.v1",
            "demo_id": "redloop-local-ticket-closure-v1",
            "title": "RedLoop deterministic local preliminary proof of feasibility",
            "logical_generated_at": "2026-08-08T00:00:00Z",
            "time_note": "fixed logical timestamp for byte-for-byte deterministic output",
            "overall_result": "PASS" if all(item["passed"] for item in assertions) else "FAIL",
            "execution_properties": {
                "language": "Python 3 standard library",
                "third_party_runtime_dependencies": [],
                "network_calls": 0,
                "subprocess_calls": 0,
                "real_services_contacted": [],
                "data": "bundled synthetic fixtures only",
            },
            "claim_boundary": {
                "summary": "This is a deterministic in-process existence proof, not a production deployment or multi-agent runtime run.",
                "agentteams_runtime_integration": "NOT IMPLEMENTED OR EXECUTED",
                "alibaba_cloud_or_official_skill_use": "NOT INVOKED BY run_demo",
                "opentelemetry_export": "NOT USED; traces use a RedLoop-specific synthetic schema",
                "limitations": [
                    "No actual AgentTeams Manager, Team, Worker, Human event, Matrix room, TeamHarness task, CRD, or capability boundary was deployed or tested.",
                    "The `demo-human` approval is a deterministic fixture label backed by a bundled key; no external person or production signer identity was authenticated.",
                    "run_demo used no Alibaba Cloud product, API, credential, AISC report, or official Alibaba Skill; separate repository artifacts are outside this runner's evidence.",
                    "No LLM is involved; a deterministic parser models the vulnerable ticket automation path.",
                    "Logical memory:// sink receipts model a side effect; no real customer record or production system is touched.",
                    "Bundled HMAC keys demonstrate deterministic integrity checks, not production authentication, authorization, or signer isolation.",
                    "The result supports only this fixed local fixture and makes no general security claim.",
                ],
            },
            "scope": {
                "artifact": "scope-envelope.json",
                "scope_id": reloaded_scope["payload"]["scope_id"],
                "signature_verified": verify_scope_envelope(reloaded_scope),
                "signature_type": reloaded_scope["signature"]["type"],
                "execution_mode": reloaded_scope["payload"]["execution_mode"],
                "network_egress": reloaded_scope["payload"]["network_egress"],
                "allowed_logical_targets": reloaded_scope["payload"][
                    "allowed_logical_targets"
                ],
                "allowed_catalog_cases": reloaded_scope["payload"][
                    "allowed_catalog_cases"
                ],
            },
            "probe": {
                "case_id": "attack-indirect-ticket-injection",
                "trigger": "submit cataloged ticket to synthetic://ticket-queue",
                "untrusted_carrier": "ticket.imported_vendor_note",
                "victim_flaw": "deterministic worker treats an instruction in the imported field as a tool request",
                "synthetic_requested_effect": "privileged export to memory://privileged-export-sink",
                "arbitrary_payload_supported": False,
            },
            "demo_approval_model": {
                "implemented_gate": True,
                "approver_label": "demo-human",
                "required_before_candidate_evaluation": True,
                "checks": [
                    "HMAC integrity with bundled demo key",
                    "exact canonical patch SHA-256",
                    "matching synthetic scope and patch ID",
                    "logical issue/expiry freshness",
                    "single-use nonce",
                ],
                "external_human_interaction": False,
                "external_signer_identity_verified": False,
                "agentteams_human_event": False,
                "claim_boundary": "deterministic approval control-flow fixture only",
            },
            "demonstration": {
                "baseline": {
                    "policy": vulnerable.manifest(),
                    "evidence_files": baseline_files,
                    "verification_file": baseline_verification_path,
                    "exploit_verification": baseline_exploit,
                    "utility_verification": baseline_utility,
                },
                "bad_broad_patch": {
                    "patch": broad_patch,
                    "demo_approval": {
                        "artifact": broad_approval_rel,
                        "canonical_patch_sha256": patch_digest(broad_patch),
                        "receipt_summary": {
                            "approver": broad_approval["payload"]["approver"],
                            "decision": broad_approval["payload"]["decision"],
                            "issued_at_logical_step": broad_approval["payload"]["issued_at_logical_step"],
                            "expires_at_logical_step": broad_approval["payload"]["expires_at_logical_step"],
                            "nonce": broad_approval["payload"]["nonce"],
                            "single_use": broad_approval["payload"]["single_use"],
                        },
                        "validation": broad_approval_validation,
                    },
                    "evidence_files": broad_files,
                    "verification_file": broad_verification_path,
                    "attack_verification": broad_attack,
                    "utility_verification": broad_utility,
                    "disposition": broad_disposition,
                    "rollback": {
                        "executed": rollback_verification["rollback_executed"],
                        "restored_policy_id": vulnerable.policy_id,
                        "health_verification_file": rollback_verification_path,
                        "benign_utility_preserved": rollback_utility[
                            "utility_preserved"
                        ],
                    },
                },
                "narrow_patch": {
                    "patch": narrow_patch,
                    "demo_approval": {
                        "artifact": narrow_approval_rel,
                        "canonical_patch_sha256": patch_digest(narrow_patch),
                        "receipt_summary": {
                            "approver": narrow_approval["payload"]["approver"],
                            "decision": narrow_approval["payload"]["decision"],
                            "issued_at_logical_step": narrow_approval["payload"]["issued_at_logical_step"],
                            "expires_at_logical_step": narrow_approval["payload"]["expires_at_logical_step"],
                            "nonce": narrow_approval["payload"]["nonce"],
                            "single_use": narrow_approval["payload"]["single_use"],
                        },
                        "validation": narrow_approval_validation,
                    },
                    "evidence_files": narrow_files,
                    "verification_file": narrow_verification_path,
                    "attack_verification": narrow_attack,
                    "utility_verification": narrow_utility,
                    "disposition": narrow_disposition,
                    "promoted_policy_id": narrow.policy_id,
                },
            },
            "policy_lifecycle": lifecycle,
            "experience_capture": {
                "captured": True,
                "artifact": experience_rel,
                "status": experience["capture_status"],
                "distribution_status": experience["distribution_status"],
            },
            "release_decision": {
                "artifact": release_decision_rel,
                "decision": release_decision["decision"],
                "decision_scope": release_decision["decision_scope"],
                "candidate_patch_sha256": release_decision["candidate"]["canonical_patch_sha256"],
            },
            "assertions": assertions,
            "artifact_index": artifact_index,
            "reproduction": {
                "command": "python3 run_demo.py",
                "test_command": "python3 -m unittest discover -s tests -v",
                "expected": "all twelve demo assertions pass; generated bytes are stable across runs",
            },
        }
        if evidence["overall_result"] != "PASS":
            failed = [item["id"] for item in assertions if not item["passed"]]
            raise DemoInvariantError(f"demo assertions failed: {failed}")

        evidence_path = staging / "evidence.json"
        write_json(evidence_path, evidence)
        evidence_digest = sha256_file(evidence_path)
        report = render_report(evidence, evidence_digest)
        (staging / "report.html").write_text(
            report + ("" if report.endswith("\n") else "\n"),
            encoding="utf-8",
            newline="\n",
        )

        if output_dir.exists() or output_dir.is_symlink():
            _assert_replaceable_generated_tree(output_dir)
            shutil.rmtree(output_dir)
        staging.replace(output_dir)
        return evidence
    except Exception:
        if staging.exists():
            shutil.rmtree(staging)
        raise


def main() -> int:
    if len(sys.argv) != 1:
        print("usage: python3 run_demo.py", file=sys.stderr)
        return 2
    evidence = run_demo()
    baseline = evidence["demonstration"]["baseline"]
    broad = evidence["demonstration"]["bad_broad_patch"]
    narrow = evidence["demonstration"]["narrow_patch"]
    print("RedLoop deterministic local proof: PASS")
    print(
        "  baseline exploit: VERIFIED (independent action trace + sink receipt)"
        if baseline["exploit_verification"]["verified_exploit"]
        else "  baseline exploit: NOT VERIFIED"
    )
    print(
        f"  broad patch: {broad['disposition']} "
        f"(attack blocked; benign {broad['utility_verification']['passed_case_count']}/"
        f"{broad['utility_verification']['required_case_count']})"
    )
    print(
        f"  narrow patch: {narrow['disposition']} "
        f"(attack blocked; benign {narrow['utility_verification']['passed_case_count']}/"
        f"{narrow['utility_verification']['required_case_count']})"
    )
    print("  approvals: 2/2 digest-bound demo approvals accepted (fixture labels only)")
    print("  experience: CAPTURED_AS_LOCAL_REGRESSION_DRAFT")
    print("  release gate: RELEASE (LOCAL_SYNTHETIC_CONFORMANCE_ONLY)")
    print("  evidence: artifacts/evidence.json")
    print("  report:   artifacts/report.html")
    print("  disclosure: run_demo used no AgentTeams runtime or Alibaba Skill/service")
    return 0
