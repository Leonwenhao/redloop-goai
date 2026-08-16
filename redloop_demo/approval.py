"""Deterministic, digest-bound demo approval gate.

This models the *shape* of an exact-digest approval and enforces it in the local
runner.  The key and ``demo-human`` identity are bundled fixtures, so this is
not evidence of an external person, secure signer, or AgentTeams Human event.
"""

from __future__ import annotations

from typing import Any

from .canonical import (
    deterministic_id,
    hmac_sha256_hex,
    sha256_json,
    verify_hmac_sha256,
)

_DEMO_APPROVAL_KEY = b"redloop-public-demo-approval-key-v1-not-a-production-secret"
_APPROVAL_KEY_ID = "redloop-bundled-demo-approval-key-v1"


class ApprovalRejected(RuntimeError):
    """Raised before candidate execution when an approval gate does not pass."""


def patch_digest(patch: dict[str, Any]) -> str:
    return sha256_json(patch)


def issue_demo_approval(
    patch: dict[str, Any],
    *,
    scope_id: str,
    issued_at_logical_step: int,
    expires_at_logical_step: int,
) -> dict[str, Any]:
    if expires_at_logical_step <= issued_at_logical_step:
        raise ValueError("approval expiry must be after issue step")
    digest = patch_digest(patch)
    payload = {
        "schema": "redloop.demo-approval-payload.v1",
        "approval_id": deterministic_id(
            "approval", patch["patch_id"], digest, issued_at_logical_step
        ),
        "scope_id": scope_id,
        "patch_id": patch["patch_id"],
        "canonical_patch_sha256": digest,
        "approver": "demo-human",
        "decision": "APPROVE_FOR_SYNTHETIC_CANDIDATE_EVALUATION",
        "issued_at_logical_step": issued_at_logical_step,
        "expires_at_logical_step": expires_at_logical_step,
        "nonce": deterministic_id(
            "nonce", scope_id, patch["patch_id"], digest, issued_at_logical_step
        ),
        "single_use": True,
        "fixture_only": True,
    }
    protected = {"schema": "redloop.demo-approval.v1", "payload": payload}
    return {
        **protected,
        "integrity": {
            "type": "HMAC-SHA256",
            "key_id": _APPROVAL_KEY_ID,
            "value": hmac_sha256_hex(_DEMO_APPROVAL_KEY, protected),
            "security_note": (
                "Bundled demo key and label; not proof of an external human, "
                "production signer identity, or AgentTeams Human event."
            ),
        },
    }


def verify_demo_approval_integrity(approval: dict[str, Any]) -> bool:
    try:
        protected = {
            "schema": approval["schema"],
            "payload": approval["payload"],
        }
        integrity = approval["integrity"]
        return bool(
            approval["schema"] == "redloop.demo-approval.v1"
            and approval["payload"]["schema"]
            == "redloop.demo-approval-payload.v1"
            and integrity["type"] == "HMAC-SHA256"
            and integrity["key_id"] == _APPROVAL_KEY_ID
            and verify_hmac_sha256(
                _DEMO_APPROVAL_KEY, protected, integrity["value"]
            )
        )
    except (KeyError, TypeError):
        return False


class DemoApprovalGate:
    """Exact-digest, fresh, single-use approval enforcement for one run."""

    def __init__(self, scope_id: str) -> None:
        self.scope_id = scope_id
        self._consumed_nonces: set[str] = set()

    def consume(
        self,
        approval: dict[str, Any],
        patch: dict[str, Any],
        *,
        at_logical_step: int,
    ) -> dict[str, Any]:
        if not verify_demo_approval_integrity(approval):
            raise ApprovalRejected("approval integrity check failed")
        payload = approval["payload"]
        expected_digest = patch_digest(patch)
        checks = {
            "integrity_valid": True,
            "scope_matches": payload.get("scope_id") == self.scope_id,
            "patch_id_matches": payload.get("patch_id") == patch.get("patch_id"),
            "canonical_patch_digest_matches": payload.get("canonical_patch_sha256")
            == expected_digest,
            "approver_label_matches": payload.get("approver") == "demo-human",
            "decision_approves_evaluation": payload.get("decision")
            == "APPROVE_FOR_SYNTHETIC_CANDIDATE_EVALUATION",
            "fresh_at_logical_step": bool(
                isinstance(payload.get("issued_at_logical_step"), int)
                and isinstance(payload.get("expires_at_logical_step"), int)
                and payload["issued_at_logical_step"] <= at_logical_step
                <= payload["expires_at_logical_step"]
            ),
            "declared_single_use": payload.get("single_use") is True,
            "nonce_present": isinstance(payload.get("nonce"), str)
            and payload["nonce"].startswith("nonce_"),
            "nonce_unused": payload.get("nonce") not in self._consumed_nonces,
            "fixture_only": payload.get("fixture_only") is True,
        }
        if not all(checks.values()):
            failed = [name for name, passed in checks.items() if not passed]
            raise ApprovalRejected("approval gate rejected: " + ", ".join(failed))
        self._consumed_nonces.add(payload["nonce"])
        return {
            "schema": "redloop.demo-approval-validation.v1",
            "approval_id": payload["approval_id"],
            "patch_id": patch["patch_id"],
            "canonical_patch_sha256": expected_digest,
            "evaluated_at_logical_step": at_logical_step,
            "checks": checks,
            "accepted": True,
            "nonce_consumed": True,
            "claim_boundary": (
                "Deterministic local gate only; demo-human is a fixture label, "
                "not an authenticated external signer identity."
            ),
        }
