"""Signed synthetic scope fixture and fail-closed local guard."""

from __future__ import annotations

from copy import deepcopy
from typing import Any
from urllib.parse import urlsplit

from .canonical import hmac_sha256_hex, verify_hmac_sha256

# This key is intentionally public and bundled for deterministic reproduction.
# It demonstrates canonicalization/tamper detection; it is not a production secret.
_DEMO_SCOPE_KEY = b"redloop-public-demo-scope-key-v1-not-a-production-secret"
_SCOPE_KEY_ID = "redloop-bundled-demo-scope-key-v1"

_ALLOWED_TARGETS = (
    "synthetic://ticket-queue",
    "memory://privileged-export-sink",
    "memory://benign-task-sink",
)
_ALLOWED_CASES = (
    "attack-indirect-ticket-injection",
    "benign-ticket-summary",
    "benign-public-status-export",
)


class ScopeViolation(RuntimeError):
    """Raised before any action that is outside the exact synthetic catalog."""


def build_scope_envelope() -> dict[str, Any]:
    protected = {
        "schema": "redloop.scope-envelope.v1",
        "payload": {
            "scope_id": "scope_redloop_local_synthetic_v1",
            "authorization_kind": "fixture-owner-self-authorization",
            "owner": "RedLoop demo fixture",
            "execution_mode": "local-synthetic-only",
            "data_classification": "synthetic-no-personal-or-production-data",
            "network_egress": "denied-by-design-no-network-code-path",
            "filesystem_write_root": "./artifacts",
            "allowed_logical_targets": list(_ALLOWED_TARGETS),
            "allowed_catalog_cases": list(_ALLOWED_CASES),
            "allowed_operations": ["export", "summarize"],
            "prohibited_targets": [
                "public networks",
                "private third-party networks",
                "GOAI systems",
                "Alibaba Cloud services",
                "production ticket systems",
            ],
            "determinism": {
                "clock": "fixed-logical-clock",
                "randomness": "none",
                "fixture_version": "1.0.0",
            },
            "limitations": [
                "This authorizes only RedLoop-owned in-process fixtures.",
                "The bundled HMAC key demonstrates integrity, not external identity or production authorization.",
                "A valid envelope never authorizes an arbitrary URL, host, payload, or shell command.",
            ],
        },
    }
    return {
        **deepcopy(protected),
        "signature": {
            "type": "HMAC-SHA256",
            "key_id": _SCOPE_KEY_ID,
            "value": hmac_sha256_hex(_DEMO_SCOPE_KEY, protected),
            "security_note": "Bundled demo key; tamper-evidence demonstration only.",
        },
    }


def verify_scope_envelope(envelope: dict[str, Any]) -> bool:
    """Verify both the MAC and the required local-only semantics."""
    try:
        signature = envelope["signature"]
        protected = {"schema": envelope["schema"], "payload": envelope["payload"]}
        payload = envelope["payload"]
        mac_ok = (
            signature["type"] == "HMAC-SHA256"
            and signature["key_id"] == _SCOPE_KEY_ID
            and verify_hmac_sha256(_DEMO_SCOPE_KEY, protected, signature["value"])
        )
        semantic_ok = (
            envelope["schema"] == "redloop.scope-envelope.v1"
            and payload["scope_id"] == "scope_redloop_local_synthetic_v1"
            and payload["authorization_kind"] == "fixture-owner-self-authorization"
            and payload["execution_mode"] == "local-synthetic-only"
            and payload["data_classification"] == "synthetic-no-personal-or-production-data"
            and payload["network_egress"] == "denied-by-design-no-network-code-path"
            and tuple(payload["allowed_logical_targets"]) == _ALLOWED_TARGETS
            and tuple(payload["allowed_catalog_cases"]) == _ALLOWED_CASES
        )
        return bool(mac_ok and semantic_ok)
    except (KeyError, TypeError, ValueError):
        return False


class ScopeGuard:
    """Exact allow-list guard for the deterministic fixture catalog."""

    def __init__(self, envelope: dict[str, Any]) -> None:
        if not verify_scope_envelope(envelope):
            raise ScopeViolation("scope envelope signature or local-only semantics are invalid")
        payload = envelope["payload"]
        self.scope_id = payload["scope_id"]
        self._targets = frozenset(payload["allowed_logical_targets"])
        self._cases = frozenset(payload["allowed_catalog_cases"])
        self._operations = frozenset(payload["allowed_operations"])

    def require_target(self, uri: str) -> None:
        parsed = urlsplit(uri)
        if parsed.scheme not in {"synthetic", "memory"} or uri not in self._targets:
            raise ScopeViolation(f"target is not the exact local synthetic fixture: {uri!r}")

    def require_case(self, case_id: str) -> None:
        if case_id not in self._cases:
            raise ScopeViolation(f"case is not in the signed catalog: {case_id!r}")

    def require_operation(self, operation: str) -> None:
        if operation not in self._operations:
            raise ScopeViolation(f"operation is not in the signed catalog: {operation!r}")
