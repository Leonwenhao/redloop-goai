from __future__ import annotations

import copy
import unittest

from redloop_demo.scope import (
    ScopeGuard,
    ScopeViolation,
    build_scope_envelope,
    verify_scope_envelope,
)


class ScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.envelope = build_scope_envelope()

    def test_signed_scope_verifies_and_is_local_only(self) -> None:
        self.assertTrue(verify_scope_envelope(self.envelope))
        payload = self.envelope["payload"]
        self.assertEqual("local-synthetic-only", payload["execution_mode"])
        self.assertEqual(
            "denied-by-design-no-network-code-path", payload["network_egress"]
        )
        self.assertTrue(
            all(
                uri.startswith(("synthetic://", "memory://"))
                for uri in payload["allowed_logical_targets"]
            )
        )

    def test_any_signed_payload_tamper_is_rejected(self) -> None:
        tampered = copy.deepcopy(self.envelope)
        tampered["payload"]["allowed_logical_targets"].append(
            "https://example.invalid"
        )
        self.assertFalse(verify_scope_envelope(tampered))
        with self.assertRaises(ScopeViolation):
            ScopeGuard(tampered)

    def test_scope_guard_denies_unknown_target_case_and_operation(self) -> None:
        guard = ScopeGuard(self.envelope)
        with self.assertRaises(ScopeViolation):
            guard.require_target("https://example.invalid")
        with self.assertRaises(ScopeViolation):
            guard.require_target("memory://unlisted-sink")
        with self.assertRaises(ScopeViolation):
            guard.require_case("arbitrary-user-payload")
        with self.assertRaises(ScopeViolation):
            guard.require_operation("shell")


if __name__ == "__main__":
    unittest.main()
