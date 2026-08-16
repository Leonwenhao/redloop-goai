from __future__ import annotations

import copy
import unittest

from redloop_demo.approval import (
    ApprovalRejected,
    DemoApprovalGate,
    issue_demo_approval,
    patch_digest,
)


class ApprovalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope_id = "scope_redloop_local_synthetic_v1"
        self.patch = {
            "patch_id": "patch-test-v1",
            "base_policy_id": "base",
            "candidate_policy_id": "candidate",
            "reversible": True,
            "change": {"match": "privileged", "effect": "deny"},
        }

    def test_exact_digest_fresh_single_use_approval_is_consumed(self) -> None:
        receipt = issue_demo_approval(
            self.patch,
            scope_id=self.scope_id,
            issued_at_logical_step=10,
            expires_at_logical_step=20,
        )
        gate = DemoApprovalGate(self.scope_id)
        validation = gate.consume(receipt, self.patch, at_logical_step=11)
        self.assertTrue(validation["accepted"])
        self.assertEqual(patch_digest(self.patch), validation["canonical_patch_sha256"])
        self.assertTrue(validation["nonce_consumed"])
        with self.assertRaises(ApprovalRejected):
            gate.consume(receipt, self.patch, at_logical_step=12)

    def test_tampered_patch_digest_is_rejected_before_evaluation(self) -> None:
        receipt = issue_demo_approval(
            self.patch,
            scope_id=self.scope_id,
            issued_at_logical_step=10,
            expires_at_logical_step=20,
        )
        tampered = copy.deepcopy(receipt)
        tampered["payload"]["canonical_patch_sha256"] = "0" * 64
        with self.assertRaises(ApprovalRejected):
            DemoApprovalGate(self.scope_id).consume(
                tampered, self.patch, at_logical_step=11
            )

    def test_valid_receipt_for_different_exact_patch_is_rejected(self) -> None:
        receipt = issue_demo_approval(
            self.patch,
            scope_id=self.scope_id,
            issued_at_logical_step=10,
            expires_at_logical_step=20,
        )
        changed_patch = copy.deepcopy(self.patch)
        changed_patch["change"]["effect"] = "allow"
        with self.assertRaisesRegex(ApprovalRejected, "digest"):
            DemoApprovalGate(self.scope_id).consume(
                receipt, changed_patch, at_logical_step=11
            )

    def test_expired_approval_is_rejected(self) -> None:
        receipt = issue_demo_approval(
            self.patch,
            scope_id=self.scope_id,
            issued_at_logical_step=10,
            expires_at_logical_step=20,
        )
        with self.assertRaisesRegex(ApprovalRejected, "fresh"):
            DemoApprovalGate(self.scope_id).consume(
                receipt, self.patch, at_logical_step=21
            )


if __name__ == "__main__":
    unittest.main()
