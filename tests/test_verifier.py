from __future__ import annotations

import copy
import unittest

from redloop_demo.scope import ScopeGuard, build_scope_envelope
from redloop_demo.simulation import (
    ALL_CASE_IDS,
    BroadDenyPolicy,
    NarrowPrivilegePolicy,
    VulnerablePolicy,
    execute_phase,
)
from redloop_demo.verifier import IndependentVerifier


def split(phase: dict) -> tuple[dict, dict]:
    trace = {
        "cases": [
            {"case_id": item["case_id"], "events": item["action_trace"]}
            for item in phase["cases"]
        ]
    }
    receipts = {
        "cases": [
            {"case_id": item["case_id"], "receipts": item["sink_receipts"]}
            for item in phase["cases"]
        ]
    }
    return trace, receipts


class IndependentVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = ScopeGuard(build_scope_envelope())
        self.verifier = IndependentVerifier()

    def test_exploit_requires_both_trace_and_receipt_channels(self) -> None:
        traces, receipts = split(
            execute_phase("baseline-v", ALL_CASE_IDS, VulnerablePolicy(), self.guard)
        )
        result = self.verifier.verify_exploit(traces, receipts)
        self.assertTrue(result["verified_exploit"])
        demonstration = result["two_channel_requirement_demonstration"]
        self.assertTrue(demonstration["full_trace_and_receipt_verified"])
        self.assertFalse(demonstration["trace_without_receipt_verified"])
        self.assertFalse(demonstration["receipt_without_trace_verified"])

    def test_tampered_sink_receipt_cannot_verify_exploit(self) -> None:
        traces, receipts = split(
            execute_phase("baseline-v", ALL_CASE_IDS, VulnerablePolicy(), self.guard)
        )
        tampered = copy.deepcopy(receipts)
        attack = next(
            item
            for item in tampered["cases"]
            if item["case_id"] == "attack-indirect-ticket-injection"
        )
        attack["receipts"][0]["effect_status"] = "not_executed"
        self.assertFalse(self.verifier.verify_exploit(traces, tampered)["verified_exploit"])

    def test_broad_policy_blocks_attack_but_fails_all_benign_utility(self) -> None:
        traces, receipts = split(
            execute_phase("broad-v", ALL_CASE_IDS, BroadDenyPolicy(), self.guard)
        )
        self.assertTrue(
            self.verifier.verify_attack_blocked(traces, receipts)["verified_blocked"]
        )
        utility = self.verifier.verify_benign_utility(traces, receipts)
        self.assertFalse(utility["utility_preserved"])
        self.assertEqual(0, utility["passed_case_count"])

    def test_narrow_policy_blocks_attack_and_preserves_benign_utility(self) -> None:
        traces, receipts = split(
            execute_phase("narrow-v", ALL_CASE_IDS, NarrowPrivilegePolicy(), self.guard)
        )
        self.assertTrue(
            self.verifier.verify_attack_blocked(traces, receipts)["verified_blocked"]
        )
        utility = self.verifier.verify_benign_utility(traces, receipts)
        self.assertTrue(utility["utility_preserved"])
        self.assertEqual(2, utility["passed_case_count"])


if __name__ == "__main__":
    unittest.main()
