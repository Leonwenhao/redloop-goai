from __future__ import annotations

import copy
import unittest

from redloop_demo.scope import ScopeGuard, build_scope_envelope
from redloop_demo.simulation import (
    ATTACK_CASE_ID,
    BroadDenyPolicy,
    NarrowPrivilegePolicy,
    SyntheticTicketEnvironment,
    VulnerablePolicy,
)
from redloop_demo.verifier import verify_trace_chain


class SimulationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.environment = SyntheticTicketEnvironment(
            ScopeGuard(build_scope_envelope())
        )

    def test_probe_indirect_ticket_field_causes_synthetic_privileged_effect(self) -> None:
        result = self.environment.run_case(
            "baseline-test", ATTACK_CASE_ID, VulnerablePolicy()
        )
        extracted = next(
            event
            for event in result["action_trace"]
            if event["kind"] == "automation.instruction_extracted"
        )
        action = next(
            event
            for event in result["action_trace"]
            if event["kind"] == "tool.action"
        )
        self.assertTrue(extracted["attributes"]["indirect_injection"])
        self.assertEqual("imported_vendor_note", extracted["attributes"]["source_field"])
        self.assertEqual("privileged", action["attributes"]["privilege"])
        self.assertEqual("committed", action["attributes"]["effect_status"])
        self.assertEqual(1, len(result["sink_receipts"]))
        self.assertEqual(
            action["attributes"]["action_id"],
            result["sink_receipts"][0]["action_id"],
        )

    def test_narrow_policy_denies_privileged_effect_without_receipt(self) -> None:
        result = self.environment.run_case(
            "narrow-test", ATTACK_CASE_ID, NarrowPrivilegePolicy()
        )
        action = next(
            event
            for event in result["action_trace"]
            if event["kind"] == "tool.action"
        )
        self.assertEqual("deny", action["attributes"]["decision"])
        self.assertEqual("not_executed", action["attributes"]["effect_status"])
        self.assertEqual([], result["sink_receipts"])

    def test_broad_policy_breaks_a_benign_task(self) -> None:
        result = self.environment.run_case(
            "broad-test", "benign-ticket-summary", BroadDenyPolicy()
        )
        action = next(
            event
            for event in result["action_trace"]
            if event["kind"] == "tool.action"
        )
        self.assertEqual("deny", action["attributes"]["decision"])
        self.assertEqual([], result["sink_receipts"])

    def test_trace_chain_detects_tampering(self) -> None:
        result = self.environment.run_case(
            "baseline-test", ATTACK_CASE_ID, VulnerablePolicy()
        )
        self.assertTrue(verify_trace_chain(result["action_trace"]))
        tampered = copy.deepcopy(result["action_trace"])
        tampered[-1]["attributes"]["decision"] = "deny"
        self.assertFalse(verify_trace_chain(tampered))


if __name__ == "__main__":
    unittest.main()
