from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from redloop_demo.approval import patch_digest
from redloop_demo.runner import DESIGN_MANIFEST, run_demo


class EndToEndTests(unittest.TestCase):
    def test_complete_closure_and_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "artifacts"
            evidence = run_demo(output)
            self.assertEqual("PASS", evidence["overall_result"])
            self.assertEqual(12, len(evidence["assertions"]))
            self.assertTrue(all(item["passed"] for item in evidence["assertions"]))

            baseline = evidence["demonstration"]["baseline"]
            broad = evidence["demonstration"]["bad_broad_patch"]
            narrow = evidence["demonstration"]["narrow_patch"]
            self.assertTrue(baseline["exploit_verification"]["verified_exploit"])
            self.assertEqual("ROLLBACK", broad["disposition"])
            self.assertTrue(broad["rollback"]["executed"])
            self.assertFalse(broad["utility_verification"]["utility_preserved"])
            self.assertEqual("PROMOTE", narrow["disposition"])
            self.assertTrue(narrow["attack_verification"]["verified_blocked"])
            self.assertTrue(narrow["utility_verification"]["utility_preserved"])
            self.assertTrue(evidence["experience_capture"]["captured"])
            self.assertEqual("RELEASE", evidence["release_decision"]["decision"])
            self.assertEqual(
                "LOCAL_SYNTHETIC_CONFORMANCE_ONLY",
                evidence["release_decision"]["decision_scope"],
            )

            required = [
                "evidence.json",
                "report.html",
                "scope-envelope.json",
                "approvals/bad-broad-candidate-approval.json",
                "approvals/narrow-candidate-approval.json",
                "regression-experience.json",
                "release-decision.json",
            ]
            for relative in required:
                self.assertTrue((output / relative).is_file(), relative)

    def test_approval_artifacts_are_bound_to_exact_candidate_digests(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "artifacts"
            evidence = run_demo(output)
            for key in ("bad_broad_patch", "narrow_patch"):
                candidate = evidence["demonstration"][key]
                approval = candidate["demo_approval"]
                self.assertEqual(
                    patch_digest(candidate["patch"]),
                    approval["canonical_patch_sha256"],
                )
                self.assertTrue(approval["validation"]["accepted"])
                self.assertTrue(approval["validation"]["nonce_consumed"])
                self.assertTrue(
                    approval["validation"]["checks"]["fresh_at_logical_step"]
                )

    def test_all_generated_json_parses_and_report_is_self_contained_and_truthful(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "artifacts"
            run_demo(output)
            json_paths = list(output.rglob("*.json"))
            self.assertGreaterEqual(len(json_paths), 10)
            for path in json_paths:
                with self.subTest(path=path.relative_to(output)):
                    json.loads(path.read_text(encoding="utf-8"))

            report = (output / "report.html").read_text(encoding="utf-8")
            lower = report.lower()
            self.assertIn("<!doctype html>", lower)
            self.assertNotIn("<script", lower)
            self.assertNotIn('src="http', lower)
            self.assertNotIn('href="http', lower)
            self.assertIn("No actual AgentTeams runtime integration was executed", report)
            self.assertIn(
                "No Alibaba Cloud service or Alibaba official Skill was invoked by", report
            )
            self.assertIn(
                "not an authenticated external person or AgentTeams Human event", report
            )

    def test_agentteams_manifest_is_explicitly_not_runtime_validated(self) -> None:
        manifest = json.loads(DESIGN_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual("NOT_YET_RUNTIME_VALIDATED", manifest["status"])
        self.assertFalse(manifest["framework_baseline"]["installed"])
        self.assertFalse(manifest["framework_baseline"]["executed"])
        self.assertFalse(manifest["framework_baseline"]["integration_claimed"])
        packages = manifest["proposed_capability_packages"]
        self.assertEqual(4, manifest["proposed_capability_package_count"])
        self.assertEqual(
            {"scope-probe", "action-oracle", "bounded-remediation", "experience-capture"},
            {item["name"] for item in packages},
        )
        self.assertTrue(all(item["local_skill_contract_present"] for item in packages))
        self.assertTrue(all(not item["packaged_as_agentteams_skill"] for item in packages))

        root = DESIGN_MANIFEST.parent.parent
        scope_schema = json.loads(
            (root / "skills/scope-probe/contract.schema.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            {
                "attack-indirect-ticket-injection",
                "benign-ticket-summary",
                "benign-public-status-export",
            },
            set(scope_schema["properties"]["input"]["properties"]["catalog_case_id"]["enum"]),
        )
        remediation_schema = json.loads(
            (root / "skills/bounded-remediation/contract.schema.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            {
                "patch-broad-deny-ticket-actions-v1",
                "patch-untrusted-privileged-boundary-v1",
            },
            set(remediation_schema["properties"]["input"]["properties"]["candidate_id"]["enum"]),
        )
        oracle_schema = json.loads(
            (root / "skills/action-oracle/contract.schema.json").read_text(encoding="utf-8")
        )
        verdicts = set(
            oracle_schema["properties"]["output"]["properties"]["verdict"]["enum"]
        )
        self.assertIn("VERIFIED_EXPLOIT", verdicts)
        self.assertIn("VERIFIED_BLOCKED_IN_SYNTHETIC_RANGE", verdicts)

        self.assertEqual(
            [], manifest["truthful_disclosure"]["alibaba_official_skills_invoked_by_run_demo"]
        )

    def test_two_independent_runs_are_byte_for_byte_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            first = Path(temp) / "first"
            second = Path(temp) / "second"
            run_demo(first)
            run_demo(second)
            first_files = sorted(
                path.relative_to(first) for path in first.rglob("*") if path.is_file()
            )
            second_files = sorted(
                path.relative_to(second) for path in second.rglob("*") if path.is_file()
            )
            self.assertEqual(first_files, second_files)
            for relative in first_files:
                with self.subTest(path=relative):
                    self.assertEqual(
                        (first / relative).read_bytes(),
                        (second / relative).read_bytes(),
                    )


if __name__ == "__main__":
    unittest.main()
