from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from redloop_demo.runner import run_demo


class RunnerTests(unittest.TestCase):
    def test_complete_loop_rolls_back_then_promotes_and_captures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "artifacts"
            evidence = run_demo(out)
            self.assertEqual("PASS", evidence["overall_result"])
            self.assertTrue(all(item["passed"] for item in evidence["assertions"]))
            events = [item["event"] for item in evidence["policy_lifecycle"]]
            self.assertIn("rollback_executed", events)
            self.assertIn("candidate_promoted", events)
            self.assertIn("broad_demo_approval_consumed", events)
            self.assertIn("narrow_demo_approval_consumed", events)
            self.assertTrue((out / "regression-experience.json").is_file())
            self.assertTrue((out / "report.html").is_file())
            self.assertEqual(2, len(list((out / "approvals").glob("*.json"))))

    def test_generated_report_discloses_exact_limitations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "artifacts"
            run_demo(out)
            report = (out / "report.html").read_text(encoding="utf-8")
            for phrase in (
                "No actual AgentTeams runtime integration was executed",
                "No Alibaba Cloud service or Alibaba official Skill was invoked by",
                "not an OpenTelemetry export",
                "demo-human is a fixture label",
            ):
                self.assertIn(phrase, report)

    def test_two_runs_are_byte_for_byte_reproducible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first, second = root / "first", root / "second"
            run_demo(first)
            run_demo(second)
            first_files = {
                p.relative_to(first): p.read_bytes()
                for p in first.rglob("*") if p.is_file()
            }
            second_files = {
                p.relative_to(second): p.read_bytes()
                for p in second.rglob("*") if p.is_file()
            }
            self.assertEqual(first_files, second_files)

    def test_output_outside_project_or_os_temp_is_rejected(self) -> None:
        forbidden = Path.home() / ".redloop-test-must-not-create"
        self.assertFalse(forbidden.exists())
        with self.assertRaises(ValueError):
            run_demo(forbidden)
        self.assertFalse(forbidden.exists())

    def test_unrecognized_file_is_never_deleted_on_regeneration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "artifacts"
            out.mkdir()
            sentinel = out / "user-file.txt"
            sentinel.write_text("keep me", encoding="utf-8")
            with self.assertRaises(ValueError):
                run_demo(out)
            self.assertEqual("keep me", sentinel.read_text(encoding="utf-8"))

    def test_artifact_index_hashes_match_files(self) -> None:
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "artifacts"
            evidence = run_demo(out)
            for item in evidence["artifact_index"]:
                if item["path"].startswith("../design/"):
                    continue
                actual = hashlib.sha256((out / item["path"]).read_bytes()).hexdigest()
                self.assertEqual(item["sha256"], actual, item["path"])


if __name__ == "__main__":
    unittest.main()
