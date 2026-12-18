#!/usr/bin/env python3
"""Tests for the AI Incident Response Playbook Readiness Checker."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ai_incident_response_playbook_readiness_checker import (  # noqa: E402
    CONTROLS,
    REQUIRED_SCENARIOS,
    assess,
    main,
    render_csv,
    render_text,
)


def full_playbook(scenario, criticality="critical"):
    pb = {"id": f"pb-{scenario}", "scenario": scenario, "criticality": criticality}
    pb.update({key: True for key, *_ in CONTROLS})
    return pb


class AssessTests(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertEqual(sum(w for _k, _s, w, _f, _r in CONTROLS), 100)

    def test_fully_ready_scores_100(self):
        data = {"organization": "X",
                "playbooks": [full_playbook(s) for s in REQUIRED_SCENARIOS]}
        report = assess(data)
        self.assertEqual(report["overall_score"], 100.0)
        self.assertEqual(report["grade"], "Ready")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["missing_scenarios"], [])

    def test_missing_scenarios_are_critical_findings(self):
        report = assess({"playbooks": [full_playbook("prompt_injection")]})
        self.assertEqual(len(report["missing_scenarios"]), 4)
        coverage = [f for f in report["findings"] if f["control"] == "scenario_coverage"]
        self.assertEqual(len(coverage), 4)
        self.assertTrue(all(f["severity"] == "critical" for f in coverage))
        # 0.8 * 100 + 0.2 * 20 = 84
        self.assertEqual(report["overall_score"], 84.0)

    def test_missing_controls_count_as_false(self):
        pb = {"id": "pb-1", "scenario": "prompt_injection", "criticality": "low"}
        report = assess({"playbooks": [pb]})
        self.assertEqual(report["control_score"], 0.0)
        self.assertEqual(report["playbooks"][0]["score"], 0.0)

    def test_findings_ranked_critical_first(self):
        pb = full_playbook("prompt_injection")
        pb["incident_owner_named"] = False
        pb["communication_template_ready"] = False
        report = assess({"playbooks": [pb]})
        severities = [f["severity"] for f in report["findings"]
                      if f["control"] != "scenario_coverage"]
        self.assertEqual(severities, ["critical", "medium"])

    def test_criticality_weights_overall_control_score(self):
        strong = full_playbook("prompt_injection", "critical")
        weak = {"id": "pb-weak", "scenario": "data_poisoning", "criticality": "low"}
        report = assess({"playbooks": [strong, weak]})
        # (100*4 + 0*1) / 5 = 80
        self.assertEqual(report["control_score"], 80.0)

    def test_validation_errors(self):
        with self.assertRaises(ValueError):
            assess({"playbooks": []})
        with self.assertRaises(ValueError):
            assess({"playbooks": [{"scenario": "prompt_injection"}]})
        with self.assertRaises(ValueError):
            assess({"playbooks": [full_playbook("prompt_injection"),
                                  full_playbook("prompt_injection")]})
        bad = full_playbook("prompt_injection")
        bad["criticality"] = "urgent"
        with self.assertRaises(ValueError):
            assess({"playbooks": [bad]})
        bad2 = full_playbook("prompt_injection")
        bad2["incident_owner_named"] = "yes"
        with self.assertRaises(ValueError):
            assess({"playbooks": [bad2]})

    def test_renderers(self):
        report = assess({"organization": "X",
                         "playbooks": [full_playbook("prompt_injection")]})
        text = render_text(report)
        self.assertIn("Overall score: 84.0/100", text)
        self.assertIn("Missing scenarios:", text)
        csv_text = render_csv(report)
        self.assertTrue(csv_text.startswith("playbook_id,scenario,control"))
        self.assertIn("scenario_coverage", csv_text)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "ai_incident_response_playbook_readiness_checker.py"), *args],
            capture_output=True, text=True)

    def test_sample_scores(self):
        expected = {"hardened": "100.0", "exposed": "48.1", "critical": "15.2"}
        for name, score in expected.items():
            result = self.run_cli(str(ROOT / "examples" / f"sample-{name}.json"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"Overall score: {score}/100", result.stdout)

    def test_json_format(self):
        result = self.run_cli(str(ROOT / "examples" / "sample-hardened.json"),
                              "--format", "json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["overall_score"], 100.0)

    def test_fail_below_exit_code(self):
        result = self.run_cli(str(ROOT / "examples" / "sample-exposed.json"),
                              "--fail-below", "75")
        self.assertEqual(result.returncode, 1)
        result = self.run_cli(str(ROOT / "examples" / "sample-hardened.json"),
                              "--fail-below", "75")
        self.assertEqual(result.returncode, 0)

    def test_missing_file_exit_code(self):
        result = self.run_cli(str(ROOT / "examples" / "does-not-exist.json"))
        self.assertEqual(result.returncode, 2)

    def test_main_function(self):
        self.assertEqual(
            main([str(ROOT / "examples" / "sample-hardened.json"), "--format", "csv"]), 0)


if __name__ == "__main__":
    unittest.main()
