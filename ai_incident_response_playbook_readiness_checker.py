#!/usr/bin/env python3
"""AI Incident Response Playbook Readiness Checker.

Audits a declared set of AI incident response playbooks (JSON) for control
completeness and scenario coverage, then produces a scored, ranked fix list.

This tool only reads a local JSON file you declare. It never connects to a
live system, probes a host, or touches the network, and has no network code
at all. All shipped samples are synthetic.

Author: Sajid Hussain Raza (Cyber Legends, Lahore)
License: MIT
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path

# (key, severity, weight, finding when absent, remediation)
CONTROLS = [
    ("incident_owner_named", "critical", 14,
     "No named incident owner for this AI scenario",
     "Name a primary and deputy owner who can declare an AI incident."),
    ("detection_trigger_defined", "critical", 14,
     "No detection trigger defined for this AI scenario",
     "Define the alert, metric or report that starts this playbook."),
    ("containment_steps_documented", "critical", 14,
     "Containment steps not documented",
     "Document how to isolate the model, agent, tools and data involved."),
    ("evidence_preservation_steps", "high", 10,
     "Evidence preservation steps missing",
     "Preserve prompts, tool calls, model and dataset versions, and logs before changes."),
    ("model_rollback_or_disable_path", "high", 10,
     "No model rollback or disable path",
     "Document how to roll back, disable or feature-flag the affected AI component."),
    ("escalation_path_defined", "high", 9,
     "Escalation path not defined",
     "Define who is escalated to, in what order, and within what time."),
    ("tabletop_exercised", "high", 8,
     "Playbook never exercised in a tabletop",
     "Run a tabletop exercise for this scenario and record the date and gaps."),
    ("communication_template_ready", "medium", 7,
     "No stakeholder communication template",
     "Prepare internal and customer communication templates for this scenario."),
    ("regulatory_notification_reviewed", "medium", 7,
     "Regulatory notification duties not reviewed",
     "Review breach and AI-specific notification duties with legal/compliance."),
    ("post_incident_review_scheduled", "medium", 7,
     "No post-incident review step",
     "Add a blameless post-incident review with tracked corrective actions."),
]

REQUIRED_SCENARIOS = [
    "prompt_injection",
    "data_poisoning",
    "model_theft_or_extraction",
    "agent_tool_abuse",
    "sensitive_data_leakage",
]

CRITICALITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def validate(data: dict) -> list[dict]:
    if not isinstance(data, dict):
        raise ValueError("input must be a JSON object")
    playbooks = data.get("playbooks")
    if not isinstance(playbooks, list) or not playbooks:
        raise ValueError("input must contain a non-empty 'playbooks' list")
    seen_ids = set()
    for i, pb in enumerate(playbooks):
        if not isinstance(pb, dict):
            raise ValueError(f"playbooks[{i}] must be an object")
        for field in ("id", "scenario"):
            if not pb.get(field):
                raise ValueError(f"playbooks[{i}] is missing '{field}'")
        if pb["id"] in seen_ids:
            raise ValueError(f"duplicate playbook id: {pb['id']}")
        seen_ids.add(pb["id"])
        crit = pb.get("criticality", "medium")
        if crit not in CRITICALITY_WEIGHT:
            raise ValueError(
                f"playbooks[{i}] criticality must be one of "
                f"{sorted(CRITICALITY_WEIGHT)}, got {crit!r}")
        for key, *_ in CONTROLS:
            if key in pb and not isinstance(pb[key], bool):
                raise ValueError(f"playbooks[{i}].{key} must be true or false")
    return playbooks


def assess(data: dict) -> dict:
    playbooks = validate(data)
    findings = []
    weighted_earned = 0.0
    weighted_possible = 0.0
    per_playbook = []

    for pb in playbooks:
        cw = CRITICALITY_WEIGHT[pb.get("criticality", "medium")]
        earned = sum(w for key, _s, w, _f, _r in CONTROLS if pb.get(key) is True)
        possible = sum(w for _k, _s, w, _f, _r in CONTROLS)
        per_playbook.append({
            "id": pb["id"],
            "scenario": pb["scenario"],
            "criticality": pb.get("criticality", "medium"),
            "score": round(100 * earned / possible, 1),
        })
        weighted_earned += earned * cw
        weighted_possible += possible * cw
        for key, severity, weight, finding, remediation in CONTROLS:
            if pb.get(key) is not True:
                findings.append({
                    "playbook_id": pb["id"],
                    "scenario": pb["scenario"],
                    "control": key,
                    "severity": severity,
                    "weight": weight,
                    "finding": finding,
                    "remediation": remediation,
                })

    covered = {pb["scenario"] for pb in playbooks}
    missing_scenarios = [s for s in REQUIRED_SCENARIOS if s not in covered]
    for scenario in missing_scenarios:
        findings.append({
            "playbook_id": "-",
            "scenario": scenario,
            "control": "scenario_coverage",
            "severity": "critical",
            "weight": 0,
            "finding": f"No playbook at all for required AI scenario: {scenario}",
            "remediation": f"Write and exercise a playbook for {scenario}.",
        })

    control_score = 100 * weighted_earned / weighted_possible
    coverage_score = 100 * (len(REQUIRED_SCENARIOS) - len(missing_scenarios)) / len(REQUIRED_SCENARIOS)
    overall = round(0.8 * control_score + 0.2 * coverage_score, 1)

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], -f["weight"], f["playbook_id"]))

    if overall >= 90:
        grade = "Ready"
    elif overall >= 75:
        grade = "Mostly ready"
    elif overall >= 50:
        grade = "Partially ready"
    else:
        grade = "Not ready"

    return {
        "organization": data.get("organization", "Unspecified organization"),
        "overall_score": overall,
        "grade": grade,
        "control_score": round(control_score, 1),
        "scenario_coverage_score": round(coverage_score, 1),
        "missing_scenarios": missing_scenarios,
        "playbooks": per_playbook,
        "findings": findings,
    }


def render_text(report: dict) -> str:
    lines = [
        "AI Incident Response Playbook Readiness Checker",
        "=" * 48,
        f"Organization: {report['organization']}",
        f"Overall score: {report['overall_score']}/100 ({report['grade']})",
        f"Control score: {report['control_score']}/100",
        f"Scenario coverage: {report['scenario_coverage_score']}/100",
    ]
    if report["missing_scenarios"]:
        lines.append("Missing scenarios: " + ", ".join(report["missing_scenarios"]))
    lines += ["", "Playbooks:"]
    for pb in report["playbooks"]:
        lines.append(f"  - {pb['id']} [{pb['scenario']}, {pb['criticality']}]: {pb['score']}/100")
    lines += ["", f"Findings ({len(report['findings'])}), ranked:"]
    if not report["findings"]:
        lines.append("  None. Every declared control is present and all required scenarios are covered.")
    for f in report["findings"]:
        lines.append(f"  [{f['severity'].upper()}] {f['playbook_id']} ({f['scenario']}): {f['finding']}")
        lines.append(f"      Fix: {f['remediation']}")
    return "\n".join(lines) + "\n"


def render_csv(report: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["playbook_id", "scenario", "control", "severity", "weight", "finding", "remediation"])
    for f in report["findings"]:
        writer.writerow([f["playbook_id"], f["scenario"], f["control"],
                         f["severity"], f["weight"], f["finding"], f["remediation"]])
    return buf.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Score declared AI incident response playbooks for readiness.")
    parser.add_argument("input", help="Path to the playbooks JSON file")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text")
    parser.add_argument("--output", help="Write the report to this file instead of stdout")
    parser.add_argument("--fail-below", type=float, metavar="SCORE",
                        help="Exit 1 if the overall score is below SCORE (CI gate)")
    args = parser.parse_args(argv)

    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        report = assess(data)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = json.dumps(report, indent=2) + "\n"
    elif args.format == "csv":
        rendered = render_csv(report)
    else:
        rendered = render_text(report)

    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(rendered)

    if args.fail_below is not None and report["overall_score"] < args.fail_below:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
