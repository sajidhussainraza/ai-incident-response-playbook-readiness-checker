<p align="center">
  <img src="assets/banner.svg" alt="AI Incident Response Playbook Readiness Checker banner" width="1280">
</p>

<h1 align="center">AI Incident Response Playbook Readiness Checker</h1>

**Score your declared AI incident response playbooks for control completeness and scenario coverage, and get a ranked fix list you can gate in CI. Dependency-free Python CLI.**

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

## Why this exists

Most incident response playbooks were written for servers and endpoints, not for a prompt-injected agent leaking data through a tool call, a poisoned training set, or a model being extracted query by query. This tool turns a declared set of AI playbooks into a scored readiness report: are the right scenarios covered at all, does each playbook name an owner, a detection trigger, containment and evidence preservation steps, a model rollback path, and has it ever actually been exercised?

> Only assess systems you own or have permission to assess. This tool only reads a JSON file you declare: it never connects to a live system, probes a host, or touches the network, and has no network code at all. All shipped samples are synthetic.

## Quick start

```bash
python3 ai_incident_response_playbook_readiness_checker.py examples/sample-hardened.json
python3 ai_incident_response_playbook_readiness_checker.py examples/sample-exposed.json --format json
python3 ai_incident_response_playbook_readiness_checker.py examples/sample-critical.json --format csv --output report.csv
python3 ai_incident_response_playbook_readiness_checker.py examples/sample-exposed.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or validation errors. Expected outputs for every sample are shipped beside the inputs in `examples/` as `-output.txt`, `-output.json` and `-output.csv`.

Sample scores: hardened 100.0/100 (Ready), exposed 48.1/100 (Not ready), critical 15.2/100 (Not ready).

## Input format

```json
{
  "organization": "Example Organization",
  "playbooks": [
    {
      "id": "pb-prompt-injection",
      "scenario": "prompt_injection",
      "criticality": "critical",
      "incident_owner_named": true,
      "detection_trigger_defined": true,
      "containment_steps_documented": false
    }
  ]
}
```

Each playbook declares the controls below as true/false (missing counts as false). `criticality` is one of critical, high, medium, low and weights that playbook in the overall control score.

## Checks

| Key | Severity | Weight | Finding when absent |
|---|---|---:|---|
| `incident_owner_named` | critical | 14 | No named incident owner for this AI scenario |
| `detection_trigger_defined` | critical | 14 | No detection trigger defined for this AI scenario |
| `containment_steps_documented` | critical | 14 | Containment steps not documented |
| `evidence_preservation_steps` | high | 10 | Evidence preservation steps missing |
| `model_rollback_or_disable_path` | high | 10 | No model rollback or disable path |
| `escalation_path_defined` | high | 9 | Escalation path not defined |
| `tabletop_exercised` | high | 8 | Playbook never exercised in a tabletop |
| `communication_template_ready` | medium | 7 | No stakeholder communication template |
| `regulatory_notification_reviewed` | medium | 7 | Regulatory notification duties not reviewed |
| `post_incident_review_scheduled` | medium | 7 | No post-incident review step |

## Scenario coverage

A complete set covers all five required AI incident scenarios. Each missing scenario is a critical finding:

- `prompt_injection`
- `data_poisoning`
- `model_theft_or_extraction`
- `agent_tool_abuse`
- `sensitive_data_leakage`

Overall score = 80% weighted control score + 20% scenario coverage score. Grades: 90+ Ready, 75+ Mostly ready, 50+ Partially ready, below 50 Not ready.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Lab use

See `docs/lab-guide.md` for a classroom or Cyber Legends training exercise built around the three samples: score, rank the fixes, rewrite the weakest playbook, and re-score.

## Author

Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore. AI Security Engineer and AI Red Teamer, university cybersecurity lecturer. More at [cyberlegends.org](https://cyberlegends.org).

## License

MIT. See [LICENSE](LICENSE).
