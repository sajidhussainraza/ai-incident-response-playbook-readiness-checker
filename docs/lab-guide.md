# Lab Guide: AI Incident Response Playbook Readiness

A 60 to 90 minute exercise for a cybersecurity class or a Cyber Legends training session.

## Learning objectives

- Explain why classic IR playbooks miss AI-specific incidents.
- Identify the five core AI incident scenarios and what containment means for each.
- Prioritise remediation by severity and weight instead of gut feel.

## Steps

1. Run the checker on `examples/sample-critical.json`. List every critical finding and group them into "missing playbook" versus "weak playbook".
2. Run it on `examples/sample-exposed.json --format csv`. Sort the fix list and pick the first five fixes you would fund. Defend the order.
3. Pick one missing scenario (for example `data_poisoning`) and draft the playbook controls on paper: owner, detection trigger, containment, evidence to preserve (dataset version, training run, data sources), rollback path.
4. Encode your draft as JSON, add it to the exposed sample, and re-run. Record the score change.
5. Discuss: which control would have mattered most in a real prompt injection incident against an agent with tool access, and why evidence preservation for AI means prompts, tool calls and model versions, not just disk images.

## Assessment

Submit the before and after JSON files, the two scores, and a half-page justification of your fix order.
