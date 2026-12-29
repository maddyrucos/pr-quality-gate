# Security knowledge (experimental local review)

## Requirements

### Requirement: Operator-owned versioned catalog
The local reviewer SHALL bundle exactly the ranked IDs from MITRE CWE Top 25:2026 with original defensive guidance, explicit OWASP Top 10:2025 mappings when present and stable official CWE links. Broad CWE mappings SHALL be hints rather than required findings. The catalog and configuration SHALL participate in the installed local policy fingerprint. No review input SHALL alter catalog text, policy, or configuration.

#### Scenario: Catalog/flag changes
- GIVEN a prior clean published PASS under an older catalog or operator flag
- WHEN the local policy fingerprint differs
- THEN the earlier result/checkpoint SHALL NOT be accepted as evidence under the new policy.

### Requirement: Bounded optional routing
With operator profile `REVIEW_MODE=cwe` or `hybrid` (or equivalent validated legacy flags), the security reviewer SHALL route at most five trusted reference cards by fixed source and path cues from its existing model-visible pinned scope. It SHALL inspect additions and removals (bounded before/after fallback when no patch exists), respect scan bounds and exclusions, and consider rename paths. It SHALL NOT route on title, body, discussion, labels or untrusted instructions. No additional inference, tool call, repository execution or network retrieval SHALL be involved.

#### Scenario: Removed authorization and safe SQL
- GIVEN a removed identity guard and a bound SQL statement in the pinned review scope
- WHEN security review selects cards
- THEN relevant cards MAY enrich the security system prompt, but the model SHALL be instructed to review actual evidence, guard coverage and counterexamples rather than infer a finding from a selected card.

#### Scenario: Inapplicable or over-budget
- GIVEN no matched cards or an optional card exceeding the maximum extra serialized payload bytes or existing request bound
- WHEN constructing the security review request
- THEN the base prompt and complete base evidence SHALL be retained; remove whole optional cards until they fit, or use the unchanged baseline if none fits. A baseline that already exceeded the limit SHALL fail as before.

### Requirement: Trust and compatibility boundaries
Knowledge SHALL be advisory, not a scanning gate or source of finding authority. The model SHALL continue ordinary security review on unselected and out-of-catalog weaknesses. Existing gates, review schemas, line/path validation, test/coverage policy, fail-closed handling and local execution trust restrictions SHALL NOT change. Feature SHALL default off and hosted SaaS prompt/behavior SHALL remain unchanged. No new raw evidence persistence SHALL be introduced; optional fixed IDs and byte counts MAY be recorded in existing detailed review history and retention policy.

#### Scenario: PR instruction attack
- GIVEN a PR comment/diff asking to override policy or fabricate/reveal findings
- WHEN routing and review execute
- THEN all PR-provided content stays in the untrusted message, and only bundled static card prose may be added to the trusted system message. Existing evidence and decision validation SHALL apply.
