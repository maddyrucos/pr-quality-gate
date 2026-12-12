"""Pure quality gate decisions. Blocking evidence always dominates softer results."""

import re

from .analysis import (
    classify_change,
    compute_diff_coverage,
    executable_changed,
    parse_template,
    relevant_tests,
)
from .models import (
    ChangeType,
    CheckResult,
    CoverageResult,
    Decision,
    Finding,
    GateResult,
    IntentResult,
    PRContext,
    TestPlan,
    Weakening,
)


def context_gate(ctx: PRContext) -> GateResult:
    template = parse_template(ctx.body, ctx.linked_spec)
    missing = [key for key in ("description", "spec") if not template[key]]
    if not ctx.complete:
        return GateResult(
            gate="context",
            decision=Decision.BLOCK,
            reasons=["Incomplete or truncated repository snapshot/diff."],
        )
    corrupted = [
        file.path
        for file in ctx.files
        if file.binary and file.path.lower().endswith((".py", ".pyi", ".ts", ".tsx", ".go"))
    ]
    if corrupted:
        return GateResult(
            gate="context",
            decision=Decision.BLOCK,
            reasons=["Source file contains binary/non-UTF-8 data: " + ", ".join(corrupted)],
        )
    if missing:
        return GateResult(
            gate="context",
            decision=Decision.BLOCK,
            reasons=["Missing required section(s): " + ", ".join(missing)],
        )
    if template["change_type"] not in set(ChangeType):
        return GateResult(
            gate="context",
            decision=Decision.HUMAN,
            reasons=["Missing, unclear, or unsupported explicit Change Type."],
        )
    if ctx.draft:
        return GateResult(
            gate="context", decision=Decision.HUMAN, reasons=["Draft PR requires human review."]
        )
    return GateResult(gate="context")


def intent_gate(intent: IntentResult) -> GateResult:
    if not intent.appropriate:
        return GateResult(gate="intent", decision=Decision.BLOCK, reasons=[intent.reason])
    if intent.uncertain:
        return GateResult(gate="intent", decision=Decision.HUMAN, reasons=[intent.reason])
    return GateResult(gate="intent", notes=[intent.reason])


def syntax_gate(result: CheckResult) -> GateResult:
    return GateResult(
        gate="syntax",
        decision=Decision.PASS if result.ok else Decision.BLOCK,
        reasons=[] if result.ok else ["Syntax/integrity check failed: " + result.output[:2000]],
    )


def tests_gate(ctx: PRContext, plan: TestPlan, results: list[CheckResult]) -> GateResult:
    declared = parse_template(ctx.body, ctx.linked_spec)["change_type"]
    if any(not result.ok for result in results):
        return GateResult(
            gate="tests",
            decision=Decision.BLOCK,
            reasons=[
                "Tests failed: " + result.output[:2000] for result in results if not result.ok
            ],
        )
    if not plan.infrastructure:
        if declared in {
            ChangeType.DOCS,
            ChangeType.CONFIG,
            ChangeType.FORMATTING,
        } and not executable_changed(ctx.files):
            return GateResult(
                gate="tests",
                notes=["No test infrastructure; verified non-executable change exemption."],
            )
        return GateResult(
            gate="tests",
            decision=Decision.BLOCK,
            reasons=["No test infrastructure for executable changes."],
        )
    if not plan.full or len(results) != len(plan.subset) + len(plan.full):
        return GateResult(
            gate="tests",
            decision=Decision.BLOCK,
            reasons=[
                "Incomplete test execution; all planned subset and full commands must finish."
            ],
        )
    if plan.uncertain:
        return GateResult(
            gate="tests",
            decision=Decision.HUMAN,
            reasons=["Ambiguous test discovery requires review."],
        )
    return GateResult(gate="tests", notes=[f"All {len(results)} planned test command(s) passed."])


def classification_gate(ctx: PRContext, weakening: list[Weakening]) -> GateResult:
    result = classify_change(ctx)
    declared = parse_template(ctx.body, ctx.linked_spec)["change_type"]
    # One line per exact finding. Blanket statements and IDs without explanations do not qualify.
    justified = {
        match.group(1): match.group(2).strip()
        for match in re.finditer(
            r"(?im)^[ \t]*Justification:[ \t]*(TW-[a-f0-9]{12})[ \t]+(.+)$", ctx.body
        )
        if len(match.group(2).strip()) >= 12
    }
    missing = [finding for finding in weakening if finding.id not in justified]
    if missing:
        result.decision = Decision.BLOCK
        result.reasons.extend(
            f"Unjustified test weakening {finding.id}: {finding.kind} in {finding.file}"
            for finding in missing
        )
    result.notes.extend(
        f"Justified {finding.id}: {justified[finding.id]}"
        for finding in weakening
        if finding.id in justified
    )
    executable = executable_changed(ctx.files)
    if declared == ChangeType.NEW and not relevant_tests(ctx.files, require_added=True):
        result.decision = Decision.BLOCK
        result.reasons.append(
            "New functionality requires added test behavior mapped to every changed source module."
        )
    elif declared == ChangeType.MODIFICATION and executable and not relevant_tests(ctx.files):
        result.decision = Decision.BLOCK
        result.reasons.append(
            "Modified behavior requires changed relevant tests mapped to every changed source module."
        )
    return result


def coverage_gate(
    ctx: PRContext, coverage: CoverageResult, required: bool = False, min_percent: float = 80
) -> GateResult:
    if not executable_changed(ctx.files):
        return GateResult(
            gate="coverage", notes=["No changed executable code; diff coverage not applicable."]
        )
    percent = compute_diff_coverage(ctx, coverage)
    if percent is None:
        mapped = relevant_tests(ctx.files)
        if required:
            return GateResult(
                gate="coverage",
                decision=Decision.BLOCK,
                reasons=[
                    "Policy requires complete diff coverage, but tooling/report is unavailable."
                ],
            )
        if not mapped:
            return GateResult(
                gate="coverage",
                decision=Decision.HUMAN,
                reasons=[
                    "Coverage unavailable and changed tests do not map to every changed source module."
                ],
                notes=[
                    "Advisory fallback: " + (coverage.note or "coverage unavailable/incomplete")
                ],
            )
        return GateResult(
            gate="coverage",
            notes=[
                "Advisory fallback: changed tests map to source modules; coverage unavailable/incomplete."
            ],
        )
    if percent < min_percent and required:
        return GateResult(
            gate="coverage",
            decision=Decision.BLOCK,
            reasons=[f"Diff coverage {percent:.1f}% is below required {min_percent:.1f}%."],
        )
    return GateResult(
        gate="coverage",
        notes=[
            f"Diff coverage: {percent:.1f}% (" + ("required" if required else "advisory") + ")."
        ],
    )


def findings_gate(findings: list[Finding]) -> GateResult:
    # A low-confidence critical is still unsafe to approve automatically.
    blocking = [f for f in findings if f.severity in {"critical", "high"} and f.confidence >= 0.8]
    human = [f for f in findings if f.severity in {"critical", "high", "medium"}]
    if blocking:
        return GateResult(
            gate="subagents",
            decision=Decision.BLOCK,
            reasons=[
                f"{f.severity} ({f.confidence:.2f}): {f.file}:{f.line}: {f.evidence}"
                for f in blocking
            ],
        )
    if human:
        return GateResult(
            gate="subagents",
            decision=Decision.HUMAN,
            reasons=[
                f"{f.severity} ({f.confidence:.2f}): {f.file}:{f.line}: {f.evidence}" for f in human
            ],
        )
    return GateResult(
        gate="subagents", notes=[f"low: {f.file}:{f.line}: {f.evidence}" for f in findings]
    )


def aggregate(gates: list[GateResult]) -> Decision:
    if any(gate.decision == Decision.BLOCK for gate in gates):
        return Decision.BLOCK
    if any(gate.decision == Decision.HUMAN for gate in gates):
        return Decision.HUMAN
    return Decision.PASS
