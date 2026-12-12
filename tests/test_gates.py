import pytest

from pr_review.analysis import analyze_test_diff
from pr_review.gates import (
    aggregate,
    classification_gate,
    context_gate,
    coverage_gate,
    findings_gate,
    intent_gate,
    syntax_gate,
)
from pr_review.gates import (
    tests_gate as evaluate_tests,
)
from pr_review.models import (
    ChangedFile,
    CheckResult,
    CoverageResult,
    Decision,
    Finding,
    GateResult,
    IntentResult,
    PRContext,
)
from pr_review.models import (
    TestPlan as Plan,
)


def context(kind="modification_of_existing_behavior", files=None, body=None):
    return PRContext(
        repository="org/repo",
        pr_number=1,
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base_sha="a" * 40,
        title="Improve utility",
        body=body
        if body is not None
        else f"Description: Improve utility\nSpec: Preserve authorization and validate inputs.\nChange Type: {kind}",
        files=files or [],
    )


def source():
    return ChangedFile(
        path="a.py",
        status="modified",
        before="def f(): return 1\n",
        after="def f(): return 2\n",
        added_lines=[1],
    )


def test_file():
    return ChangedFile(
        path="tests/test_a.py",
        status="added",
        after="from a import f\ndef test_f():\n    assert f() == 2\n",
    )


test_file.__test__ = False


@pytest.mark.parametrize(
    "body,expected",
    [
        ("Spec: A clear specification\nChange Type: docs_only", Decision.BLOCK),
        ("Description: A clear description\nChange Type: docs_only", Decision.BLOCK),
        ("Description: A clear description\nSpec: A clear specification", Decision.HUMAN),
        (
            "Description: A clear description\nSpec: A clear specification\nChange Type: unclear",
            Decision.HUMAN,
        ),
    ],
)
def test_missing_context_fields(body, expected):
    assert context_gate(context(body=body)).decision == expected


def test_linked_issue_requires_explicit_spec_and_incomplete_context_blocks():
    ctx = context(body="Description: Improve utility\nChange Type: refactor_only")
    ctx.linked_spec = "Specification: Preserve observable behavior."
    assert context_gate(ctx).decision == Decision.PASS
    ctx.complete = False
    assert context_gate(ctx).decision == Decision.BLOCK


def test_binary_source_cannot_bypass_syntax_by_being_ignored():
    ctx = context(
        files=[ChangedFile(path="a.py", status="modified", binary=True, ignored_reason="binary")]
    )
    assert context_gate(ctx).decision == Decision.BLOCK


def test_contradictory_intent_blocks():
    result = IntentResult(
        appropriate=False, reason="Removing JWT authorization exposes protected endpoints."
    )
    assert intent_gate(result).decision == Decision.BLOCK
    assert (
        intent_gate(
            IntentResult(appropriate=True, uncertain=True, reason="Product intent is unclear.")
        ).decision
        == Decision.HUMAN
    )


def test_syntax_error_blocks():
    assert (
        syntax_gate(CheckResult(ok=False, output="a.py: invalid syntax")).decision == Decision.BLOCK
    )


def test_failure_and_incomplete_test_execution_block():
    plan = Plan(infrastructure=True, subset=[["pytest", "tests/test_a.py"]], full=[["pytest"]])
    assert (
        evaluate_tests(context(), plan, [CheckResult(ok=False, output="assertion failed")]).decision
        == Decision.BLOCK
    )
    assert evaluate_tests(context(), plan, [CheckResult(ok=True)]).decision == Decision.BLOCK
    assert (
        evaluate_tests(context(), plan, [CheckResult(ok=True), CheckResult(ok=True)]).decision
        == Decision.PASS
    )


@pytest.mark.parametrize("kind", ["docs_only", "config_only", "formatting_only"])
def test_no_tests_exemption_requires_no_executable_changes(kind):
    ctx = context(kind, [ChangedFile(path="README.md", status="modified", before="a", after="b")])
    assert evaluate_tests(ctx, Plan(infrastructure=False), []).decision == Decision.PASS
    ctx.files = [source()]
    assert evaluate_tests(ctx, Plan(infrastructure=False), []).decision == Decision.BLOCK


def test_no_tests_executable_and_refactor_block():
    assert (
        evaluate_tests(context(files=[source()]), Plan(infrastructure=False), []).decision
        == Decision.BLOCK
    )
    assert (
        evaluate_tests(
            context("refactor_only", [source()]), Plan(infrastructure=False), []
        ).decision
        == Decision.BLOCK
    )


def test_new_behavior_without_mapped_added_tests_blocks():
    ctx = context("new_functionality", [source()])
    ctx.files[0].status = "added"
    assert classification_gate(ctx, []).decision == Decision.BLOCK
    ctx.files.append(test_file())
    assert classification_gate(ctx, []).decision == Decision.PASS


def test_modified_behavior_requires_relevant_tests():
    ctx = context(files=[source()])
    assert classification_gate(ctx, []).decision == Decision.BLOCK
    ctx.files.append(test_file())
    assert classification_gate(ctx, []).decision == Decision.PASS


@pytest.mark.parametrize(
    "after", ["", "@pytest.mark.skip\ndef test_x(): pass", "def test_x():\n    assert x"]
)
def test_deleted_skipped_and_weakened_tests_block_without_justification(after):
    file = ChangedFile(
        path="tests/test_a.py",
        status="modified",
        before="def test_x():\n    assert x == 1",
        after=after,
    )
    ctx = context("refactor_only", [file])
    findings = analyze_test_diff(ctx.files)
    assert findings
    assert classification_gate(ctx, findings).decision == Decision.BLOCK
    ctx.body += "\nJustification: This is an intentional change to tests."
    assert classification_gate(ctx, findings).decision == Decision.BLOCK


def test_exact_justifications_allow_weakening_with_recorded_notes():
    file = ChangedFile(
        path="tests/test_a.py", status="modified", before="assert x == 1", after="assert x"
    )
    ctx = context("refactor_only", [file])
    findings = analyze_test_diff(ctx.files)
    ctx.body += "".join(
        f"\nJustification: {f.id} The removed contract is explicitly retired by this specification."
        for f in findings
    )
    result = classification_gate(ctx, findings)
    assert result.decision == Decision.PASS
    assert all(any(f.id in note for note in result.notes) for f in findings)


def test_coverage_fallback_advisory_with_mapping_and_required_policy():
    ctx = context(files=[source(), test_file()])
    unavailable = CoverageResult(available=False, note="Coverage tool not installed")
    result = coverage_gate(ctx, unavailable)
    assert result.decision == Decision.PASS
    assert "Advisory fallback" in result.notes[0]
    assert coverage_gate(ctx, unavailable, required=True).decision == Decision.BLOCK
    ctx.files = [source()]
    assert coverage_gate(ctx, unavailable).decision == Decision.HUMAN


def test_low_coverage_blocks_only_when_policy_requires_it():
    ctx = context(files=[source()])
    coverage = CoverageResult(
        available=True, executable_lines={"a.py": [1]}, covered_lines={"a.py": []}
    )
    assert coverage_gate(ctx, coverage, required=True).decision == Decision.BLOCK
    assert coverage_gate(ctx, coverage).decision == Decision.PASS


@pytest.mark.parametrize(
    "severity,confidence,expected",
    [
        ("critical", 0.9, Decision.BLOCK),
        ("high", 0.8, Decision.BLOCK),
        ("critical", 0.5, Decision.HUMAN),
        ("high", 0.7, Decision.HUMAN),
        ("medium", 0.9, Decision.HUMAN),
        ("low", 1, Decision.PASS),
    ],
)
def test_findings_policy(severity, confidence, expected):
    finding = Finding(
        file="a.py",
        line=1,
        severity=severity,
        confidence=confidence,
        evidence="Unsafe operation observed",
        recommendation="Validate authorization",
    )
    assert findings_gate([finding]).decision == expected


def test_clean_deterministic_gates_pass():
    ctx = context("new_functionality", [source(), test_file()])
    ctx.files[0].status = "added"
    gates = [
        context_gate(ctx),
        intent_gate(IntentResult(appropriate=True, reason="Matches requested behavior.")),
        syntax_gate(CheckResult(ok=True)),
        evaluate_tests(ctx, Plan(infrastructure=True, full=[["pytest"]]), [CheckResult(ok=True)]),
        classification_gate(ctx, analyze_test_diff(ctx.files)),
        coverage_gate(ctx, CoverageResult(available=False)),
    ]
    assert aggregate(gates) == Decision.PASS


def test_block_dominates_human_and_pass():
    assert (
        aggregate(
            [
                GateResult(gate="x", decision=Decision.HUMAN),
                GateResult(gate="y", decision=Decision.BLOCK),
            ]
        )
        == Decision.BLOCK
    )
