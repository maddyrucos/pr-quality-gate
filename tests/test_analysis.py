import difflib

import pytest

from pr_review.analysis import (
    _changes,
    analyze_test_diff,
    classify_change,
    compute_diff_coverage,
    discover_test_plan,
    executable_changed,
    formatting_or_comments_only,
    ignored_reason,
    language,
    parse_template,
    relevant_tests,
    unsupported_files,
)
from pr_review.models import ChangedFile, CoverageResult, Decision, PRContext


def context(files=None, **kwargs):
    values = dict(
        repository="org/repo",
        pr_number=1,
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base_sha="a" * 40,
        title="Change",
        body="Description: Add feature\nSpec: Expose a new utility.\nChange Type: new_functionality",
        files=files or [],
    )
    values.update(kwargs)
    return PRContext(**values)


def changed(path, before="", after="", status="modified", **kwargs):
    return ChangedFile(path=path, before=before, after=after, status=status, **kwargs)


def test_template_explicit_sections_and_linked_spec():
    parsed = parse_template(
        "## Description\nA safe update.\n## Change Type\n- [ ] docs_only\n- [x] refactor_only",
        "## Specification\nPreserve behavior.",
    )
    assert parsed == {
        "description": "A safe update.",
        "spec": "Preserve behavior.",
        "change_type": "refactor_only",
    }
    assert not parse_template("An unstructured PR body", "An unstructured issue")["spec"]
    assert not parse_template("Description: TODO\nSpec: <!-- write a spec -->")["description"]
    assert parse_template("Specification: Do exactly this.")["spec"] == "Do exactly this."


def test_multiple_checked_types_are_unclear():
    assert (
        parse_template("Change Type:\n- [x] docs_only\n- [x] refactor_only")["change_type"]
        == "unclear"
    )


@pytest.mark.parametrize(
    "path,old,new,kind",
    [
        ("tests/test_a.py", "def test_x():\n    assert x == 1\n", "", "deleted_test"),
        ("tests/test_a.py", "assert x == 1\n", "assert x\n", "removed_assertion"),
        (
            "tests/test_a.py",
            "",
            "@pytest.mark.skip(reason='no')\ndef test_x(): pass",
            "skipped_or_focused_test",
        ),
        (
            "tests/test_a.py",
            "",
            "@pytest.mark.xfail\ndef test_x(): pass",
            "skipped_or_focused_test",
        ),
        (
            "tests/test_a.py",
            "",
            "@unittest.skip('later')\ndef test_x(): pass",
            "skipped_or_focused_test",
        ),
        ("a.test.ts", "", "test.only('x', () => {});", "skipped_or_focused_test"),
        ("a.test.ts", "", "describe.skip('x', () => {});", "skipped_or_focused_test"),
        (
            "a_test.go",
            "",
            'func TestX(t *testing.T) { t.Skip("later") }',
            "skipped_or_focused_test",
        ),
        ("tests/test_a.py", "self.assertEqual(x, 1)", "self.assertTrue(x)", "weakened_assertion"),
        ("a.test.ts", "expect(x).toBe(1)", "expect(x).toBeTruthy()", "weakened_assertion"),
        ("a.test.ts", "expect(fn).toThrow()", "fn()", "removed_error_path_check"),
        (
            "tests/test_a.py",
            "mock.assert_called_with(1)",
            "mock.assert_called_with(ANY)",
            "broadened_mock",
        ),
        ("a_test.go", "mock.On(1)", "mock.On(mock.Anything)", "broadened_mock"),
        (
            "tests/test_a.py",
            "mock = patch('thing', autospec=True)",
            "mock = patch('thing')",
            "broadened_mock",
        ),
        (
            "tests/test_a.py",
            "with pytest.raises(ValueError):\n    fn()",
            "fn()",
            "removed_error_path_check",
        ),
        ("tests/conftest.py", "limit = 1", "limit = 100", "changed_fixture_expectations"),
    ],
)
def test_weakening_patterns(path, old, new, kind):
    findings = analyze_test_diff([changed(path, old, new)])
    assert kind in {item.kind for item in findings}
    assert all(item.id.startswith("TW-") for item in findings)



def test_header_like_hunk_lines_advance_both_counters():
    # These are valid unified diff records, including source beginning with --/++.
    path = "feature.test.ts"
    before = "function test_case() {\n-- iterator;\nassert.equal(value, 1);\n}\n"
    after = "function test_case() {\n++ iterator;\ntest.skip('case');\n}\n"
    patch = "".join(difflib.unified_diff(
        before.splitlines(keepends=True), after.splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}",
    ))
    assert "--- iterator;" in patch and "+++ iterator;" in patch
    file = changed(path, before, after, patch=patch)
    removed, added = _changes(file)
    assert removed == [(2, "-- iterator;"), (3, "assert.equal(value, 1);")]
    assert added == [(2, "++ iterator;"), (3, "test.skip('case');")]
    findings = {finding.kind: finding for finding in analyze_test_diff([file])}
    assert findings["removed_assertion"].line == 3
    assert findings["skipped_or_focused_test"].line == 3
    assert _changes(changed(path, before, after)) == (removed, added)

def test_deleted_ignored_test_is_still_inspected():
    file = changed(
        "vendor/tests/test_auth.py", "def test_auth():\n    assert auth()", status="removed"
    )
    assert ignored_reason(file) == "generated/vendor"
    assert "deleted_test_file" in {f.kind for f in analyze_test_diff([file])}


def test_test_moved_out_of_discovery_is_weakening():
    file = changed(
        "helpers/auth.py",
        "",
        "def assert_auth(): pass",
        status="renamed",
        previous_path="tests/test_auth.py",
    )
    assert analyze_test_diff([file])[0].kind == "renamed_test_out_of_discovery"


def test_weakening_ids_are_reproducible_and_evidence_bound():
    file = changed("tests/test_a.py", "assert x == 1", "assert x")
    assert analyze_test_diff([file]) == analyze_test_diff([file])
    other = changed("tests/test_a.py", "assert x == 2", "assert x")
    assert analyze_test_diff([file])[0].id != analyze_test_diff([other])[0].id


def test_additive_test_has_no_weakening():
    assert not analyze_test_diff(
        [changed("tests/test_a.py", "", "def test_x():\n    assert x == 1")]
    )


def test_paths_language_and_executable_policy():
    assert language("src/a.tsx") == "typescript"
    assert language("a.py") == "python"
    assert language("a.go") == "go"
    assert unsupported_files([changed("deploy.sh")]) == ["deploy.sh"]
    assert ignored_reason(changed("package-lock.json")) == "lockfile"
    assert not executable_changed([changed("README.md", "old", "new")])
    assert executable_changed([changed("script.py", "x = 1", "x = 2")])


def test_python_trivia_proof_does_not_ignore_indentation_or_strings():
    assert formatting_or_comments_only(changed("a.py", "x = 1\n", "# comment\nx = 1\n"))
    assert not formatting_or_comments_only(
        changed("a.py", "if x:\n    y()\nz()", "if x:\n    y()\n    z()")
    )
    assert not formatting_or_comments_only(changed("a.py", "x = 'hello'", "x = 'bye'"))
    assert not formatting_or_comments_only(changed("a.ts", "let x=1", "let x = 1"))


def test_mapping_requires_real_test_edit_and_each_changed_module():
    source = changed("src/widget.py", "", "def widget(): return 1", status="added")
    irrelevant = changed("tests/test_other.py", "", "def test_other():\n    assert True")
    comments = changed("tests/test_widget.py", "", "# widget works")
    empty_test = changed("tests/test_widget.py", "", "def test_widget(): pass")
    relevant = changed("tests/test_widget.py", "", "def test_widget():\n    assert widget() == 1")
    assert not relevant_tests([source, irrelevant], require_added=True)
    assert not relevant_tests([source, comments], require_added=True)
    assert not relevant_tests([source, empty_test], require_added=True)
    assert relevant_tests([source, relevant], require_added=True)
    assert not relevant_tests(
        [source, relevant, changed("src/other.py", "", "def other(): return 1")]
    )


def test_classification_crosschecks_new_type_and_unsafe_docs_label():
    ctx = context([changed("a.py", "x = 1", "x = 2")])
    assert classify_change(ctx).decision == Decision.HUMAN
    ctx.body = ctx.body.replace("new_functionality", "docs_only")
    assert classify_change(ctx).decision == Decision.HUMAN
    ctx.files = [changed("README.md", "old", "new")]
    assert classify_change(ctx).decision == Decision.PASS


def test_test_script_tampering_requires_human_review():
    ctx = context(
        [changed("package.json", '{"scripts":{"test":"vitest"}}', '{"scripts":{"test":"exit 0"}}')]
    )
    assert classify_change(ctx).decision == Decision.HUMAN


def test_replacing_existing_signature_is_modification_not_a_new_symbol():
    ctx = context([changed("a.py", "def f(x): return x", "def f(x, y): return x + y")])
    assert classify_change(ctx).decision == Decision.HUMAN


@pytest.mark.parametrize(
    "configs,full",
    [
        (
            {"pyproject.toml": "[tool.pytest.ini_options]\ntestpaths=['tests']"},
            ["python", "-m", "pytest", "-q"],
        ),
        ({"pytest.ini": "[pytest]"}, ["python", "-m", "pytest", "-q"]),
        ({"package.json": '{"scripts":{"test":"vitest"}}'}, ["npm", "test", "--", "--run"]),
        ({"package.json": '{"scripts":{"test":"jest"}}'}, ["npm", "test"]),
        ({"go.mod": "module org/repo"}, ["go", "test", "./..."]),
        ({"Makefile": "test:\n\tpytest"}, ["make", "test"]),
    ],
)
def test_discovery_only_builds_command_data(configs, full):
    ctx = context([changed("tests/test_a.py", "", "assert True")], config_files=configs)
    plan = discover_test_plan(ctx)
    assert plan.infrastructure
    assert plan.full == [full]


def test_discovery_malformed_config_and_no_test_script():
    assert not discover_test_plan(
        context(
            config_files={"package.json": '{"scripts":{"test":"echo no test specified; exit 1"}}'}
        )
    ).infrastructure
    assert discover_test_plan(context(config_files={"package.json": "broken"})).uncertain
    assert not discover_test_plan(context()).infrastructure


def test_test_imports_reveal_infrastructure_without_project_configuration():
    ctx = context(
        [changed("tests/test_a.py", "", "import unittest\nclass TestA(unittest.TestCase): pass")]
    )
    assert discover_test_plan(ctx).full == [["python", "-m", "unittest", "discover", "-s", "tests"]]


def test_coverage_only_changed_executable_lines_and_missing_module():
    ctx = context([changed("a.py", "", "x = 1\ny = 2", added_lines=[1, 2])])
    coverage = CoverageResult(
        available=True, executable_lines={"a.py": [1, 2, 10]}, covered_lines={"a.py": [1, 10]}
    )
    assert compute_diff_coverage(ctx, coverage) == 50
    assert compute_diff_coverage(ctx, CoverageResult(available=True)) is None
    assert compute_diff_coverage(ctx, CoverageResult(available=False)) is None


def test_self_declared_generated_marker_cannot_hide_source():
    file = changed("service.py", "", "# @generated\ndef unsafe():\n    return True\n")
    assert ignored_reason(file) is None


@pytest.mark.parametrize(
    "path,old,new",
    [
        ("jest.config.json", '{"testMatch": ["**/*.test.ts"]}', '{"testMatch": []}'),
        ("tsconfig.json", '{"exclude": []}', '{"exclude": ["src"]}'),
        (
            "package.json",
            '{"jest": {"testPathIgnorePatterns": []}}',
            '{"jest": {"testPathIgnorePatterns": ["."]}}',
        ),
    ],
)
def test_test_runner_configuration_cannot_silently_suppress_checks(path, old, new):
    ctx = context([changed(path, old, new)])
    assert classify_change(ctx).decision == Decision.HUMAN


def test_go_build_constraint_on_test_is_reported_as_weakening():
    file = changed("widget_test.go", "package widget\n", "//go:build never\npackage widget\n")
    assert any(item.kind == "skipped_or_focused_test" for item in analyze_test_diff([file]))
