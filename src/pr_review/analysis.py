"""Conservative static inspection. This module never imports repository code."""

import ast
import difflib
import hashlib
import io
import json
import re
import tokenize
import tomllib
from pathlib import PurePosixPath

from .models import (
    ChangedFile,
    ChangeType,
    CoverageResult,
    Decision,
    GateResult,
    PRContext,
    TestPlan,
    Weakening,
)


def _section(body: str, names: str) -> str:
    pattern = rf"(?im)^[ \t]*(?:#{{1,6}}[ \t]*)?(?:{names})[ \t]*(?::[ \t]*(.*)|$)"
    match = re.search(pattern, body)
    if not match:
        return ""
    rest = body[match.end() :]
    end = re.search(
        r"(?im)^\s*(?:#{1,6}\s+|(?:Description|Spec|Specification|Change[ _-]Type|"
        r"Justification|Related Issue)\s*:)",
        rest,
    )
    value = ((match.group(1) or "") + "\n" + rest[: end.start() if end else len(rest)]).strip()
    value = re.sub(r"<!--.*?-->", "", value, flags=re.S).strip()
    return "" if value.lower() in {"", "todo", "tbd", "n/a", "none", "..."} else value


def parse_template(body: str, linked_spec: str = "") -> dict[str, str]:
    """Require explicit sections, including an explicit Spec section in a linked issue."""
    declared = _section(body, r"Change[ _-]Type")
    checked = re.findall(r"(?im)^\s*[-*]\s*\[[xX]\]\s*`?([a-z_]+)`?", declared)
    if checked:
        change_type = checked[0] if len(checked) == 1 else "unclear"
    else:
        change_type = declared.strip("` \n").splitlines()[0] if declared else ""
    return {
        "description": _section(body, "Description"),
        "spec": _section(body, "Spec|Specification") or _section(linked_spec, "Spec|Specification"),
        "change_type": change_type,
    }


def language(path: str) -> str | None:
    return {
        ".py": "python",
        ".pyi": "python",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".go": "go",
    }.get(PurePosixPath(path).suffix.lower())


def is_test(path: str) -> bool:
    p = PurePosixPath(path)
    return bool(
        set(p.parts) & {"tests", "test", "__tests__", "fixtures", "__fixtures__"}
        or p.name.startswith("test_")
        or p.name == "conftest.py"
        or re.search(r"(?:_test\.py|_test\.go|\.(?:test|spec)\.[jt]sx?)$", p.name)
    )


def ignored_reason(file: ChangedFile) -> str | None:
    """Ignoring subjective review never exempts syntax, tests, or weakening checks."""
    p = PurePosixPath(file.path)
    if file.binary:
        return "binary"
    if p.name in {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "go.sum",
        "Cargo.lock",
    }:
        return "lockfile"
    if set(p.parts) & {"vendor", "node_modules", "dist", "build", "generated", "__generated__"}:
        return "generated/vendor"
    return None


def _noncode(path: str) -> bool:
    p = PurePosixPath(path)
    return p.suffix.lower() in {
        ".md",
        ".rst",
        ".txt",
        ".adoc",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".pdf",
        ".toml",
        ".json",
        ".yaml",
        ".yml",
        ".ini",
        ".cfg",
        ".lock",
    } or p.name in {"LICENSE", "NOTICE", ".gitignore", ".editorconfig", "go.mod", "go.sum"}


def _active_config(file: ChangedFile) -> bool:
    if file.path.startswith(".github/workflows/"):
        return True
    if PurePosixPath(file.path).name == "package.json":
        try:
            old = json.loads(file.before or "{}")
            new = json.loads(file.after or "{}")
            runner_fields = {"scripts", "jest", "vitest", "mocha", "ava", "nyc", "c8"}
            return any(old.get(field) != new.get(field) for field in runner_fields)
        except (ValueError, AttributeError):
            return True
    name = PurePosixPath(file.path).name
    return bool(
        re.fullmatch(
            r"(?:jest|vitest|vite|mocha|nyc|ava|c8)\.config\..+|"
            r"\.(?:mocha|nyc)rc(?:\..+)?|tsconfig(?:\.[^.]+)?\.json",
            name,
        )
    )


def formatting_or_comments_only(file: ChangedFile) -> bool:
    """Prove Python trivia-only edits using tokens; other languages fail conservatively."""
    if file.status != "modified" or language(file.path) != "python":
        return False
    try:

        def tokens(source: str) -> list[tuple[int, str]]:
            ignored = {tokenize.COMMENT, tokenize.NL, tokenize.ENCODING, tokenize.ENDMARKER}
            return [
                (t.type, t.string)
                for t in tokenize.generate_tokens(io.StringIO(source).readline)
                if t.type not in ignored
            ]

        # Compare ASTs as well: token comparison alone must not erase indentation semantics.
        return ast.dump(ast.parse(file.before)) == ast.dump(ast.parse(file.after)) and tokens(
            file.before
        ) == tokens(file.after)
    except (SyntaxError, tokenize.TokenError, IndentationError):
        return False


def executable_changed(files: list[ChangedFile]) -> bool:
    return any(
        _active_config(f) or (not _noncode(f.path) and not formatting_or_comments_only(f))
        for f in files
    )


def unsupported_files(files: list[ChangedFile]) -> list[str]:
    return [
        f.path
        for f in files
        if not language(f.path)
        and not _noncode(f.path)
        and ignored_reason(f) not in {"binary", "lockfile"}
    ]


def _changes(file: ChangedFile) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    removed: list[tuple[int, str]] = []
    added: list[tuple[int, str]] = []
    patch = file.patch or "\n".join(
        difflib.unified_diff(file.before.splitlines(), file.after.splitlines(), lineterm="")
    )
    old_line = new_line = 0
    in_hunk = False
    for line in patch.splitlines():
        hunk = re.match(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        if hunk:
            old_line, new_line = map(int, hunk.groups())
            in_hunk = True
        # Patch is a single-file unified diff from pinned texts. Before its
        # first hunk the ---/+++ file headers are metadata; within a hunk the
        # same prefixes are valid changed content and must advance counters.
        elif not in_hunk or line.startswith("\\"):
            continue
        elif line.startswith("-"):
            removed.append((max(old_line, 1), line[1:]))
            old_line += 1
        elif line.startswith("+"):
            added.append((max(new_line, 1), line[1:]))
            new_line += 1
        elif line.startswith(" "):
            old_line += 1
            new_line += 1
    return removed, added


_TEST = re.compile(
    r"\b(?:async\s+)?def\s+test_\w+|\bfunc\s+(?:Test|Fuzz|Example)\w+|\b(?:it|test)\s*\("
)
_ASSERT = re.compile(
    r"\bassert\b|\bassert\w*\s*\(|\bexpect\s*\(|\b(?:require|assert)\.\w+\s*\(|\bt\.(?:Errorf?|Fatalf?)\s*\("
)
_SKIP = re.compile(
    r"(?:@(?:pytest\.mark\.)?(?:skip|skipif|xfail)|\b(?:skipTest|SkipTest)\b|\b(?:test|it|describe)\.(?:skip|only|todo)\b|\bt\.Skip(?:f|Now)?\s*\(|@Ignore\b|\b(?:pytest\.skip|pytest\.xfail|unittest\.skip\w*)\b)"
)
_WEAK = re.compile(
    r"\bassertTrue\s*\(|\.toBeTruthy\s*\(|\.toBeDefined\s*\(|\b(?:assert|require)\.True\s*\("
)
_ERROR = re.compile(
    r"\b(?:raises|assertRaises|assertRaisesRegex|assertThrows|toThrow\w*|ErrorContains|ErrorIs)\b|\berr\s*!=\s*nil"
)
_BROAD = re.compile(
    r"\b(?:ANY|Any|Anything|anyString|anyInt)\b|expect\.any(?:thing)?\s*\(|mock\.(?:ANY|Anything)|AnyTimes\s*\(|\.mockReturnValue\s*\(|return_value\s*=|\.Return\s*\("
)


def analyze_test_diff(files: list[ChangedFile]) -> list[Weakening]:
    """Emit conservative evidence, not an unsound claim that all weakening is detectable.

    IDs bind justifications to the exact file, category and evidence. Cosmetic test
    moves can need justification; no executable code is evaluated by this analyzer.
    """
    findings: list[Weakening] = []
    seen: set[str] = set()
    for file in files:
        # Go inline tests and renamed-away tests remain in scope; ignored paths do too.
        if not (
            is_test(file.path)
            or is_test(file.previous_path or "")
            or _TEST.search(file.before)
            or _TEST.search(file.after)
        ):
            continue
        removed, added = _changes(file)
        old_text, new_text = "\n".join(t for _, t in removed), "\n".join(t for _, t in added)

        def emit(kind: str, line: int, evidence: str, path: str = file.path) -> None:
            digest = hashlib.sha256(f"{path}\0{kind}\0{evidence}".encode()).hexdigest()[:12]
            finding_id = f"TW-{digest}"
            if finding_id not in seen:
                findings.append(
                    Weakening(
                        id=finding_id, file=path, line=line, kind=kind, evidence=evidence[:2000]
                    )
                )
                seen.add(finding_id)

        if file.status == "removed":
            emit("deleted_test_file", 1, "Deleted test file: " + file.path)
        elif file.previous_path and is_test(file.previous_path) and not is_test(file.path):
            emit("renamed_test_out_of_discovery", 1, f"{file.previous_path} -> {file.path}")
        for line, text in removed:
            if _TEST.search(text) and text.strip() not in {t.strip() for _, t in added}:
                emit("deleted_test", line, text.strip())
            if _ASSERT.search(text) and text.strip() not in {t.strip() for _, t in added}:
                emit("removed_assertion", line, text.strip())
            if _ERROR.search(text) and text.strip() not in {t.strip() for _, t in added}:
                emit("removed_error_path_check", line, text.strip())
        for line, text in added:
            if _SKIP.search(text) or re.search(r"^\s*//(?:go:build|\s*\+build)\b", text):
                emit("skipped_or_focused_test", line, text.strip())
            if _WEAK.search(text) and _ASSERT.search(old_text):
                emit("weakened_assertion", line, text.strip())
            if _BROAD.search(text) and removed:
                emit("broadened_mock", line, text.strip())
        for line, text in removed:
            if re.search(r"\b(?:autospec|spec_set|strict)\s*=\s*True|\.(?:Once|Times)\s*\(", text):
                if text.strip() not in {t.strip() for _, t in added}:
                    emit("broadened_mock", line, "Removed mock constraint: " + text.strip())
        if removed and (
            "fixture" in file.path.lower()
            or "conftest" in file.path
            or re.search(
                r"@pytest\.fixture|\b(?:beforeEach|beforeAll|setUp)\b", file.before + file.after
            )
        ):
            emit(
                "changed_fixture_expectations",
                removed[0][0],
                "Fixture edits require explicit review: "
                + old_text[:700]
                + " -> "
                + new_text[:700],
            )
    return findings


def _added_test_behavior(file: ChangedFile) -> bool:
    _, added = _changes(file)
    # Merely adding an empty test function or touching a comment is not test evidence.
    return any(_ASSERT.search(line) or _ERROR.search(line) for _, line in added)


def relevant_tests(files: list[ChangedFile], require_added: bool = False) -> bool:
    """Require a test edit with an assertion/test and mapping to every changed module."""
    sources = [
        f
        for f in files
        if language(f.path)
        and not is_test(f.path)
        and not formatting_or_comments_only(f)
        and not ignored_reason(f)
    ]
    tests = [
        f for f in files if is_test(f.path) and f.status != "removed" and _added_test_behavior(f)
    ]
    if not sources:
        return bool(tests) if require_added else True
    if not tests:
        return False
    for source in sources:
        stem = PurePosixPath(source.path).stem
        module = source.path.removesuffix(PurePosixPath(source.path).suffix).replace("/", ".")
        mapped = False
        for test in tests:
            test_name = PurePosixPath(test.path).name
            if (
                language(source.path) == "go"
                and PurePosixPath(source.path).parent == PurePosixPath(test.path).parent
            ):
                mapped = True
            if re.search(rf"(?:^|[_.-]){re.escape(stem)}(?:[_.-]|$)", test_name):
                mapped = True
            # Only imports/module declarations count, not comments merely mentioning a module.
            if re.search(
                rf"(?m)^\s*(?:from|import|const|let|var).*\b{re.escape(stem)}\b", test.after
            ):
                mapped = True
            if f'"{module}"' in test.after or f"'{module}'" in test.after:
                mapped = True
        if not mapped:
            return False
    return True


def classify_change(ctx: PRContext) -> GateResult:
    declared = parse_template(ctx.body, ctx.linked_spec)["change_type"]
    bad = unsupported_files(ctx.files)
    if bad:
        return GateResult(
            gate="classification",
            decision=Decision.HUMAN,
            reasons=["Unsupported executable file(s): " + ", ".join(bad)],
        )
    test_config_edits = [
        f.path
        for f in ctx.files
        if _active_config(f)
        or PurePosixPath(f.path).name in {"pytest.ini", "tox.ini", "setup.cfg", ".coveragerc"}
        or (PurePosixPath(f.path).name == "pyproject.toml" and "pytest" in f.before + f.after)
    ]
    if test_config_edits:
        return GateResult(
            gate="classification",
            decision=Decision.HUMAN,
            reasons=[
                "Executable/test configuration changed; test suppression requires human inspection: "
                + ", ".join(test_config_edits)
            ],
        )
    if declared in {
        ChangeType.DOCS,
        ChangeType.CONFIG,
        ChangeType.FORMATTING,
    } and executable_changed(ctx.files):
        return GateResult(
            gate="classification",
            decision=Decision.HUMAN,
            reasons=["Declared non-executable change includes executable edits."],
        )
    sources = [
        f for f in ctx.files if language(f.path) and not is_test(f.path) and not ignored_reason(f)
    ]
    new_symbols = False
    for file in sources:
        symbol = r"\b(?:def|class|func|function|interface|type|const|let)\s+([A-Za-z_$][\w$]*)"
        if file.status == "added" or set(re.findall(symbol, file.after)) - set(
            re.findall(symbol, file.before)
        ):
            new_symbols = True
    if declared == ChangeType.NEW and sources and not new_symbols:
        return GateResult(
            gate="classification",
            decision=Decision.HUMAN,
            reasons=["New functionality declaration conflicts with modification-only heuristics."],
        )
    return GateResult(gate="classification")


def discover_test_plan(ctx: PRContext) -> TestPlan:
    """Discover static commands; their evaluation is exclusively the sandbox's job."""
    full: list[list[str]] = []
    subset: list[list[str]] = []
    evidence: list[str] = []
    uncertain = False
    configs = ctx.config_files
    python_tests = [
        f.path
        for f in ctx.files
        if is_test(f.path) and language(f.path) == "python" and f.status != "removed"
    ]
    pyproject = configs.get("pyproject.toml", "")
    if pyproject:
        try:
            parsed = tomllib.loads(pyproject)
        except tomllib.TOMLDecodeError:
            parsed = {}
            uncertain = True
        if (
            "pytest" in pyproject
            or "pytest.ini" in configs
            or "[tool:pytest]" in configs.get("setup.cfg", "")
        ):
            full.append(["python", "-m", "pytest", "-q"])
            if python_tests:
                subset.append(["python", "-m", "pytest", "-q", "--", *python_tests])
            evidence.append("Python pytest configuration")
        elif parsed and any("unittest" in f.after for f in ctx.files if is_test(f.path)):
            full.append(["python", "-m", "unittest", "discover", "-s", "tests"])
            evidence.append("Python unittest imports")
    elif "pytest.ini" in configs or "[tool:pytest]" in configs.get("setup.cfg", ""):
        full.append(["python", "-m", "pytest", "-q"])
        if python_tests:
            subset.append(["python", "-m", "pytest", "-q", "--", *python_tests])
        evidence.append("pytest configuration")
    if not full:
        test_sources = "\n".join(
            f.before + "\n" + f.after
            for f in ctx.files
            if is_test(f.path) and language(f.path) == "python"
        )
        if re.search(r"(?m)^\s*(?:from pytest\b|import pytest\b)", test_sources):
            full.append(["python", "-m", "pytest", "-q"])
            if python_tests:
                subset.append(["python", "-m", "pytest", "-q", "--", *python_tests])
            evidence.append("Changed tests import pytest")
        elif re.search(r"(?m)^\s*(?:from unittest\b|import unittest\b)", test_sources):
            full.append(["python", "-m", "unittest", "discover", "-s", "tests"])
            evidence.append("Changed tests import unittest")
    if "package.json" in configs:
        try:
            package = json.loads(configs["package.json"])
            script = package.get("scripts", {}).get("test", "")
            if isinstance(script, str) and script and "no test specified" not in script:
                full.append(
                    ["npm", "test", "--", "--run"] if "vitest" in script else ["npm", "test"]
                )
                ts_tests = [
                    f.path
                    for f in ctx.files
                    if is_test(f.path)
                    and language(f.path) == "typescript"
                    and f.status != "removed"
                ]
                if ts_tests and ("jest" in script or "vitest" in script):
                    subset.append([*full[-1], *([] if "vitest" in script else ["--"]), *ts_tests])
                evidence.append("package.json scripts.test")
        except (ValueError, AttributeError):
            uncertain = True
    if "go.mod" in configs:
        full.append(["go", "test", "./..."])
        packages = sorted(
            {
                "./" + str(PurePosixPath(f.path).parent)
                for f in ctx.files
                if language(f.path) == "go" and f.status != "removed"
            }
        )
        if packages:
            subset.append(["go", "test", *packages])
        evidence.append("go.mod")
    if not full and re.search(r"(?m)^test\s*:", configs.get("Makefile", "")):
        full.append(["make", "test"])
        evidence.append("Makefile test target")
    if not full:
        ci = "\n".join(
            value for path, value in configs.items() if path.startswith(".github/workflows/")
        )
        if re.search(r"\brun:\s*(?:python\s+-m\s+)?pytest(?:\s|$)", ci):
            full.append(["python", "-m", "pytest", "-q"])
            evidence.append("CI pytest invocation (flags require policy review)")
            uncertain = True
    return TestPlan(
        infrastructure=bool(full),
        full=full,
        subset=subset,
        source="; ".join(evidence),
        uncertain=uncertain,
    )


def compute_diff_coverage(ctx: PRContext, coverage: CoverageResult) -> float | None:
    if not coverage.available:
        return None
    executable: set[tuple[str, int]] = set()
    covered: set[tuple[str, int]] = set()
    for file in ctx.files:
        if not language(file.path) or is_test(file.path) or file.status == "removed":
            continue
        changed = set(file.added_lines or [line for line, _ in _changes(file)[1]])
        if changed and file.path not in coverage.executable_lines:
            return None  # Partial reports must not turn omitted modules into 100%.
        lines = changed & set(coverage.executable_lines.get(file.path, []))
        executable.update((file.path, line) for line in lines)
        covered.update(
            (file.path, line) for line in lines & set(coverage.covered_lines.get(file.path, []))
        )
    return 100 * len(covered) / len(executable) if executable else 100.0
