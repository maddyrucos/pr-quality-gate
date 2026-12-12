"""Run only test-owned trusted fixtures, never external PR code, on the local backend."""

import asyncio
import base64
import os
import sys

import pytest
from pydantic import ValidationError

from pr_review.execution_models import RepositorySnapshot, SnapshotFile, snapshot_digest
from pr_review.local_execution import TrustedLocalExecution, _executed_tests
from pr_review.models import ChangedFile, PRContext, run_key
from pr_review.sandbox import SandboxError


def context(**updates):
    values = {
        "repository": "org/repo",
        "pr_number": 7,
        "head_sha": "b" * 40,
        "base_sha": "a" * 40,
        "merge_base_sha": "a" * 40,
        "title": "Trusted fixture",
        "body": "Description: Test backend\nSpec: Keep behavior\nChange Type: refactor_only",
        "author": "trusted-maintainer",
        "head_repository": "org/repo",
        "files": [
            ChangedFile(path="widget.py", status="modified", before="VALUE=1", after="VALUE=2")
        ],
    }
    values.update(updates)
    return PRContext(**values)


def snapshot(contents=None, *, repository="org/repo", head="b" * 40):
    files = [
        SnapshotFile(path=path, content_base64=base64.b64encode(text.encode()).decode())
        for path, text in (contents or {"widget.py": "VALUE=2\n"}).items()
    ]
    return RepositorySnapshot(
        repository=repository, head_sha=head, files=files, digest=snapshot_digest(files)
    )


class Provider:
    def __init__(self, value):
        self.value = value
        self.calls = []

    async def export_snapshot(self, ctx):
        self.calls.append(ctx.head_sha)
        return self.value


def backend(tmp_path, contents=None, **settings):
    provider = Provider(snapshot(contents))
    runner = TrustedLocalExecution(
        provider,
        trusted_authors=["trusted-maintainer"],
        repositories=["org/repo"],
        workspace=tmp_path / "workspaces",
        python=sys.executable,
        **settings,
    )
    return runner, provider


def no_workspace_leaks(runner):
    assert not runner.workspace.exists() or not list(runner.workspace.iterdir())
    assert all(not processes for processes in runner.active.values())


@pytest.mark.parametrize(
    "updates",
    [
        {"author": None},
        {"author": "contributor"},
        {"head_repository": None},
        {"head_repository": "fork/repo"},
        {"repository": "not/allowlisted"},
    ],
)
async def test_trust_rejection_happens_before_export_or_spawn(tmp_path, monkeypatch, updates):
    runner, provider = backend(tmp_path)

    async def forbidden_spawn(*args, **kwargs):
        pytest.fail("Rejected repository code must never execute")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", forbidden_spawn)
    with pytest.raises(SandboxError, match="allowlisted"):
        await runner.check_syntax(context(**updates))
    with pytest.raises(SandboxError, match="allowlisted"):
        await runner.coverage(context(**updates))
    assert not provider.calls
    no_workspace_leaks(runner)


async def test_complete_snapshot_includes_unchanged_dependency_and_real_pytest_runs(tmp_path):
    runner, provider = backend(
        tmp_path,
        {
            "widget.py": "from unchanged import VALUE\ndef widget(): return VALUE\n",
            "unchanged.py": "VALUE=42\n",
            "tests/test_widget.py": "from widget import widget\ndef test_widget():\n    assert widget() == 42\n",
        },
    )
    assert (await runner.check_syntax(context())).ok
    result = await runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=True)
    assert result.ok, result.output
    assert "1 passed" in result.output
    assert result.runtime_seconds > 0
    assert provider.calls == ["b" * 40]
    no_workspace_leaks(runner)
    await runner.release(run_key("org/repo", 7, "b" * 40))
    assert not runner.snapshots


async def test_real_unittest_runs_against_copied_snapshot(tmp_path):
    runner, _ = backend(
        tmp_path,
        {
            "widget.py": "VALUE=42\n",
            "tests/test_widget.py": "import unittest\nfrom widget import VALUE\nclass TestWidget(unittest.TestCase):\n    def test_value(self): self.assertEqual(VALUE, 42)\n",
        },
    )
    result = await runner.run_tests(
        context(), [["python", "-m", "unittest", "discover", "-s", "tests"]], full=True
    )
    assert result.ok, result.output
    assert "Ran 1 test" in result.output
    no_workspace_leaks(runner)


async def test_child_environment_has_no_inherited_secrets_or_hooks_and_uses_temporary_home(
    tmp_path, monkeypatch
):
    for name in [
        "AGENT_SHARED_SECRET",
        "GITHUB_APP_PRIVATE_KEY",
        "GITHUB_TOKEN",
        "SSH_AUTH_SOCK",
        "PYTHONPATH",
        "PYTEST_ADDOPTS",
        "NODE_OPTIONS",
        "HTTP_PROXY",
        "AWS_SECRET_ACCESS_KEY",
    ]:
        monkeypatch.setenv(name, "sensitive-parent-value")
    test_source = """import os
from pathlib import Path
def test_environment():
    forbidden = ['AGENT_SHARED_SECRET', 'GITHUB_APP_PRIVATE_KEY', 'GITHUB_TOKEN', 'SSH_AUTH_SOCK',
                 'PYTHONPATH', 'PYTEST_ADDOPTS', 'NODE_OPTIONS', 'HTTP_PROXY', 'AWS_SECRET_ACCESS_KEY']
    assert not any(name in os.environ for name in forbidden)
    assert 'sensitive-parent-value' not in str(dict(os.environ))
    root = Path.cwd().parent
    assert Path(os.environ['HOME']) == root / 'home'
    assert Path(os.environ['TMPDIR']) == root / 'tmp'
    assert Path(os.environ['NPM_CONFIG_USERCONFIG']).read_text() == ''
    assert os.environ['GOPROXY'] == 'off'
    assert os.environ['PIP_NO_INDEX'] == '1'
"""
    runner, _ = backend(tmp_path, {"widget.py": "VALUE=1", "test_environment.py": test_source})
    result = await runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=True)
    assert result.ok, result.output
    assert "sensitive-parent-value" not in result.output
    no_workspace_leaks(runner)


async def test_failed_real_assertion_returns_failed_test_name(tmp_path):
    runner, _ = backend(tmp_path, {"test_widget.py": "def test_widget():\n    assert 1 == 2\n"})
    result = await runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=False)
    assert not result.ok
    assert "test_widget.py::test_widget" in result.failed_tests
    assert "1 failed" in result.output
    no_workspace_leaks(runner)


@pytest.mark.parametrize(
    "source,command",
    [
        ("# no tests here\n", ["python", "-m", "pytest", "-q"]),
        (
            "import pytest\n@pytest.mark.skip(reason='fixture')\ndef test_skip(): pass\n",
            ["python", "-m", "pytest", "-q"],
        ),
        ("# no tests here\n", ["python", "-m", "unittest", "discover", "-s", "tests"]),
        (
            "import unittest\n@unittest.skip('fixture')\nclass TestSkip(unittest.TestCase):\n    def test_skip(self): pass\n",
            ["python", "-m", "unittest", "discover", "-s", "tests"],
        ),
    ],
)
async def test_zero_tests_or_all_skipped_never_pass(tmp_path, source, command):
    runner, _ = backend(tmp_path, {"tests/test_nothing.py": source})
    result = await runner.run_tests(context(), [command], full=True)
    assert not result.ok, result.output
    no_workspace_leaks(runner)


@pytest.mark.parametrize(
    "output",
    [
        "",
        "OK",
        "custom test suite complete",
        "0 passed",
        "3 skipped",
        "Ran 0 tests in 0.000s\n\nOK\n",
        "Ran 3 tests in 0.000s\n\nOK (skipped=3)\n",
        "? org/repo [no test files]",
        '{"Action":"pass","Package":"org/repo"}',
    ],
)
def test_exit_zero_unknown_or_empty_test_summaries_do_not_prove_tests(output):
    assert not _executed_tests(output)


@pytest.mark.parametrize(
    "output",
    [
        "1 passed in 0.1s",
        "Tests: 2 passed, 2 total",
        "Ran 2 tests in 0.001s\n\nOK (skipped=1)\n",
        '{"Action":"pass","Test":"TestWidget","Package":"org/repo"}',
    ],
)
def test_recognized_non_skipped_execution_evidence(output):
    assert _executed_tests(output)


async def test_unknown_custom_success_summary_is_failed_closed(tmp_path, monkeypatch):
    from pr_review.models import CheckResult

    runner, _ = backend(tmp_path)

    async def pretend_custom_command(ctx, command, **kwargs):
        return CheckResult(ok=True, output="Custom suite exited zero")

    monkeypatch.setattr(runner, "_execute", pretend_custom_command)
    result = await runner.run_tests(context(), [["make", "test"]], full=True)
    assert not result.ok
    assert "exit status alone is insufficient" in result.output


async def test_committed_coverage_report_is_never_used_as_execution_coverage(tmp_path):
    runner, provider = backend(
        tmp_path, {"coverage.json": '{"totals":{"percent_covered":100}}', ".coverage": "not fresh"}
    )
    coverage = await runner.coverage(context())
    assert not coverage.available
    assert not coverage.executable_lines and not coverage.covered_lines
    assert "committed reports" in coverage.note
    assert not provider.calls


@pytest.mark.parametrize("alteration", ["digest", "head", "repository"])
async def test_snapshot_identity_must_match_reviewed_head_and_digest(
    tmp_path, monkeypatch, alteration
):
    runner, provider = backend(tmp_path)
    if alteration == "digest":
        provider.value.digest = "0" * 64
    elif alteration == "head":
        provider.value.head_sha = "c" * 40
    else:
        provider.value.repository = "other/repo"

    async def forbidden_spawn(*args, **kwargs):
        pytest.fail("Invalid snapshot may not execute")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", forbidden_spawn)
    with pytest.raises(SandboxError, match="identity/digest"):
        await runner.check_syntax(context())
    no_workspace_leaks(runner)


@pytest.mark.parametrize(
    "path",
    [
        "../escape.py",
        "/absolute.py",
        "a/../../escape",
        "a\\escape",
        "a/./b.py",
        "a//b.py",
        ".git/config",
        "a\x00b",
        "a\nb",
    ],
)
def test_snapshot_path_traversal_and_reserved_metadata_are_rejected(path):
    with pytest.raises(ValidationError):
        SnapshotFile(path=path, content_base64="")


@pytest.mark.parametrize(
    "files",
    [
        {"widget.py": "VALUE=1", "WIDGET.py": "VALUE=2"},
        {"caf\u00e9.py": "VALUE=1", "cafe\u0301.py": "VALUE=2"},
    ],
)
async def test_case_and_unicode_normalization_collisions_reject_and_clean_up(tmp_path, files):
    runner, _ = backend(tmp_path, files)
    with pytest.raises(SandboxError, match="collide"):
        await runner.check_syntax(context())
    no_workspace_leaks(runner)


async def test_oversized_snapshot_file_fails_before_execution_and_cleans_temp(tmp_path):
    runner, _ = backend(tmp_path, {"widget.py": "x" * 512001})
    with pytest.raises(SandboxError, match="byte limits"):
        await runner.check_syntax(context())
    no_workspace_leaks(runner)


def test_snapshot_file_count_is_bounded():
    files = [SnapshotFile(path=f"f{index}.py", content_base64="") for index in range(2001)]
    with pytest.raises(ValidationError):
        RepositorySnapshot(
            repository="org/repo", head_sha="b" * 40, files=files, digest=snapshot_digest(files)
        )


async def test_invalid_base64_and_file_directory_conflict_cleanup(tmp_path):
    runner, provider = backend(tmp_path)
    provider.value.files[0].content_base64 = "not-base64!"
    provider.value.digest = snapshot_digest(provider.value.files)
    with pytest.raises(ValueError):
        await runner.check_syntax(context())
    no_workspace_leaks(runner)
    runner, _ = backend(tmp_path, {"a": "file", "a/widget.py": "VALUE=1"})
    with pytest.raises(OSError):
        await runner.check_syntax(context())
    no_workspace_leaks(runner)


async def test_syntax_check_never_imports_repository_python(tmp_path):
    marker = tmp_path / "syntax-imported"
    runner, _ = backend(
        tmp_path,
        {"widget.py": f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n"},
    )
    result = await runner.check_syntax(context())
    assert result.ok, result.output
    assert not marker.exists()
    no_workspace_leaks(runner)


async def test_syntax_error_fails_without_executing_module(tmp_path):
    runner, _ = backend(tmp_path, {"widget.py": "def broken(:\n    pass\n"})
    result = await runner.check_syntax(context())
    assert not result.ok
    assert "syntax" in result.output.lower()
    no_workspace_leaks(runner)


async def test_operator_pytest_harness_cannot_be_shadowed_by_repository_module(tmp_path):
    runner, _ = backend(
        tmp_path,
        {
            "pytest.py": "raise RuntimeError('repository harness shadowed operator pytest')\n",
            "test_widget.py": "def test_widget():\n    assert True\n",
        },
    )
    result = await runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=True)
    assert result.ok, result.output
    no_workspace_leaks(runner)


def process_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


async def wait_for_file(path):
    async with asyncio.timeout(5):
        while not path.exists():  # noqa: ASYNC110 - bounded polling of a different process
            await asyncio.sleep(0.01)
    return int(path.read_text())


async def wait_for_process_exit(pid):
    async with asyncio.timeout(5):
        while process_alive(pid):  # noqa: ASYNC110 - no asyncio event exists for a grandchild
            await asyncio.sleep(0.01)


def child_fixture(pid_file):
    return f"""import subprocess
import sys
import time
from pathlib import Path
def test_child():
    process = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'])
    Path({str(pid_file)!r}).write_text(str(process.pid))
    time.sleep(60)
"""


async def test_wall_timeout_kills_owned_process_group_and_removes_workdir(tmp_path):
    pid_file = tmp_path / "child.pid"
    runner, _ = backend(tmp_path, {"test_child.py": child_fixture(pid_file)}, timeout_seconds=0.8)
    task = asyncio.create_task(
        runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=True)
    )
    child_pid = await wait_for_file(pid_file)
    with pytest.raises(SandboxError, match="wall-clock timeout"):
        await task
    await wait_for_process_exit(child_pid)
    no_workspace_leaks(runner)


async def test_cancel_run_kills_only_owned_group_and_cleans_temporary_copy(tmp_path):
    pid_file = tmp_path / "child.pid"
    runner, _ = backend(tmp_path, {"test_child.py": child_fixture(pid_file)}, timeout_seconds=10)
    task = asyncio.create_task(
        runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=True)
    )
    child_pid = await wait_for_file(pid_file)
    await runner.cancel(run_key("org/repo", 7, "b" * 40))
    result = await asyncio.wait_for(task, 5)
    assert not result.ok
    await wait_for_process_exit(child_pid)
    no_workspace_leaks(runner)
    assert not runner.snapshots


async def test_successful_parent_exit_still_kills_owned_background_child(tmp_path):
    pid_file = tmp_path / "background.pid"
    source = f"""import subprocess
import sys
from pathlib import Path
def test_background():
    child = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    Path({str(pid_file)!r}).write_text(str(child.pid))
    assert child.poll() is None
"""
    runner, _ = backend(tmp_path, {"test_background.py": source})
    result = await runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=True)
    assert result.ok, result.output
    await wait_for_process_exit(int(pid_file.read_text()))
    no_workspace_leaks(runner)


async def test_task_cancellation_reaps_processes_and_removes_workdir(tmp_path):
    pid_file = tmp_path / "child.pid"
    runner, _ = backend(tmp_path, {"test_child.py": child_fixture(pid_file)}, timeout_seconds=10)
    task = asyncio.create_task(
        runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=True)
    )
    child_pid = await wait_for_file(pid_file)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await wait_for_process_exit(child_pid)
    no_workspace_leaks(runner)


async def test_output_flood_is_bounded_and_process_is_cleaned_up(tmp_path):
    runner, _ = backend(
        tmp_path,
        {"test_flood.py": "def test_flood():\n    print('x' * 100000)\n"},
        output_limit_bytes=1024,
    )
    with pytest.raises(SandboxError, match="output limit"):
        await runner.run_tests(context(), [["python", "-m", "pytest", "-q", "-s"]], full=True)
    no_workspace_leaks(runner)


async def test_each_command_gets_fresh_copy_and_cannot_contaminate_later_suite(tmp_path):
    runner, provider = backend(
        tmp_path,
        {
            "test_isolation.py": "from pathlib import Path\ndef test_clean_copy():\n    assert not Path('leftover').exists()\n    Path('leftover').write_text('created')\n"
        },
    )
    for full in [False, True]:
        result = await runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=full)
        assert result.ok, result.output
        no_workspace_leaks(runner)
    assert len(provider.calls) == 1


@pytest.mark.parametrize(
    "command",
    [
        [],
        ["sh", "-c", "true"],
        ["python", "-c", "print(1)"],
        ["npm", "install"],
        ["python", "-m", "pytest", "\x00"],
    ],
)
def test_command_allowlist_rejects_shells_installs_and_invalid_arguments(tmp_path, command):
    runner, _ = backend(tmp_path)
    with pytest.raises(SandboxError):
        runner._command(command)


def test_missing_operator_toolchain_fails_closed(tmp_path, monkeypatch):
    runner, _ = backend(tmp_path)
    monkeypatch.setattr("pr_review.local_execution.shutil.which", lambda *args, **kwargs: None)
    with pytest.raises(SandboxError, match="toolchain unavailable"):
        runner._command(["go", "test", "./..."])


@pytest.mark.parametrize(
    "settings",
    [
        {"python": "python"},
        {"execution_path": ".:/usr/bin"},
        {"timeout_seconds": 0},
        {"output_limit_bytes": 100},
    ],
)
def test_execution_configuration_requires_explicit_safe_bounds(tmp_path, settings):
    with pytest.raises(ValueError):
        TrustedLocalExecution(
            Provider(snapshot()),
            trusted_authors=["trusted-maintainer"],
            repositories=["org/repo"],
            workspace=tmp_path,
            **settings,
        )


async def test_uppercase_source_extension_cannot_bypass_syntax_gate(tmp_path):
    runner, _ = backend(tmp_path, {"broken.PY": "def broken(:\n"})
    ctx = context(files=[ChangedFile(path="broken.PY", status="added", after="def broken(:\n")])
    result = await runner.check_syntax(ctx)
    assert not result.ok
    no_workspace_leaks(runner)


async def test_sustained_output_flood_does_not_deadlock_process_cleanup(tmp_path):
    runner, _ = backend(
        tmp_path,
        {
            "test_flood.py": "import os\ndef test_flood():\n    while True:\n        os.write(1, b'x' * 65536)\n"
        },
        output_limit_bytes=1024,
    )
    async with asyncio.timeout(5):
        with pytest.raises(SandboxError, match="output limit"):
            await runner.run_tests(context(), [["python", "-m", "pytest", "-q", "-s"]], full=True)
    no_workspace_leaks(runner)


async def test_cancellation_during_spawn_still_reaps_child_and_workdir(tmp_path, monkeypatch):
    runner, _ = backend(
        tmp_path, {"test_sleep.py": "import time\ndef test_sleep(): time.sleep(60)\n"}
    )
    original = asyncio.create_subprocess_exec
    created = asyncio.Event()
    permit_handle = asyncio.Event()
    processes = []

    async def delayed_spawn(*args, **kwargs):
        process = await original(*args, **kwargs)
        processes.append(process)
        created.set()
        await permit_handle.wait()
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", delayed_spawn)
    task = asyncio.create_task(
        runner.run_tests(context(), [["python", "-m", "pytest", "-q"]], full=True)
    )
    await asyncio.wait_for(created.wait(), 5)
    task.cancel()
    permit_handle.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 5)
    assert processes[0].returncode is not None
    no_workspace_leaks(runner)


@pytest.mark.parametrize(
    "files",
    [
        {"Pkg/a.py": "VALUE=1", "pkg/b.py": "VALUE=2"},
        {"caf\u00e9/a.py": "VALUE=1", "cafe\u0301/b.py": "VALUE=2"},
    ],
)
async def test_directory_aliases_cannot_change_snapshot_layout(tmp_path, files):
    runner, _ = backend(tmp_path, files)
    with pytest.raises(SandboxError, match="collide"):
        await runner.check_syntax(context())
    no_workspace_leaks(runner)


async def test_cancel_retains_snapshot_digest_until_final_audit_and_release(tmp_path):
    runner, provider = backend(tmp_path)
    assert (await runner.check_syntax(context())).ok
    identity = run_key("org/repo", 7, "b" * 40)
    await runner.cancel(identity)
    assert not runner.snapshots
    assert runner.evidence(identity)["snapshot_digest"] == provider.value.digest
    await runner.release(identity)
    assert not runner.digests and not runner.active
