import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pr_review import local_syntax


def source(root, name, content):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def toolchain(tmp_path):
    operators = tmp_path / "operator"
    operators.mkdir()
    node = source(operators, "node", "")
    gofmt = source(operators, "gofmt", "")
    module = source(operators, "typescript.js", "")
    node.chmod(0o700)
    gofmt.chmod(0o700)
    return {
        "REVIEW_NODE_BIN": str(node),
        "REVIEW_TYPESCRIPT_MODULE": str(module),
        "REVIEW_GOFMT_BIN": str(gofmt),
        "AGENT_SHARED_SECRET": "never-in-child-environment",
        "NODE_OPTIONS": "--require /malicious/preload.js",
        "NODE_PATH": "/malicious/modules",
        "LD_PRELOAD": "/malicious/lib.so",
    }


@pytest.mark.parametrize("filename", ["module.py", "types.pyi"])
def test_python_parses_without_executing_repository_code(tmp_path, filename):
    marker = tmp_path / "executed"
    source(tmp_path, filename, f"from pathlib import Path\nPath({str(marker)!r}).touch()\n")
    ok, output = local_syntax.check_files(tmp_path, [filename], {})
    assert ok
    assert "syntax accepted" in output
    assert not marker.exists()


@pytest.mark.parametrize("code", [
    "def broken(:\n    pass\n", "return 3\n", "break\n",
    "if True:\n  x = 1\n x = 2\n",
])
def test_python_syntax_and_invalid_context_fail(tmp_path, code):
    source(tmp_path, "broken.py", code)
    ok, output = local_syntax.check_files(tmp_path, ["broken.py"], {})
    assert not ok
    assert "line" in output


def test_python_respects_declared_source_encoding(tmp_path):
    (tmp_path / "latin.py").write_bytes(b"# coding: latin-1\nname = 'caf\xe9'\n")
    assert local_syntax.check_files(tmp_path, ["latin.py"], {})[0]
    (tmp_path / "invalid.py").write_bytes(b"x = '\xff'\n")
    assert not local_syntax.check_files(tmp_path, ["invalid.py"], {})[0]


def test_all_python_files_are_checked_after_first_failure(tmp_path):
    source(tmp_path, "bad.py", "def (")
    source(tmp_path, "good.py", "x = 1")
    ok, output = local_syntax.check_files(tmp_path, ["bad.py", "good.py"], {})
    assert not ok
    assert "bad.py:" in output and "good.py: Python syntax accepted" in output


@pytest.mark.parametrize("name", ["../outside.py", "/etc/passwd", "./a.py", "a//b.py",
                                  "a/../b.py", "a\\b.py", "line\nbreak.py", ""])
def test_unsafe_source_paths_are_rejected(tmp_path, name):
    ok, output = local_syntax.check_files(tmp_path, [name], {})
    assert not ok
    assert "Unsafe" in output


def test_directory_symlink_file_symlink_and_unknown_language_are_rejected(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = source(tmp_path, "outside.py", "x = 1")
    (repo / "linked.py").symlink_to(outside)
    (repo / "linked_dir").symlink_to(tmp_path, target_is_directory=True)
    (repo / "directory.py").mkdir()
    source(repo, "unsupported.rb", "puts 'hello'")
    for name in ["linked.py", "linked_dir/outside.py", "directory.py", "unsupported.rb"]:
        assert not local_syntax.check_files(repo, [name], {})[0]


def test_nonregular_source_is_rejected_without_opening(tmp_path):
    os.mkfifo(tmp_path / "pipe.py")
    assert not local_syntax.check_files(tmp_path, ["pipe.py"], {})[0]


@pytest.mark.parametrize("paths", ["a.py", {"file": "a.py"}, [42], None])
def test_source_path_input_requires_array_of_strings(tmp_path, paths):
    assert not local_syntax.check_files(tmp_path, paths, {})[0]


def test_missing_toolchain_fails_closed(tmp_path):
    for name in ["code.ts", "code.tsx", "code.go"]:
        source(tmp_path, name, "")
        ok, output = local_syntax.check_files(tmp_path, [name], {})
        assert not ok
        assert "absolute operator-owned path" in output


@pytest.mark.parametrize("name", ["code.ts", "code.tsx"])
def test_typescript_uses_trusted_helper_module_and_clean_environment(tmp_path, monkeypatch, name):
    env = toolchain(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    path = source(repo, name, "const answer: number = 42;")
    seen = []

    def invoke(command, **kwargs):
        seen.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, '{"ok":true,"output":"syntax accepted"}', "")

    monkeypatch.setattr(local_syntax.subprocess, "run", invoke)
    assert local_syntax.check_files(repo, [name], env)[0]
    command, options = seen[0]
    assert command == [env["REVIEW_NODE_BIN"], str(Path(local_syntax.__file__).with_name("ts_syntax.cjs")),
                       env["REVIEW_TYPESCRIPT_MODULE"], str(path)]
    assert options["cwd"] != str(repo)
    assert options["env"] == {}
    assert "shell" not in options
    assert options["stdin"] == subprocess.DEVNULL


@pytest.mark.parametrize("code,payload,stderr", [
    (1, '{"ok":false,"output":"TS1005 token expected"}', ""),
    (0, "not json", ""),
    (0, '{"ok":false,"output":"syntax error"}', ""),
    (1, '{"ok":true,"output":"contradiction"}', ""),
    (0, '{"ok":true,"output":"fine","extra":true}', ""),
    (0, '{"ok":true,"output":"fine"}', "unexpected diagnostics"),
])
def test_typescript_invalid_failure_and_inconsistent_outputs_fail_closed(
    tmp_path, monkeypatch, code, payload, stderr
):
    env = toolchain(tmp_path)
    repo = tmp_path / "repo"
    source(repo, "bad.ts", "const = ;")
    monkeypatch.setattr(local_syntax.subprocess, "run",
                        lambda command, **kwargs: subprocess.CompletedProcess(command, code, payload, stderr))
    assert not local_syntax.check_files(repo, ["bad.ts"], env)[0]


def test_go_only_parses_without_rewriting_or_running_project(tmp_path, monkeypatch):
    env = toolchain(tmp_path)
    repo = tmp_path / "repo"
    path = source(repo, "main.go", "package main\nfunc main(){}\n")
    original = path.read_bytes()
    seen = []

    def invoke(command, **kwargs):
        seen.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, None, "")

    monkeypatch.setattr(local_syntax.subprocess, "run", invoke)
    assert local_syntax.check_files(repo, ["main.go"], env)[0]
    command, options = seen[0]
    assert command == [env["REVIEW_GOFMT_BIN"], "-e", str(path)]
    assert options["stdout"] == subprocess.DEVNULL
    assert options["env"] == {}
    assert path.read_bytes() == original


def test_go_errors_and_process_timeout_fail_closed(tmp_path, monkeypatch):
    env = toolchain(tmp_path)
    repo = tmp_path / "repo"
    source(repo, "main.go", "package main\nfunc (")
    monkeypatch.setattr(local_syntax.subprocess, "run",
                        lambda command, **kwargs: subprocess.CompletedProcess(command, 2, None, "expected name"))
    ok, output = local_syntax.check_files(repo, ["main.go"], env)
    assert not ok and "expected name" in output

    def timeout(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 60)

    monkeypatch.setattr(local_syntax.subprocess, "run", timeout)
    assert local_syntax.check_files(repo, ["main.go"], env) == (False, "main.go: Syntax parser timed out")


def test_parser_toolchain_cannot_resolve_inside_repository(tmp_path):
    source(tmp_path, "main.ts", "")
    node = source(tmp_path, "node", "")
    node.chmod(0o700)
    ok, output = local_syntax.check_files(tmp_path, ["main.ts"], {"REVIEW_NODE_BIN": str(node)})
    assert not ok
    assert "outside the repository" in output


def test_cli_isolated_python_emits_json_without_importing_repo(tmp_path):
    source(tmp_path, "sitecustomize.py", "raise RuntimeError('must never import')\n")
    source(tmp_path, "json.py", "raise RuntimeError('must never import')\n")
    source(tmp_path, "good.py", "raise RuntimeError('must never execute')\n")
    result = subprocess.run(
        [sys.executable, "-I", str(Path(local_syntax.__file__).resolve()),
         str(tmp_path), '["good.py"]'],
        cwd=tmp_path, capture_output=True, text=True, timeout=10, check=False,
    )
    assert result.returncode == 0
    assert json.loads(result.stdout)["ok"] is True
    assert result.stderr == ""


def test_cli_returns_nonzero_json_on_invalid_source_and_arguments(tmp_path, capsys):
    source(tmp_path, "bad.py", "def (")
    assert local_syntax.main([str(tmp_path), '["bad.py"]']) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert local_syntax.main([str(tmp_path), "not json"]) == 2
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert local_syntax.main([]) == 2
    assert json.loads(capsys.readouterr().out)["ok"] is False
