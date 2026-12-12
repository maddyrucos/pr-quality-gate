"""Syntax-only helper launched with trusted Python and the -I flag.

This module intentionally uses only the standard library and does not import the
agent package or repository modules. It parses copied source; it never evaluates
Python source, TypeScript build configuration, or Go package directives.
"""
from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tokenize
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

MAX_DIAGNOSTIC_BYTES = 64_000
SOURCE_EXTENSIONS = {".py", ".pyi", ".ts", ".tsx", ".go"}


class SyntaxCheckError(ValueError):
    """A source path or an operator-provided parser configuration is invalid."""


def _source_path(root: Path, relative: str) -> Path:
    if (
        not relative or "\\" in relative or any(ord(char) < 32 for char in relative)
        or Path(relative).is_absolute()
        or any(part in {"", ".", ".."} for part in relative.split("/"))
    ):
        raise SyntaxCheckError("Unsafe source path")
    current = root
    for part in relative.split("/"):
        current = current / part
        if current.is_symlink():
            raise SyntaxCheckError("Source path contains a symlink")
    if not stat.S_ISREG(current.stat().st_mode):
        raise SyntaxCheckError("Source path is not a regular file")
    if current.suffix not in SOURCE_EXTENSIONS:
        raise SyntaxCheckError("Unsupported source language")
    return current


def _operator_path(
    name: str, env: Mapping[str, str], root: Path, *, executable: bool
) -> Path:
    raw = env.get(name, "")
    if not raw or not Path(raw).is_absolute():
        raise SyntaxCheckError(f"{name} must be an absolute operator-owned path")
    path = Path(raw).resolve(strict=True)
    if path == root or root in path.parents:
        raise SyntaxCheckError(f"{name} must be outside the repository")
    if executable:
        if not path.is_file() or not os.access(path, os.X_OK):
            raise SyntaxCheckError(f"{name} is not an executable file")
    elif not path.is_file() and not path.is_dir():
        raise SyntaxCheckError(f"{name} is not a module file or directory")
    return path


def _parser_env(env: Mapping[str, str]) -> dict[str, str]:
    # Absolute executable paths need no PATH. Exclude NODE_OPTIONS, NODE_PATH,
    # loader/preload settings, and all agent credentials from child processes.
    return {
        key: env[key]
        for key in ("LANG", "LC_ALL", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "WINDIR")
        if key in env
    }


def _bounded_output(value: str) -> str:
    encoded = value.encode("utf-8", errors="replace")
    if len(encoded) > MAX_DIAGNOSTIC_BYTES:
        return encoded[:MAX_DIAGNOSTIC_BYTES].decode("utf-8", errors="ignore") + "\n[diagnostics truncated]"
    return value


def _typescript(path: Path, root: Path, env: Mapping[str, str]) -> tuple[bool, str]:
    node = _operator_path("REVIEW_NODE_BIN", env, root, executable=True)
    module = _operator_path("REVIEW_TYPESCRIPT_MODULE", env, root, executable=False)
    helper = Path(__file__).with_name("ts_syntax.cjs").resolve(strict=True)
    result = subprocess.run(
        [str(node), str(helper), str(module), str(path)],
        cwd=str(helper.parent), env=_parser_env(env), stdin=subprocess.DEVNULL,
        capture_output=True, text=True, errors="replace",
        timeout=60, check=False,
    )
    if len(result.stdout.encode("utf-8")) > MAX_DIAGNOSTIC_BYTES:
        return False, "TypeScript parser output exceeded the diagnostic bound"
    try:
        data: Any = json.loads(result.stdout)
    except (ValueError, TypeError):
        return False, "TypeScript parser failed or returned invalid JSON: " + _bounded_output(result.stderr)
    if (
        not isinstance(data, dict) or set(data) != {"ok", "output"}
        or type(data["ok"]) is not bool or not isinstance(data["output"], str)
        or (result.returncode == 0) != data["ok"]
    ):
        return False, "TypeScript parser returned an inconsistent result"
    if result.stderr.strip() and data["ok"]:
        return False, "TypeScript parser emitted unexpected errors: " + _bounded_output(result.stderr)
    return data["ok"], _bounded_output(data["output"])


def _go(path: Path, root: Path, env: Mapping[str, str]) -> tuple[bool, str]:
    gofmt = _operator_path("REVIEW_GOFMT_BIN", env, root, executable=True)
    result = subprocess.run(
        [str(gofmt), "-e", str(path)], cwd=str(gofmt.parent), env=_parser_env(env),
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        text=True, errors="replace", timeout=60, check=False,
    )
    # No -w: formatted output is discarded and the source remains unchanged.
    if result.returncode or result.stderr.strip():
        return False, _bounded_output(result.stderr) or "gofmt failed without diagnostics"
    return True, "Go syntax accepted"


def check_files(
    root: str | Path, paths: Sequence[str], env: Mapping[str, str]
) -> tuple[bool, str]:
    """Check all requested files; invalid input or missing toolchains fail closed.

    The caller owns an isolated copied working tree. This helper rejects symlink
    paths but is not an isolation boundary against concurrent host mutation.
    """
    try:
        supplied_root = Path(root)
        if not supplied_root.is_absolute() or supplied_root.is_symlink():
            raise SyntaxCheckError("Repository root must be an absolute non-symlink directory")
        directory = supplied_root.resolve(strict=True)
        if not directory.is_dir():
            raise SyntaxCheckError("Repository root is not a directory")
        if isinstance(paths, (str, bytes)) or not isinstance(paths, (list, tuple)):
            raise SyntaxCheckError("Source paths must be an array")
        if any(not isinstance(path, str) for path in paths):
            raise SyntaxCheckError("Source paths must be strings")
        # Validate all inputs before invoking any parser.
        sources = [(relative, _source_path(directory, relative)) for relative in paths]
    except (SyntaxCheckError, OSError, RuntimeError) as error:
        return False, _bounded_output(str(error))

    outputs: list[str] = []
    passed = True
    for relative, path in sources:
        try:
            if path.suffix in {".py", ".pyi"}:
                with tokenize.open(path) as source:
                    tree = ast.parse(source.read(), filename=relative)
                # AST parsing alone accepts some invalid contexts, e.g. a top-level
                # return. Compilation validates those without executing the result.
                compile(tree, relative, "exec", dont_inherit=True)
                ok, output = True, "Python syntax accepted"
            elif path.suffix in {".ts", ".tsx"}:
                ok, output = _typescript(path, directory, env)
            else:
                ok, output = _go(path, directory, env)
        except SyntaxError as error:
            ok, output = False, f"{error.msg} (line {error.lineno}, column {error.offset})"
        except (OSError, UnicodeError, LookupError, ValueError, RecursionError, RuntimeError) as error:
            ok, output = False, str(error)
        except subprocess.TimeoutExpired:
            ok, output = False, "Syntax parser timed out"
        passed = passed and ok
        outputs.append(f"{relative}: {output}")
    return passed, _bounded_output("\n".join(outputs) if outputs else "No changed source files")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print(json.dumps({"ok": False, "output": "Expected repository root and JSON source-path array"}))
        return 2
    try:
        paths = json.loads(args[1])
    except (ValueError, TypeError):
        print(json.dumps({"ok": False, "output": "Invalid JSON source-path array"}))
        return 2
    ok, output = check_files(args[0], paths, os.environ)
    print(json.dumps({"ok": ok, "output": output}, ensure_ascii=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
