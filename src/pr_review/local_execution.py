"""Explicitly trusted local execution. This does NOT isolate hostile PR code.

Even with a clean environment and temporary HOME, same-user code can read the
agent's files and contact the network. Only operator-trusted, same-repo authors
may reach this backend. Use a disposable separate host for hostile contributors.
"""

import asyncio
import base64
import json
import math
import os
import re
import shutil
import signal
import sys
import tempfile
import time
import unicodedata
from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

from .code_graph import GraphNavigation
from .execution_models import RepositorySnapshot, snapshot_digest
from .models import CheckResult, CoverageResult, PRContext, run_key
from .sandbox import SandboxError


class SnapshotProvider(Protocol):
    async def export_snapshot(self, context: PRContext, *, preimage: bool = False) -> RepositorySnapshot: ...


class TrustedLocalExecution:
    def __init__(
        self,
        provider: SnapshotProvider,
        *,
        trusted_authors: Sequence[str],
        repositories: Sequence[str],
        workspace: Path,
        python: str = sys.executable,
        execution_path: str = os.defpath,
        timeout_seconds: float = 300,
        output_limit_bytes: int = 1048576,
        memory_mb: int = 4096,
        typescript_module: str = "",
        node: str = "",
        gofmt: str = "",
    ) -> None:
        self.provider = provider
        self.authors = {name.casefold() for name in trusted_authors if name}
        self.repositories = {name.casefold() for name in repositories}
        if not self.authors or not Path(python).is_absolute():
            raise ValueError(
                "Trusted local mode requires explicit authors and absolute Python path"
            )
        if not all(Path(part).is_absolute() for part in execution_path.split(os.pathsep)):
            raise ValueError("Execution PATH must contain only absolute directories")
        if not 0 < timeout_seconds <= 1800 or not 1024 <= output_limit_bytes <= 4194304:
            raise ValueError("Invalid local execution bounds")
        self.workspace = Path(os.path.abspath(workspace))
        self.python = python
        self.execution_path = str(Path(python).parent) + os.pathsep + execution_path
        self.timeout = timeout_seconds
        self.output_limit = output_limit_bytes
        self.memory_mb = memory_mb
        self.typescript_module, self.node, self.gofmt = typescript_module, node, gofmt
        self.snapshots: dict[str, RepositorySnapshot] = {}
        self.digests: dict[str, str] = {}
        self.active: dict[str, set[asyncio.subprocess.Process]] = {}
        self.slot = asyncio.Semaphore(1)

    def _identity(self, context: PRContext) -> str:
        if (
            context.repository.casefold() not in self.repositories
            or not context.author
            or context.author.casefold() not in self.authors
            or not context.head_repository
            or context.head_repository.casefold() != context.repository.casefold()
        ):
            raise SandboxError(
                "Local execution denied: require an allowlisted author and same-repository PR"
            )
        return context.execution_id or run_key(context.repository, context.pr_number, context.head_sha)

    async def _snapshot(self, context: PRContext) -> tuple[str, RepositorySnapshot]:
        identity = self._identity(context)
        if identity not in self.snapshots:
            snapshot = await self.provider.export_snapshot(context)
            if (
                snapshot.repository != context.repository
                or snapshot.head_sha != context.head_sha
                or snapshot.digest != await asyncio.to_thread(snapshot_digest, snapshot.files)
            ):
                raise SandboxError("Snapshot identity/digest mismatch")
            self.snapshots[identity] = snapshot
            self.digests[identity] = snapshot.digest
        return identity, self.snapshots[identity]

    async def graph_navigation(self, context: PRContext) -> GraphNavigation:
        _, head = await self._snapshot(context)
        base = await self.provider.export_snapshot(context, preimage=True)
        if (
            base.repository != context.repository
            or base.head_sha != (context.review_base_sha or context.merge_base_sha)
            or base.digest != await asyncio.to_thread(snapshot_digest, base.files)
        ):
            raise SandboxError("Graph preimage identity/digest mismatch")
        return await asyncio.to_thread(GraphNavigation, base, head)

    def _materialize(self, snapshot: RepositorySnapshot) -> Path:
        self.workspace.mkdir(parents=True, mode=0o700, exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix="review-", dir=self.workspace))
        try:
            repo = directory / "repo"
            repo.mkdir()
            names: set[str] = set()
            prefixes: dict[str, str] = {}
            total = 0
            for file in snapshot.files:
                name = unicodedata.normalize("NFC", file.path).casefold()
                if name in names:
                    raise SandboxError("Snapshot paths collide on a case-insensitive filesystem")
                names.add(name)
                parts = file.path.split("/")
                for index in range(1, len(parts) + 1):
                    prefix = "/".join(parts[:index])
                    normalized = unicodedata.normalize("NFC", prefix).casefold()
                    if normalized in prefixes and prefixes[normalized] != prefix:
                        raise SandboxError("Snapshot directory paths collide after normalization")
                    prefixes[normalized] = prefix
                data = base64.b64decode(file.content_base64, validate=True)
                total += len(data)
                if len(data) > 512000 or total > 20000000:
                    raise SandboxError("Snapshot exceeds local byte limits")
                path = repo / file.path
                path.parent.mkdir(parents=True, exist_ok=True)
                # New private directory; exclusive writes never follow an existing path/link.
                with path.open("xb") as stream:
                    stream.write(data)
                path.chmod(0o700 if file.executable else 0o600)
            (directory / "home").mkdir()
            (directory / "tmp").mkdir()
            (directory / "empty-npmrc").touch()
            return directory
        except BaseException:
            shutil.rmtree(directory)
            raise

    def _environment(self, directory: Path) -> dict[str, str]:
        # Construct from scratch: no tokens, proxy credentials, preload hooks or SSH agent.
        environment = {
            "PATH": self.execution_path,
            "HOME": str(directory / "home"),
            "TMPDIR": str(directory / "tmp"),
            "TMP": str(directory / "tmp"),
            "TEMP": str(directory / "tmp"),
            "LANG": "C",
            "LC_ALL": "C",
            "CI": "true",
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PIP_CONFIG_FILE": os.devnull,
            "PIP_NO_INDEX": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "NPM_CONFIG_USERCONFIG": str(directory / "empty-npmrc"),
            "NPM_CONFIG_GLOBALCONFIG": str(directory / "empty-npmrc"),
            "npm_config_cache": str(directory / "tmp/npm-cache"),
            "GOCACHE": str(directory / "tmp/go-build"),
            "GOMODCACHE": str(directory / "tmp/go-mod"),
            "GOPROXY": "off",
            "GOSUMDB": "off",
            "GOTOOLCHAIN": "local",
        }
        if self.typescript_module:
            environment["REVIEW_TYPESCRIPT_MODULE"] = self.typescript_module
        if self.node:
            environment["REVIEW_NODE_BIN"] = self.node
        if self.gofmt:
            environment["REVIEW_GOFMT_BIN"] = self.gofmt
        return environment

    async def _kill(self, process: asyncio.subprocess.Process) -> None:
        # Kill the owned session group even if its direct child already exited.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await process.wait()

    async def _execute(
        self, context: PRContext, command: list[str], *, syntax: bool = False
    ) -> CheckResult:
        identity, snapshot = await self._snapshot(context)
        async with self.slot:
            preparation = asyncio.create_task(asyncio.to_thread(self._materialize, snapshot))
            try:
                directory = await asyncio.shield(preparation)
            except asyncio.CancelledError:
                directory = await preparation
                await asyncio.to_thread(shutil.rmtree, directory)
                raise
            process = None
            output_task = None
            start = time.monotonic()
            try:
                if syntax:
                    command = [
                        self.python,
                        "-I",
                        str(Path(__file__).with_name("local_syntax.py")),
                        str(directory / "repo"),
                        json.dumps(command),
                    ]
                else:
                    command = await asyncio.to_thread(self._command, command)
                limits = {
                    "cpu": math.ceil(self.timeout),
                    "file_bytes": 67108864,
                    "memory_bytes": self.memory_mb * 1024 * 1024,
                }
                spawning = asyncio.create_task(
                    asyncio.create_subprocess_exec(
                        self.python,
                        "-I",
                        str(Path(__file__).with_name("local_launch.py")),
                        json.dumps(limits),
                        *command,
                        cwd=directory / "repo",
                        env=self._environment(directory),
                        stdin=asyncio.subprocess.DEVNULL,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.STDOUT,
                        start_new_session=True,
                    )
                )
                try:
                    process = await asyncio.shield(spawning)
                except asyncio.CancelledError:
                    # The OS child may already exist when cancellation arrives.
                    # Obtain its handle so the finally block owns its cleanup.
                    process = await spawning
                    raise
                self.active.setdefault(identity, set()).add(process)

                async def collect() -> bytes:
                    assert process is not None and process.stdout is not None
                    result = bytearray()
                    while chunk := await process.stdout.read(65536):
                        result.extend(chunk)
                        if len(result) > self.output_limit:
                            raise SandboxError("Local output limit exceeded; process group stopped")
                    await process.wait()
                    return bytes(result)

                output_task = asyncio.create_task(collect())
                try:
                    output = (await asyncio.wait_for(output_task, timeout=self.timeout)).decode(
                        "utf-8", errors="replace"
                    )
                except TimeoutError:
                    raise SandboxError("Local wall-clock timeout; process group stopped") from None
                return CheckResult(
                    ok=process.returncode == 0,
                    output=output,
                    runtime_seconds=time.monotonic() - start,
                )
            finally:
                if output_task is not None:
                    if not output_task.done():
                        output_task.cancel()
                    await asyncio.gather(output_task, return_exceptions=True)
                if process is not None:

                    async def drain() -> None:
                        # Reap even when a flood filled asyncio's pipe buffer after
                        # the bounded collector stopped reading. Discard, never log.
                        if process.stdout is not None:
                            while await process.stdout.read(65536):
                                pass

                    await asyncio.gather(self._kill(process), drain())
                    self.active.get(identity, set()).discard(process)
                await asyncio.to_thread(shutil.rmtree, directory)

    def _command(self, command: list[str]) -> list[str]:
        if not command or len(command) > 500 or any("\x00" in part for part in command):
            raise SandboxError("Invalid test command")
        if (
            command[0] == "python"
            and len(command) >= 3
            and command[1:3] in [["-m", "pytest"], ["-m", "unittest"]]
        ):
            return [
                self.python,
                "-I",
                str(Path(__file__).with_name("local_test_driver.py")),
                command[2],
                *command[3:],
            ]
        if command[:2] not in [["npm", "test"], ["go", "test"], ["make", "test"]]:
            raise SandboxError("Unsupported local test command")
        executable = shutil.which(command[0], path=self.execution_path)
        if executable is None:
            raise SandboxError(f"Operator toolchain unavailable: {command[0]}")
        if command[:2] == ["go", "test"]:
            return [executable, "test", "-json", *command[2:]]
        return [executable, *command[1:]]

    async def check_syntax(self, context: PRContext) -> CheckResult:
        paths = [
            file.path
            for file in context.files
            if file.status != "removed"
            and Path(file.path).suffix.lower() in {".py", ".pyi", ".ts", ".tsx", ".go"}
        ]
        # Even docs-only reviews verify trust and the full immutable snapshot.
        return await self._execute(context, paths, syntax=True)

    async def run_tests(
        self, context: PRContext, commands: list[list[str]], *, full: bool
    ) -> CheckResult:
        if not commands or len(commands) > 4:
            raise SandboxError("No tests requested or excessive command count")
        results: list[CheckResult] = []
        for command in commands:
            result = await self._execute(context, command)
            if result.ok and not _executed_tests(result.output):
                result.ok = False
                result.output += "\nNo verifiable non-skipped tests completed; exit status alone is insufficient."
            result.failed_tests = re.findall(r"(?m)^FAILED\s+(\S+)", result.output)
            results.append(result)
            if not result.ok:
                break
        return CheckResult(
            ok=all(result.ok for result in results),
            output="\n".join(result.output for result in results),
            runtime_seconds=sum(result.runtime_seconds for result in results),
            failed_tests=[name for result in results for name in result.failed_tests],
        )

    async def coverage(self, context: PRContext) -> CoverageResult:
        self._identity(context)
        return CoverageResult(
            available=False,
            note="Trusted local MVP does not collect coverage; committed reports are never trusted.",
        )

    async def cancel(self, run_id: str) -> None:
        for process in list(self.active.get(run_id, set())):
            await self._kill(process)
        self.snapshots.pop(run_id, None)

    async def release(self, run_id: str) -> None:
        await self.cancel(run_id)
        self.active.pop(run_id, None)
        self.digests.pop(run_id, None)

    def evidence(self, run_id: str) -> dict[str, str | int | float | None]:
        return {
            "mode": "trusted_local",
            "isolation": "none; operator-trusted code only",
            "snapshot_digest": self.digests.get(run_id),
            "python": self.python,
            "node": self.node,
            "typescript_module": self.typescript_module,
            "gofmt": self.gofmt,
            "timeout_seconds": self.timeout,
            "memory_mb": self.memory_mb,
            "output_limit_bytes": self.output_limit,
        }


def _executed_tests(output: str) -> bool:
    # Evidence is for accidental zero-test/suppressed suites, not hostile output forgery.
    if re.search(r"(?m)^.*\b[1-9]\d* passed\b", output):
        return True  # pytest, Jest and Vitest normal summaries
    unittest = re.search(r"(?m)^Ran (\d+) tests? in ", output)
    if unittest:
        skipped = re.search(r"(?m)^OK \(skipped=(\d+)\)", output)
        return int(unittest[1]) > (int(skipped[1]) if skipped else 0)
    for line in output.splitlines():
        if line.startswith("{"):
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and event.get("Action") == "pass" and event.get("Test"):
                return True
    return False
