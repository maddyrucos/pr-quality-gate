"""Phase 1 execution boundary. No local subprocess or Docker access is present.

A Phase 2 remote adapter must authenticate the server, pin snapshots to context SHAs,
verify runsc isolation, enforce limits and attest every result to the requested head.
Commands and repository configuration are untrusted even when discovered statically.
"""

from typing import Protocol

from .models import CheckResult, CoverageResult, PRContext


class SandboxError(RuntimeError):
    pass


class Sandbox(Protocol):
    async def check_syntax(self, context: PRContext) -> CheckResult: ...

    async def run_tests(
        self, context: PRContext, commands: list[list[str]], *, full: bool
    ) -> CheckResult: ...

    async def coverage(self, context: PRContext) -> CoverageResult: ...

    async def cancel(self, run_id: str) -> None: ...


class UnavailableSandbox:
    async def check_syntax(self, context: PRContext) -> CheckResult:
        raise SandboxError("Sandbox is not provisioned; Phase 1 fails closed")

    async def run_tests(
        self, context: PRContext, commands: list[list[str]], *, full: bool
    ) -> CheckResult:
        raise SandboxError("Sandbox is not provisioned; tests were not run")

    async def coverage(self, context: PRContext) -> CoverageResult:
        raise SandboxError("Sandbox is not provisioned; coverage was not collected")

    async def cancel(self, run_id: str) -> None:
        return None
