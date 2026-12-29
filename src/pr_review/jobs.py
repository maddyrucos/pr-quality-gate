"""Durable, bounded local workers. Exactly one process owns a data directory."""

import asyncio
import hashlib
import logging
import time
from collections import defaultdict
from collections.abc import Callable
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from .agent import ReviewAgent
from .config import Settings
from .github import GitHubClient, GitHubError, StaleHeadError
from .llm import LLMClient
from .models import Decision, GateResult, ReviewDecision
from .review_profile import ReviewProfile
from .sandbox import Sandbox
from .store import Store


class JobManager:
    def __init__(
        self,
        store: Store,
        github: GitHubClient,
        sandbox: Sandbox,
        llm_factory: Callable[[], LLMClient],
        settings: Settings,
    ) -> None:
        self.store, self.github, self.sandbox = store, github, sandbox
        self.llm_factory, self.settings = llm_factory, settings
        self._review_profile = settings.review_profile
        self.active: dict[str, asyncio.Task[None]] = {}
        self.locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.execution_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.workers: list[asyncio.Task[None]] = []
        self.reconciliation: asyncio.Task[None] | None = None
        self.reconcile_degraded = False
        self.wakeup = asyncio.Event()
        self.stopping = False
        # Include trusted policy/model settings and the installed review code.
        # Operators must bump REVIEW_POLICY_REVISION when changing model weights
        # or toolchain contents in-place under the same name/path.
        names = {"shared_secret", "repository_secrets", "github_private_key", "data_dir"}
        material = settings.model_dump_json(exclude=names)
        digest = hashlib.sha256(material.encode())
        for path in sorted(Path(__file__).parent.glob("*.py")):
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
        if self.review_profile.code_graph_enabled:
            try:
                for package in ("tree-sitter", "tree-sitter-python"):
                    digest.update(f"{package}={version(package)}".encode())
            except PackageNotFoundError as error:
                raise ValueError("Install graph extra before enabling graph review") from error
        self.policy_fingerprint = digest.hexdigest()

    @property
    def review_profile(self) -> ReviewProfile:
        return self._review_profile

    def lock(self, repository: str, number: int) -> asyncio.Lock:
        return self.locks[f"{repository}:{number}"]

    def start(self) -> None:
        self.workers = [asyncio.create_task(self._worker()) for _ in range(self.settings.workers)]
        for task in self.workers:
            task.add_done_callback(self._worker_finished)
        self.reconciliation = asyncio.create_task(self._reconcile_loop())
        self.reconciliation.add_done_callback(self._worker_finished)

    def _worker_finished(self, task: asyncio.Task[None]) -> None:
        if not task.cancelled() and (error := task.exception()) is not None:
            logging.getLogger(__name__).error("Review worker stopped: %s", type(error).__name__)

    def healthy(self) -> bool:
        return (bool(self.workers) and all(not task.done() for task in self.workers)
                and self.reconciliation is not None and not self.reconciliation.done())

    async def stop(self) -> None:
        self.stopping = True
        if self.reconciliation:
            self.reconciliation.cancel()
            await asyncio.gather(self.reconciliation, return_exceptions=True)
        for task in self.workers:
            task.cancel()
        for task in self.active.values():
            task.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)
        await asyncio.gather(*list(self.active.values()), return_exceptions=True)

    async def cancel(self, run_id: str) -> None:
        task = self.active.get(run_id)
        if task and task is not asyncio.current_task():
            task.cancel()
        try:
            async with asyncio.timeout(10):
                await self.sandbox.cancel(run_id)
        except Exception as error:
            # Boundary isolation: record failure explicitly; never convert it to success.
            await self.store.audit(run_id, "sandbox_cancel_error", {"error": type(error).__name__})

    @staticmethod
    def possible_pass(run: dict[str, Any] | None) -> bool:
        return bool(run and run.get("pass_intent"))

    @staticmethod
    def is_pass(run: dict[str, Any] | None) -> bool:
        return bool(run and run["pass_intent"] and not run["reconcile_error"]
                    and run["status"] == "completed" and run["publication"] and run["result"]
                    and ReviewDecision.model_validate_json(run["result"]).decision == Decision.PASS)

    async def withdraw_run(self, run: dict[str, Any]) -> None:
        # Caller holds the PR lock. Persist uncertainty BEFORE a remote mutation;
        # retries/health must survive process failure or an ambiguous response.
        await self.store.flag_reconcile_error(run["id"])
        self.reconcile_degraded = True
        await self.github.withdraw_pass(run["repository"],run["pr_number"],run["head_sha"],
                                        run["base_sha"],run["fingerprint"])
        await self.store.resolve_pass_intent(run["id"])
        await self.store.audit(run["id"], "withdrawn", {"reason": "PR context or policy no longer verified"})
        self.reconcile_degraded = await self.store.has_reconciliation_errors()

    async def reconcile_once(self) -> None:
        for selected in await self.store.reconcile_candidates():
            if selected["repository"] not in self.settings.allowed_repositories:
                await self.store.flag_reconcile_error(selected["id"])
                await self.store.reconcile_checked(selected["id"])
                continue
            async with self.lock(selected["repository"],selected["pr_number"]):
                # Re-read after acquiring the PR lock; local states can change
                # but an unretired publish intent must remain eligible.
                row = await self.store.get(selected["id"])
                if row is None or not self.possible_pass(row):
                    continue
                latest = await self.store.find(row["repository"],row["pr_number"],row["head_sha"])
                try:
                    identity = await self.github.review_identity(row["repository"],row["pr_number"])
                except GitHubError:
                    identity = None
                try:
                    # Same-head/context checks are reconciled in-place by the
                    # GitHub App. Do not withdraw a newer acknowledged success
                    # for the same external ID. Distinct older contexts can be
                    # withdrawn precisely using their own external identity.
                    newer_verified = (
                        latest is not None and latest["id"] != row["id"] and self.is_pass(latest)
                        and latest["policy_fingerprint"] == self.policy_fingerprint
                        and identity == (latest["head_sha"],latest["base_sha"],latest["fingerprint"])
                    )
                    if newer_verified and latest is not None and (
                        row["base_sha"],row["fingerprint"]
                    ) == (latest["base_sha"],latest["fingerprint"]):
                        await self.store.resolve_pass_intent(row["id"])
                        await self.store.audit(row["id"], "reconciled_successor", {"run_id":latest["id"]})
                    elif (
                        self.is_pass(row) and identity is not None and identity[0] != row["head_sha"]
                    ):
                        # A clean acknowledged PASS is a historical checkpoint.
                        # Never skip an ambiguous or previously failed withdrawal.
                        pass
                    elif (
                        not self.is_pass(row)
                        or identity != (row["head_sha"],row["base_sha"],row["fingerprint"])
                        or row["policy_fingerprint"] != self.policy_fingerprint
                        or latest is None or latest["id"] != row["id"]
                    ):
                        await self.withdraw_run(row)
                except GitHubError:
                    # Error already persisted before the attempted withdrawal;
                    # rotate fairly without clearing the outstanding condition.
                    logging.getLogger(__name__).warning("Could not withdraw a stale review check")
                finally:
                    await self.store.reconcile_checked(row["id"])
        self.reconcile_degraded = await self.store.has_reconciliation_errors()

    async def _reconcile_loop(self) -> None:
        while not self.stopping:
            # First tick is delayed so startup remains bounded by local DB setup.
            await asyncio.sleep(self.settings.reconcile_seconds)
            await self.reconcile_once()

    async def _worker(self) -> None:
        while not self.stopping:
            run = await self.store.claim(self.settings.max_attempts)
            if run is None:
                self.wakeup.clear()
                try:
                    await asyncio.wait_for(self.wakeup.wait(), timeout=1)
                except TimeoutError:
                    pass
                continue
            task = asyncio.create_task(self._serialized_process(run))
            self.active[run["id"]] = task
            try:
                await task
            except asyncio.CancelledError:
                if self.stopping:
                    raise
            finally:
                self.active.pop(run["id"], None)

    async def _serialized_process(self, run: dict[str, Any]) -> None:
        async with self.execution_locks[f"{run['repository']}:{run['pr_number']}"]:
            await self.process(run)

    async def process(self, run: dict[str, Any]) -> None:
        run_id = run["id"]
        context = None
        execution_released = False

        async def release_execution() -> None:
            evidence = getattr(self.sandbox, "evidence", None)
            if callable(evidence):
                await self.store.audit(run_id, "execution", evidence(run_id))
            release = getattr(self.sandbox, "release", None)
            if callable(release):
                await release(run_id)

        try:
            async with asyncio.timeout(self.settings.job_timeout_seconds):
                current = await self.store.get(run_id)
                if current is None or current["status"] == "cancelled":
                    return
                await self.store.audit(run_id, "started", {"attempt": run["attempts"]})
                admitted_policy = run.get("policy_fingerprint")
                # An unversioned legacy result must never be republished as a
                # result of this profile. Resume only unreviewed baseline jobs.
                # Any enhanced mode needs an explicitly admitted generation.
                if (admitted_policy is None and (run.get("result") or self.review_profile.mode != "diff")
                        or admitted_policy is not None and admitted_policy != self.policy_fingerprint):
                    raise StaleHeadError("Review policy changed since admission")
                checkpoint = await self.store.previous_pass(
                    run["repository"], run["pr_number"], run["head_sha"]
                )
                kwargs = (
                    {"previous_head": checkpoint["head_sha"], "previous_base": checkpoint["base_sha"],
                     "previous_fingerprint": checkpoint["fingerprint"]}
                    if checkpoint and checkpoint.get("policy_fingerprint") == self.policy_fingerprint else {}
                )
                context = await self.github.fetch_context(
                    run["repository"], run["pr_number"], run["head_sha"], **kwargs
                )
                context = context.model_copy(update={"execution_id": run_id})
                fingerprint = context.discussion_fingerprint()
                if (run.get("fingerprint") is not None and run["fingerprint"] != fingerprint
                    or run.get("base_sha") is not None and run["base_sha"] != context.base_sha
                    or run.get("policy_fingerprint") is not None and
                        run["policy_fingerprint"] != self.policy_fingerprint):
                    raise StaleHeadError("Review context or policy changed since admission")
                if run["result"] and run["base_sha"] != context.base_sha:
                    raise StaleHeadError("Base changed since the stored review")
                await self.store.update(run_id, base_sha=context.base_sha, fingerprint=fingerprint,
                                        policy_fingerprint=self.policy_fingerprint)
                await self.store.audit(run_id, "review_profile", {
                    "mode": self.review_profile.mode, "policy_fingerprint": self.policy_fingerprint,
                })
                await self.store.audit(run_id, "snapshot", context.model_dump())
                if run["result"]:
                    decision = ReviewDecision.model_validate_json(run["result"])
                else:

                    async def audit(kind: str, data: Any) -> None:
                        await self.store.audit(run_id, kind, data)

                    agent = ReviewAgent(
                        context,
                        self.sandbox,
                        self.llm_factory(),
                        audit,
                        review_profile=self.review_profile,
                        coverage_required=self.settings.coverage_required,
                        minimum_diff_coverage=self.settings.minimum_diff_coverage,
                    )
                    decision = await agent.run()
                    # Cleanup must succeed before a passing result can be published.
                    await release_execution()
                    execution_released = True
                    if self.settings.audit_export:
                        decision.artifacts.append(
                            f"{self.settings.public_url.rstrip('/')}/v1/runs/{run_id}/audit"
                        )
                    await self.store.update(run_id, result=decision.model_dump_json())
                async with self.lock(run["repository"], run["pr_number"]):
                    current = await self.store.get(run_id)
                    if current is None or current["status"] == "cancelled":
                        return
                    if not await self.store.begin_publication(run_id, decision.decision):
                        return
                    if decision.decision == Decision.PASS:
                        self.reconcile_degraded = True
                    # Publishing stored results, not fresh model output, makes retries reproducible.
                    redacted = self.store.redactor.value(decision.model_dump())
                    publication = await self.github.publish(
                        run_id, context, ReviewDecision.model_validate(redacted)
                    )
                    await self.store.audit(run_id, "published", publication)
                    await self.store.complete_publication(run_id, publication)
                    self.reconcile_degraded = await self.store.has_reconciliation_errors()
        except StaleHeadError:
            await self.store.audit(run_id, "cancelled", {"reason": "Authoritative context or review policy changed"})
            await self.store.update(run_id, status="cancelled")
            await self.cancel(run_id)
        except asyncio.CancelledError:
            await self.store.audit(
                run_id, "interrupted", {"reason": "Shutdown" if self.stopping else "Superseded"}
            )
            await self.cancel(run_id)
            if self.stopping:
                await self.store.update(run_id, status="queued")
            raise
        except Exception as error:
            # A worker boundary must contain arbitrary adapter failures; always audit and fail closed.
            # Never include exception messages: HTTP/adapter errors can contain credentials or source.
            safe_error = type(error).__name__
            await self.store.audit(run_id, "failure", {"error": safe_error})
            retry = run["attempts"] < self.settings.max_attempts
            # A timeout/fault during execution cannot be retried into a passing review.
            current = await self.store.get(run_id)
            if isinstance(error, TimeoutError):
                await self.cancel(run_id)
            if context is not None and current is not None and not current.get("result"):
                failure = ReviewDecision(
                    decision=Decision.BLOCK,
                    gates=[
                        GateResult(
                            gate="infrastructure",
                            decision=Decision.BLOCK,
                            reasons=[f"Review failed closed: {safe_error}"],
                        )
                    ],
                )
                await self.store.update(run_id, result=failure.model_dump_json())
            await self.store.update(
                run_id,
                status="queued" if retry else "failed",
                error=safe_error,
                available=time.time() + min(2 ** run["attempts"], 10),
            )
            if retry:
                self.wakeup.set()
        finally:
            if not execution_released:
                await release_execution()
