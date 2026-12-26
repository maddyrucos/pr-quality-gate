"""Durable, bounded local workers. Exactly one process owns a data directory."""

import asyncio
import hashlib
import json
import logging
import time
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .agent import ReviewAgent
from .config import Settings
from .github import GitHubClient, StaleHeadError
from .llm import LLMClient
from .models import Decision, GateResult, ReviewDecision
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
        self.active: dict[str, asyncio.Task[None]] = {}
        self.locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.execution_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.workers: list[asyncio.Task[None]] = []
        self.wakeup = asyncio.Event()
        self.stopping = False
        # Include trusted policy/model settings and the installed review code.
        # Operators must bump REVIEW_POLICY_REVISION when changing model weights
        # or toolchain contents in-place under the same name/path.
        names = {"shared_secret", "github_private_key", "data_dir"}
        material = settings.model_dump_json(exclude=names)
        digest = hashlib.sha256(material.encode())
        for path in sorted(Path(__file__).parent.glob("*.py")):
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
        self.policy_fingerprint = digest.hexdigest()

    def lock(self, repository: str, number: int) -> asyncio.Lock:
        return self.locks[f"{repository}:{number}"]

    def start(self) -> None:
        self.workers = [asyncio.create_task(self._worker()) for _ in range(self.settings.workers)]
        for task in self.workers:
            task.add_done_callback(self._worker_finished)

    def _worker_finished(self, task: asyncio.Task[None]) -> None:
        if not task.cancelled() and (error := task.exception()) is not None:
            logging.getLogger(__name__).error("Review worker stopped: %s", type(error).__name__)

    def healthy(self) -> bool:
        return bool(self.workers) and all(not task.done() for task in self.workers)

    async def stop(self) -> None:
        self.stopping = True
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
                        coverage_required=self.settings.coverage_required,
                        minimum_diff_coverage=self.settings.minimum_diff_coverage,
                    )
                    decision = await agent.run()
                    # Cleanup must succeed before a passing result can be published.
                    await release_execution()
                    execution_released = True
                    decision.artifacts.append(
                        f"{self.settings.public_url.rstrip('/')}/v1/runs/{run_id}/audit"
                    )
                    await self.store.update(run_id, result=decision.model_dump_json())
                async with self.lock(run["repository"], run["pr_number"]):
                    current = await self.store.get(run_id)
                    if current is None or current["status"] == "cancelled":
                        return
                    await self.store.update(run_id, status="publishing")
                    # Publishing stored results, not fresh model output, makes retries reproducible.
                    redacted = self.store.redactor.value(decision.model_dump())
                    publication = await self.github.publish(
                        run_id, context, ReviewDecision.model_validate(redacted)
                    )
                    await self.store.audit(run_id, "published", publication)
                    await self.store.update(
                        run_id, status="completed", publication=json.dumps(publication), error=None
                    )
        except StaleHeadError:
            await self.store.audit(run_id, "cancelled", {"reason": "Authoritative head changed"})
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
