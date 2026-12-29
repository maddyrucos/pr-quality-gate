"""Opt-in pilot worker: pinned static/LLM advice, never execution or publication."""

import asyncio
import logging
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import httpx
import psycopg
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

from .analysis import analyze_test_diff
from .github import GitHubError, StaleHeadError
from .llm import LLMClient, LLMError
from .redaction import Redactor
from .review_profile import require_hosted_diff_environment
from .saas_github import ScopedGitHub
from .saas_queue import Lease, PostgresQueue, ReviewRequest

log = logging.getLogger(__name__)
_SCOPE = {
    "syntax": "not_run", "tests": "not_run", "coverage": "not_run", "ci": "not_verified",
    "merge_decision": "not_provided",
}


class WorkerSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    database_url: SecretStr = Field(min_length=1)
    app_id: str = Field(pattern=r"^[1-9][0-9]{0,18}$")
    private_key: SecretStr = Field(min_length=1)
    allowed_installations: tuple[int, ...] = Field(min_length=1)
    llm_base_url: str
    llm_model: str = Field(min_length=1, max_length=200)
    review_mode: Literal["diff"] = Field(default="diff", frozen=True)
    llm_api_key: SecretStr = SecretStr("")
    llm_data_transfer_approved: bool
    timeout_seconds: int = Field(default=180, ge=10, le=1800)
    max_attempts: int = Field(default=3, ge=1, le=5)
    poll_seconds: float = Field(default=2, gt=0, le=60)

    @model_validator(mode="after")
    def safe_config(self) -> "WorkerSettings":
        if not self.llm_data_transfer_approved:
            raise ValueError("Pilot code transfer must be explicitly approved")
        if any(type(item) is not int or not 1 <= item <= 2**63 - 1
               for item in self.allowed_installations):
            raise ValueError("Invalid pilot installation allowlist")
        try:
            url = httpx.URL(self.llm_base_url)
            if (not url.host or url.username or url.password or url.query or url.fragment
                    or (url.scheme != "https"
                        and not (url.scheme == "http" and url.host in {"localhost", "127.0.0.1", "::1"}))):
                raise ValueError("Invalid trusted model endpoint")
        except httpx.InvalidURL:
            raise ValueError("Invalid trusted model endpoint") from None
        return self

    @classmethod
    def from_env(cls) -> "WorkerSettings":
        require_hosted_diff_environment(os.environ)
        if os.environ.get("EXECUTION_BACKEND", "unavailable") != "unavailable":
            raise ValueError("Hosted worker does not support execution backends")
        mapping = {
            "database_url": "SAAS_DATABASE_URL",
            "app_id": "SAAS_GITHUB_APP_ID",
            "llm_base_url": "SAAS_LLM_BASE_URL",
            "llm_model": "SAAS_LLM_MODEL",
            "review_mode": "REVIEW_MODE",
            "llm_api_key": "SAAS_LLM_API_KEY",
            "timeout_seconds": "SAAS_WORKER_TIMEOUT_SECONDS",
            "max_attempts": "SAAS_WORKER_MAX_ATTEMPTS",
            "poll_seconds": "SAAS_WORKER_POLL_SECONDS",
        }
        values: dict[str, Any] = {field: os.environ[var] for field, var in mapping.items()
                                  if var in os.environ}
        try:
            if filename := os.environ.get("SAAS_GITHUB_APP_PRIVATE_KEY_PATH"):
                values["private_key"] = Path(filename).read_text()
            values["allowed_installations"] = tuple(
                int(value) for value in os.environ.get("SAAS_ALLOWED_INSTALLATION_IDS", "").split(",")
                if value.strip()
            )
        except (OSError, ValueError):
            raise ValueError("Invalid hosted worker credentials or installation allowlist") from None
        values["llm_data_transfer_approved"] = (
            os.environ.get("SAAS_LLM_DATA_TRANSFER_APPROVED", "").lower() == "true"
        )
        return cls.model_validate(values)


class AdvisoryWorker:
    def __init__(
        self,
        queue: PostgresQueue,
        github_factory: Callable[[ReviewRequest], ScopedGitHub],
        llm_factory: Callable[[], LLMClient],
        redactor: Redactor,
        *,
        allowed_installations: tuple[int, ...],
        timeout_seconds: int = 180,
        max_attempts: int = 3,
    ) -> None:
        if not allowed_installations or not 1 <= timeout_seconds <= 1800:
            raise ValueError("Invalid pilot worker limits")
        self.queue = queue
        self.github_factory = github_factory
        self.llm_factory = llm_factory
        self.redactor = redactor
        self.allowed_installations = allowed_installations
        self.timeout_seconds = timeout_seconds
        self.max_attempts = max_attempts

    async def _review(self, lease: Lease) -> dict[str, Any]:
        item = lease.request
        llm = self.llm_factory()
        if getattr(llm, "security_knowledge_enabled", False):
            raise LLMError("Hosted review profile must be diff")
        github = self.github_factory(item)
        await github.revalidate()
        previous = await asyncio.to_thread(self.queue.prior_review, item)
        context = await github.fetch_context(
            item.repository_name, item.pr_number, item.head_sha,
            previous_head=previous[0] if previous else None,
            previous_base=previous[1] if previous else None,
            previous_fingerprint=previous[2] if previous else None,
        )
        if not context.complete:
            raise GitHubError("PR context incomplete")
        if context.draft or context.head_sha != item.head_sha or context.base_sha != item.base_sha:
            raise StaleHeadError("PR changed")
        # No model tools, shell, sandbox, test runner or external publication.
        weakening = await asyncio.to_thread(analyze_test_diff, context.files)
        fingerprint = context.discussion_fingerprint()
        model_context = context.model_review_context()

        async def verify_current() -> None:
            await github.revalidate()
            if await github.review_identity(item.repository_name, item.pr_number) != (
                item.head_sha, item.base_sha, fingerprint
            ):
                raise StaleHeadError("PR discussion changed")

        await verify_current()
        security = await llm.review("security", model_context)
        await verify_current()
        bug = await llm.review("bug", model_context)
        await verify_current()
        return {
            "type": "advisory", "status": "reviewed", "verification": dict(_SCOPE),
            "head_sha": item.head_sha, "base_sha": item.base_sha,
            "discussion_fingerprint": fingerprint,
            "review_scope": "incremental" if context.review_base_sha else "full",
            "review_base_sha": context.review_base_sha,
            "test_weakening": [finding.model_dump() for finding in weakening],
            "reviews": {"security": security.model_dump(), "bug": bug.model_dump()},
        }

    async def run_once(self) -> bool:
        lease = await asyncio.to_thread(
            self.queue.claim, self.timeout_seconds + 30, self.max_attempts, self.allowed_installations
        )
        if lease is None:
            return False
        try:
            async with asyncio.timeout(self.timeout_seconds):
                report = await self._review(lease)
            # A bounded, redacted result is still confidential repository data.
            outcome = await asyncio.to_thread(
                self.queue.finish, lease, "done", report=self.redactor.value(report)
            )
        except StaleHeadError:
            outcome = await asyncio.to_thread(
                self.queue.finish, lease, "done",
                report={"type": "advisory", "status": "superseded", "verification": dict(_SCOPE)},
            )
        except (GitHubError, LLMError, TimeoutError) as error:
            code = ("github_unavailable" if isinstance(error, GitHubError) else
                    "llm_unavailable" if isinstance(error, LLMError) else "timeout")
            outcome = await self._retry(lease, code)
        except psycopg.Error:
            # Unknown commit outcome; rely on the durable lease and reassess
            # later, not a second completion attempt with ambiguous state.
            raise
        except Exception:
            # Never log raw exception arguments, source, credentials or model IO.
            log.error("Hosted advisory worker failed unexpectedly")
            outcome = await self._retry(lease, "worker_error")
        if not outcome:
            log.warning("Hosted advisory worker lost its lease before completion")
        return True

    async def _retry(self, lease: Lease, code: str) -> bool:
        return await asyncio.to_thread(
            self.queue.retry, lease, error_code=code, max_attempts=self.max_attempts,
            delay_seconds=min(300, 10 * 2 ** (lease.attempt - 1)),
        )


async def serve(settings: WorkerSettings) -> None:
    if settings.review_mode != "diff":
        raise ValueError("Hosted worker supports only REVIEW_MODE=diff")
    queue = PostgresQueue(settings.database_url.get_secret_value(), 1, 1)
    await asyncio.to_thread(queue.initialize)
    key = settings.private_key.get_secret_value()
    api_key = settings.llm_api_key.get_secret_value()
    redactor = Redactor([key, api_key, settings.database_url.get_secret_value()])
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    async with (
        httpx.AsyncClient(base_url="https://api.github.com/", trust_env=False,
                          follow_redirects=False, timeout=30) as gh_http,
        httpx.AsyncClient(base_url=settings.llm_base_url.rstrip("/") + "/", headers=headers,
                          trust_env=False, follow_redirects=False, timeout=60) as lm_http,
    ):
        worker = AdvisoryWorker(
            queue,
            lambda job: ScopedGitHub(settings.app_id, key, gh_http, job),
            lambda: LLMClient(lm_http, settings.llm_model, redactor, retries=0),
            redactor, allowed_installations=settings.allowed_installations,
            timeout_seconds=settings.timeout_seconds, max_attempts=settings.max_attempts,
        )
        while True:
            try:
                if not await worker.run_once():
                    await asyncio.sleep(settings.poll_seconds)
            except psycopg.Error:
                log.error("Hosted advisory queue unavailable")
                await asyncio.sleep(settings.poll_seconds)


def main() -> None:
    logging.basicConfig(level=logging.WARNING)
    try:
        asyncio.run(serve(WorkerSettings.from_env()))
    except KeyboardInterrupt:
        return
    except Exception:
        raise SystemExit("Hosted advisory worker startup failed; check trusted configuration") from None


if __name__ == "__main__":
    main()
