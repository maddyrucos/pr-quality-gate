"""Opt-in GitHub Check publication for immutable advisory snapshots.

A transactional outbox records create intent before a single POST. Ambiguous
outcomes are reconciled by external ID, never by blindly creating another check.
"""

import asyncio
import logging
import os
import re
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import psycopg
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, model_validator

from .github import GitHubClient, GitHubError, StaleHeadError
from .models import ReviewResult, Weakening
from .redaction import Redactor
from .review_profile import require_hosted_diff_environment
from .saas_github import ScopedGitHub
from .saas_queue import PostgresQueue, PublicationLease, ReviewRequest

CHECK_NAME = "AI advisory review"
log = logging.getLogger(__name__)


class ScopedCheckPublisher(ScopedGitHub):
    """Separate per-job check-write token; no Contents, Issues or comments writes."""

    def _required_permissions(self) -> dict[str, str]:
        return {"checks": "write", "pull_requests": "read", "issues": "read"}

    async def _request(
        self,
        method: str,
        path: str,
        token: str,
        *,
        params: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
        allow_missing: bool = False,
    ) -> Any:
        base = f"/repos/{self.job.repository_name}"
        mint = f"/app/installations/{self.job.installation_id}/access_tokens"
        allowed_gets = {
            base, base + "/installation", f"{base}/pulls/{self.job.pr_number}",
            f"{base}/commits/{self.job.head_sha}/check-runs",
            f"{base}/issues/{self.job.pr_number}/comments",
            f"{base}/pulls/{self.job.pr_number}/comments",
            f"{base}/pulls/{self.job.pr_number}/reviews",
        }
        # The shared discussion fingerprint may include an explicitly linked
        # issue in the same repository; no other repository or source reads.
        linked_issue = re.fullmatch(re.escape(base) + r"/issues/[1-9][0-9]*", path)
        if not ((method == "GET" and (path in allowed_gets or linked_issue))
                or (method == "POST" and path in {mint, base + "/check-runs"})):
            raise GitHubError("Endpoint is outside advisory publisher scope")
        if method == "POST" and path == base + "/check-runs":
            if (not isinstance(payload, dict) or payload.get("name") != CHECK_NAME
                    or payload.get("head_sha") != self.job.head_sha
                    or payload.get("status") != "completed" or payload.get("conclusion") != "neutral"
                    or not isinstance(payload.get("external_id"), str)
                    or not payload["external_id"].startswith("saas-advisory:")
                    or not isinstance(payload.get("output"), dict)
                    or payload["output"].get("title") != CHECK_NAME):
                raise GitHubError("Only a non-enforcing advisory check may be created")
        # No content reads, PR/comment writes or PATCHes, even if an inherited
        # method is accidentally called. Only create the check with its own token.
        return await GitHubClient._request(
            self, method, path, token, params=params, payload=payload, allow_missing=allow_missing
        )

    def _owned_check(self, item: Any, external_id: str) -> bool:
        return (isinstance(item, dict) and item.get("external_id") == external_id
                and isinstance(item.get("app"), dict)
                and str(item["app"].get("id")) == self.app_id)

    def _validate_check(self, item: dict[str, Any], external_id: str) -> int:
        if (not self._owned_check(item, external_id)
                or item.get("name") != CHECK_NAME or item.get("head_sha") != self.job.head_sha
                or item.get("status") != "completed" or item.get("conclusion") != "neutral"
                or type(item.get("id")) is not int or item["id"] <= 0):
            raise GitHubError("Advisory check identity or conclusion did not match")
        return int(item["id"])

    async def find_check(self, external_id: str) -> int | None:
        token = await self._token(self.job.repository_name)
        path = f"/repos/{self.job.repository_name}/commits/{self.job.head_sha}/check-runs"
        results: list[dict[str, Any]] = []
        seen = 0
        for page in range(1, 21):
            data = await self._request(
                "GET", path, token,
                params={"filter": "all", "check_name": CHECK_NAME, "per_page": 100, "page": page},
            )
            if (not isinstance(data, dict) or type(data.get("total_count")) is not int
                    or not isinstance(data.get("check_runs"), list)):
                raise GitHubError("Invalid check listing")
            items = data["check_runs"]
            seen += len(items)
            results.extend(item for item in items if self._owned_check(item, external_id))
            if len(items) < 100:
                if data["total_count"] > seen or len(results) > 1:
                    raise GitHubError("Incomplete or duplicate advisory check listing")
                return self._validate_check(results[0], external_id) if results else None
        raise GitHubError("Advisory check listing exceeds reconciliation limit")

    async def create_check(self, external_id: str, summary: str) -> int:
        token = await self._token(self.job.repository_name)
        response = await self._request(
            "POST", f"/repos/{self.job.repository_name}/check-runs", token,
            payload={
                "name": CHECK_NAME,
                "head_sha": self.job.head_sha,
                "external_id": external_id,
                "status": "completed",
                # Never emit success/pass/failure. GitHub may regard neutral as
                # passing required checks: this check must never be required.
                "conclusion": "neutral",
                "output": {"title": CHECK_NAME, "summary": summary},
            },
        )
        return self._validate_check(response, external_id)


def _literal(value: str, max_chars: int = 700) -> str:
    """Display untrusted model text only inside a code block, without mentions."""
    safe = "".join(
        char for char in value
        if char in "\n\t" or not unicodedata.category(char).startswith("C")
    )
    return safe.replace("@", "＠").replace("`", "ˋ")[:max_chars]


def advisory_summary(lease: PublicationLease, redactor: Redactor) -> str:
    """Render bounded advisory details; refuse malformed or misleading stored reports."""
    report = lease.report
    expected = {"syntax": "not_run", "tests": "not_run", "coverage": "not_run",
                "ci": "not_verified", "merge_decision": "not_provided"}
    if (not isinstance(report, dict) or report.get("type") != "advisory"
            or report.get("status") != "reviewed" or report.get("verification") != expected
            or report.get("head_sha") != lease.request.head_sha
            or report.get("base_sha") != lease.request.base_sha
            or not isinstance(report.get("discussion_fingerprint"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", report["discussion_fingerprint"])
            or not isinstance(report.get("review_scope"), str)
            or report["review_scope"] not in {"full", "incremental"}):
        raise ValueError("Stored result is not an immutable advisory report")
    review_base = report.get("review_base_sha")
    if ((report["review_scope"] == "incremental" and
         (not isinstance(review_base, str) or not re.fullmatch(r"[0-9a-f]{40}", review_base)))
            or (report["review_scope"] == "full" and review_base is not None)):
        raise ValueError("Invalid stored advisory review scope")
    try:
        reviews = report["reviews"]
        if not isinstance(reviews, dict) or set(reviews) != {"security", "bug"}:
            raise ValueError("Missing review categories")
        security, bug = (
            ReviewResult.model_validate(reviews[kind], strict=True) for kind in ("security", "bug")
        )
        weakening_raw = report["test_weakening"]
        if not isinstance(weakening_raw, list):
            raise ValueError("Invalid weakening evidence")
        weakening = [Weakening.model_validate(item, strict=True) for item in weakening_raw]
    except (KeyError, TypeError, ValidationError):
        raise ValueError("Invalid stored advisory result") from None
    lines = [
        "## AI advisory review (non-enforcing)",
        "**Not a merge gate. No pass or block decision.**",
        "Syntax checks, tests and coverage were not run; CI evidence was not verified.",
        "GitHub can count a neutral check as passing a required status. Do not require this check.",
        "",
        f"Head SHA: `{lease.request.head_sha}`",
        f"Base SHA: `{lease.request.base_sha}`",
        (f"Model review scope: delta since reviewed commit `{review_base}`."
         if review_base else "Model review scope: full PR."),
        "",
        f"Security findings: {len(security.findings)}",
        f"Bug findings: {len(bug.findings)}",
        f"Static test weakening indicators: {len(weakening)}",
        "",
        "These model outputs and static indicators are advisory evidence, not proof of correctness.",
    ]
    detail: list[str] = []
    for kind, review in (("Security", security), ("Bug", bug)):
        detail.extend([f"{kind} summary:", _literal(redactor.text(review.summary))])
        for finding in review.findings[:5]:
            detail.append(_literal(redactor.text(
                f"{finding.severity}: {finding.file}:{finding.line} — {finding.evidence}"
                f"\nRecommendation: {finding.recommendation}"
            )))
        if len(review.findings) > 5:
            detail.append(f"Additional {kind.lower()} findings omitted from this bounded summary.")
    for item in weakening[:5]:
        detail.append(_literal(redactor.text(f"{item.file}:{item.line} {item.kind}: {item.evidence}")))
    if len(weakening) > 5:
        detail.append("Additional static indicators omitted from this bounded summary.")
    lines.extend(["", "### Advisory details (redacted, untrusted evidence)", "```text",
                  "\n".join(detail), "```"])
    return "\n".join(lines)


class PublisherSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    database_url: SecretStr = Field(min_length=1)
    app_id: str = Field(pattern=r"^[1-9][0-9]{0,18}$")
    private_key: SecretStr = Field(min_length=1)
    allowed_installations: tuple[int, ...] = Field(min_length=1)
    publication_approved: bool
    timeout_seconds: int = Field(default=90, ge=10, le=600)
    max_attempts: int = Field(default=3, ge=1, le=5)
    poll_seconds: float = Field(default=2, gt=0, le=60)

    @model_validator(mode="after")
    def safe_config(self) -> "PublisherSettings":
        if not self.publication_approved:
            raise ValueError("Advisory check publication must be explicitly approved")
        if any(type(item) is not int or not 1 <= item <= 2**63 - 1
               for item in self.allowed_installations):
            raise ValueError("Invalid publication installation allowlist")
        return self

    @classmethod
    def from_env(cls) -> "PublisherSettings":
        require_hosted_diff_environment(os.environ)
        if os.environ.get("EXECUTION_BACKEND", "unavailable") != "unavailable":
            raise ValueError("Hosted publisher does not support execution backends")
        mapping = {
            "database_url": "SAAS_DATABASE_URL",
            "app_id": "SAAS_PUBLISHER_GITHUB_APP_ID",
            "timeout_seconds": "SAAS_PUBLISHER_TIMEOUT_SECONDS",
            "max_attempts": "SAAS_PUBLISHER_MAX_ATTEMPTS",
            "poll_seconds": "SAAS_PUBLISHER_POLL_SECONDS",
        }
        values: dict[str, Any] = {field: os.environ[var] for field,var in mapping.items()
                                  if var in os.environ}
        try:
            if filename := os.environ.get("SAAS_PUBLISHER_GITHUB_PRIVATE_KEY_PATH"):
                values["private_key"] = Path(filename).read_text()
            values["allowed_installations"] = tuple(
                int(value) for value in
                os.environ.get("SAAS_PUBLISHER_ALLOWED_INSTALLATION_IDS", "").split(",")
                if value.strip()
            )
        except (OSError, ValueError):
            raise ValueError("Invalid publisher credentials or installation allowlist") from None
        values["publication_approved"] = (
            os.environ.get("SAAS_ADVISORY_PUBLICATION_APPROVED", "").lower() == "true"
        )
        return cls.model_validate(values)


class AdvisoryPublisher:
    def __init__(
        self, queue: PostgresQueue, github_factory: Callable[[ReviewRequest], ScopedCheckPublisher],
        redactor: Redactor, *, allowed_installations: tuple[int, ...],
        timeout_seconds: int = 90, max_attempts: int = 3,
    ) -> None:
        if not allowed_installations or not 1 <= timeout_seconds <= 600:
            raise ValueError("Invalid publisher limits")
        self.queue = queue
        self.github_factory = github_factory
        self.redactor = redactor
        self.allowed_installations = allowed_installations
        self.timeout_seconds = timeout_seconds
        self.max_attempts = max_attempts

    async def run_once(self) -> bool:
        lease = await asyncio.to_thread(
            self.queue.claim_publication, self.timeout_seconds + 30,
            self.max_attempts, self.allowed_installations,
        )
        if lease is None:
            return False
        attempted = lease.create_attempted
        external_id = "saas-advisory:" + str(lease.job_id)
        try:
            summary = advisory_summary(lease, self.redactor)
            async with asyncio.timeout(self.timeout_seconds):
                github = self.github_factory(lease.request)
                async def verify_current() -> None:
                    await github.revalidate()
                    item = lease.request
                    if await github.review_identity(item.repository_name, item.pr_number) != (
                        item.head_sha, item.base_sha, lease.report["discussion_fingerprint"]
                    ):
                        raise StaleHeadError("PR discussion changed")

                await verify_current()
                check_id = await github.find_check(external_id)
                if check_id is None:
                    if attempted:
                        await self._retry(lease, "reconciliation_pending")
                        return True
                    await verify_current()
                    # A second owner may reconcile, never POST after intent
                    # has been committed, even if the first owner crashes.
                    if not await asyncio.to_thread(self.queue.mark_check_create_attempted, lease):
                        log.warning("Advisory publisher lost lease before create")
                        return True
                    attempted = True
                    check_id = await github.create_check(external_id, summary)
                outcome = await asyncio.to_thread(
                    self.queue.finish_publication, lease, "published", check_run_id=check_id
                )
        except StaleHeadError:
            outcome = await asyncio.to_thread(
                self.queue.finish_publication, lease, "ambiguous" if attempted else "skipped",
                error_code="superseded",
            )
        except ValueError:
            outcome = await asyncio.to_thread(
                self.queue.finish_publication, lease, "ambiguous" if attempted else "failed",
                error_code="invalid_report",
            )
        except (GitHubError, TimeoutError) as error:
            outcome = await self._retry(
                lease, "github_unavailable" if isinstance(error, GitHubError) else "timeout"
            )
        except psycopg.Error:
            raise
        except Exception:
            log.error("Advisory publisher failed unexpectedly")
            outcome = await self._retry(lease, "publisher_error")
        if not outcome:
            log.warning("Advisory publisher lost its lease before completion")
        return True

    async def _retry(self, lease: PublicationLease, code: str) -> bool:
        return await asyncio.to_thread(
            self.queue.retry_publication, lease, max_attempts=self.max_attempts,
            delay_seconds=min(300, 10 * 2 ** (lease.attempt - 1)), error_code=code,
        )


async def serve(settings: PublisherSettings) -> None:
    queue = PostgresQueue(settings.database_url.get_secret_value(), 1, 1)
    await asyncio.to_thread(queue.initialize)
    key = settings.private_key.get_secret_value()
    redactor = Redactor([key, settings.database_url.get_secret_value()])
    async with httpx.AsyncClient(
        base_url="https://api.github.com/", trust_env=False, follow_redirects=False, timeout=30
    ) as gh_http:
        publisher = AdvisoryPublisher(
            queue, lambda item: ScopedCheckPublisher(settings.app_id, key, gh_http, item),
            redactor, allowed_installations=settings.allowed_installations,
            timeout_seconds=settings.timeout_seconds, max_attempts=settings.max_attempts,
        )
        while True:
            try:
                if not await publisher.run_once():
                    await asyncio.sleep(settings.poll_seconds)
            except psycopg.Error:
                log.error("Advisory publication queue unavailable")
                await asyncio.sleep(settings.poll_seconds)


def main() -> None:
    logging.basicConfig(level=logging.WARNING)
    try:
        asyncio.run(serve(PublisherSettings.from_env()))
    except KeyboardInterrupt:
        return
    except Exception:
        raise SystemExit("Advisory publisher startup failed; check trusted configuration") from None


if __name__ == "__main__":
    main()
