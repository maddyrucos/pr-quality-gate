"""Separate, ingress-only GitHub App ASGI entrypoint (no PR code execution)."""

import asyncio
import hashlib
import hmac
import os
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Protocol
from uuid import UUID

import psycopg
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, model_validator

from .review_profile import require_hosted_diff_environment
from .saas_queue import (
    Admission,
    DeliveryConflict,
    PostgresQueue,
    QueueCapacity,
    ReviewRequest,
)

PositiveID = Annotated[int, Field(strict=True, gt=0, le=2**63 - 1)]
SHA = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$", max_length=40)]
_ACTIONS = {"opened", "reopened", "synchronize", "ready_for_review"}


class SaaSSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    webhook_secret: SecretStr = Field(min_length=32)
    database_url: SecretStr = Field(min_length=1)
    max_body_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=25 * 1024 * 1024)
    max_queue: int = Field(default=10000, ge=1, le=1000000)
    max_per_installation: int = Field(default=100, ge=1)

    @model_validator(mode="after")
    def check_limits(self) -> "SaaSSettings":
        if self.max_per_installation > self.max_queue:
            raise ValueError("Installation limit must not exceed overall queue limit")
        return self

    @classmethod
    def from_env(cls) -> "SaaSSettings":
        # Fail closed if someone tries to combine hosted ingress with the
        # legacy local execution environment. This app never imports it.
        require_hosted_diff_environment(os.environ)
        if os.environ.get("EXECUTION_BACKEND", "unavailable") != "unavailable":
            raise ValueError("Hosted ingress does not support execution backends")
        keys = {
            "webhook_secret": "GITHUB_WEBHOOK_SECRET",
            "database_url": "SAAS_DATABASE_URL",
            "max_body_bytes": "SAAS_MAX_BODY_BYTES",
            "max_queue": "SAAS_MAX_QUEUE",
            "max_per_installation": "SAAS_MAX_PER_INSTALLATION",
        }
        return cls.model_validate({key: os.environ[var] for key, var in keys.items()
                                   if var in os.environ})


class _Identity(BaseModel):
    id: PositiveID


class _Repository(_Identity):
    full_name: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", max_length=201)


class _Head(BaseModel):
    sha: SHA


class _Base(_Head):
    repo: _Identity


class _PullRequest(_Identity):
    number: PositiveID
    head: _Head
    base: _Base
    state: str
    draft: bool = Field(strict=True)


class _Envelope(BaseModel):
    action: str
    number: PositiveID
    installation: _Identity
    repository: _Repository
    pull_request: _PullRequest

    @model_validator(mode="after")
    def consistent_identity(self) -> "_Envelope":
        if (self.number != self.pull_request.number
                or self.repository.id != self.pull_request.base.repo.id
                or any(part in (".", "..") for part in self.repository.full_name.split("/"))):
            raise ValueError("Inconsistent PR identity")
        return self


class Queue(Protocol):
    def initialize(self) -> None: ...
    def healthy(self) -> None: ...
    def enqueue(self, request: ReviewRequest) -> Admission: ...


def _header(request: Request, name: str) -> str:
    values = request.headers.getlist(name)
    if len(values) != 1:
        raise HTTPException(400, "Invalid webhook headers")
    return values[0]


async def _body(request: Request, limit: int) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(413, "Webhook payload too large")
        body.extend(chunk)
    return bytes(body)


def create_app(settings: SaaSSettings | None = None, *, queue: Queue | None = None) -> FastAPI:
    config = settings or SaaSSettings.from_env()
    q = queue if queue is not None else PostgresQueue(
        config.database_url.get_secret_value(), config.max_queue, config.max_per_installation
    )
    secret = config.webhook_secret.get_secret_value().encode()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            await asyncio.to_thread(q.initialize)
        except psycopg.Error:
            raise RuntimeError("Hosted ingress database initialization failed") from None
        yield

    app = FastAPI(title="PR Quality Gate hosted ingress", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    async def health() -> dict[str, str]:
        try:
            await asyncio.to_thread(q.healthy)
        except psycopg.Error:
            raise HTTPException(503, "Queue unavailable") from None
        return {"status": "ok", "mode": "ingress_only"}

    @app.post("/webhooks/github", status_code=202)
    async def webhook(request: Request) -> dict[str, str | bool]:
        signature = _header(request, "x-hub-signature-256")
        if not re.fullmatch(r"sha256=[0-9a-f]{64}", signature):
            raise HTTPException(401, "Invalid webhook signature")
        body = await _body(request, config.max_body_bytes)
        expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise HTTPException(401, "Invalid webhook signature")

        event = _header(request, "x-github-event")
        delivery = _header(request, "x-github-delivery")
        try:
            delivery_id = UUID(delivery)
            if str(delivery_id) != delivery.lower():
                raise ValueError("Noncanonical delivery ID")
        except ValueError:
            raise HTTPException(400, "Invalid delivery ID") from None
        if event != "pull_request":
            return {"status": "ignored"}

        # Parse only after signature verification, retaining no body, title,
        # actor details or other potentially sensitive PR contents.
        try:
            envelope = _Envelope.model_validate_json(body)
        except ValidationError:
            raise HTTPException(400, "Invalid pull request payload") from None
        pr = envelope.pull_request
        if envelope.action not in _ACTIONS or pr.state != "open" or pr.draft:
            return {"status": "ignored"}
        job = ReviewRequest(
            delivery_id=delivery_id, body_digest=hashlib.sha256(body).hexdigest(),
            installation_id=envelope.installation.id, repository_id=envelope.repository.id,
            repository_name=envelope.repository.full_name, pr_number=pr.number, pr_id=pr.id,
            head_sha=pr.head.sha, base_sha=pr.base.sha, action=envelope.action,
        )
        try:
            admitted = await asyncio.to_thread(q.enqueue, job)
        except DeliveryConflict:
            raise HTTPException(409, "Delivery ID reused with different body") from None
        except QueueCapacity:
            raise HTTPException(503, "Queue capacity exceeded") from None
        except psycopg.Error:
            raise HTTPException(503, "Queue unavailable") from None
        return {"status": "accepted", "job_id": str(admitted.job_id),
                "duplicate": admitted.duplicate}

    return app
