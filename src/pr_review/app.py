"""ASGI service. Start one Uvicorn process; job concurrency is managed internally."""

import asyncio
import fcntl
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import IO, Annotated, Any

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse

from .auth import AuthenticationMiddleware
from .config import Settings
from .github import GitHubClient, GitHubError
from .jobs import JobManager
from .llm import LLMClient
from .local_execution import TrustedLocalExecution
from .models import Decision, Event, ReviewDecision
from .redaction import Redactor
from .sandbox import Sandbox, UnavailableSandbox
from .store import QueueFull, ReplayError, Store


def _own_directory(directory: Path) -> IO[str]:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle = (directory / "service.lock").open("w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise RuntimeError(
            "Another service process owns this data directory; use one Uvicorn worker"
        ) from None
    return handle


def create_app(
    settings: Settings | None = None,
    *,
    github: GitHubClient | None = None,
    sandbox: Sandbox | None = None,
    llm_factory: Callable[[], LLMClient] | None = None,
) -> FastAPI:
    config = settings or Settings.from_env()
    redactor = Redactor([config.shared_secret, config.github_private_key])
    store = Store(config.data_dir, redactor)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        ownership = await asyncio.to_thread(_own_directory, config.data_dir)
        try:
            await store.initialize()
            async with (
                httpx.AsyncClient(
                    base_url=config.github_api_url.rstrip("/") + "/",
                    trust_env=False,
                    follow_redirects=False,
                    timeout=30,
                ) as gh_http,
                httpx.AsyncClient(
                    base_url=config.llm_base_url.rstrip("/") + "/",
                    trust_env=False,
                    follow_redirects=False,
                    timeout=60,
                ) as lm_http,
            ):
                gh = github
                if gh is None and config.github_app_id and config.github_private_key:
                    gh = await asyncio.to_thread(
                        GitHubClient, config.github_app_id, config.github_private_key, gh_http
                    )
                factory = llm_factory or (lambda: LLMClient(lm_http, config.llm_model, redactor))
                execution: Sandbox = sandbox or UnavailableSandbox()
                if sandbox is None and gh and config.execution_backend == "trusted_local":
                    execution = TrustedLocalExecution(
                        gh,
                        trusted_authors=config.trusted_pr_authors,
                        repositories=config.allowed_repositories,
                        workspace=await asyncio.to_thread((config.data_dir / "executions").resolve),
                        python=config.local_python,
                        execution_path=config.local_execution_path,
                        timeout_seconds=config.local_timeout_seconds,
                        memory_mb=config.local_memory_mb,
                        typescript_module=config.local_typescript_module,
                        node=config.local_node_bin,
                        gofmt=config.local_gofmt_bin,
                    )
                manager = (
                    JobManager(store, gh, execution, factory, config)
                    if gh
                    else None
                )
                app.state.manager, app.state.github = manager, gh
                if manager:
                    manager.start()
                try:
                    yield
                finally:
                    if manager:
                        await manager.stop()
        finally:
            ownership.close()

    app = FastAPI(
        title="Local PR Review Agent",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(AuthenticationMiddleware, settings=config)
    app.state.store = store

    @app.get("/healthz")
    async def health() -> dict[str, Any]:
        if app.state.manager and not app.state.manager.healthy():
            raise HTTPException(
                503, "Review worker unavailable; inspect service logs and audit storage"
            )
        return {
            "status": "ok",
            "phase": 1,
            "github_configured": bool(app.state.github),
            "sandbox": config.execution_backend if sandbox is None else "injected",
        }

    @app.post("/v1/events", status_code=202)
    async def event(payload: Event, request: Request) -> dict[str, Any]:
        if payload.repository not in config.allowed_repositories:
            raise HTTPException(403, "Repository is not allowlisted")
        manager = app.state.manager
        if manager is None:
            raise HTTPException(503, "GitHub App credentials are not configured")
        if not manager.healthy():
            raise HTTPException(503, "Review worker unavailable")
        # Serializing authoritative admission prevents reordered deliveries from cancelling a newer head.
        async with manager.lock(payload.repository, payload.pr_number):
            try:
                head, base, fingerprint = await app.state.github.review_identity(payload.repository, payload.pr_number)
                if payload.head_sha != head:
                    raise HTTPException(409, "Event head is stale")
                run, created, cancelled = await store.enqueue(
                    payload, request.state.delivery, request.state.body_digest, config.max_queue, base,
                    fingerprint, manager.policy_fingerprint
                )
                # The PR lock fences publishing and guarantees 202 is returned only
                # after the App-owned head check is no longer a completed success.
                # A replay of an old delivery must never invalidate a newer check.
                if (run["status"] in {"queued", "running", "publishing"}
                    and (run["head_sha"], run["base_sha"], run["fingerprint"])
                    == (head, base, fingerprint)
                    and run["policy_fingerprint"] == manager.policy_fingerprint):
                    check_id = await app.state.github.mark_pending(
                        payload.repository, payload.pr_number, head, base, fingerprint
                    )
                    await store.audit(run["id"], "pending_check", {"check_id": check_id})
            except GitHubError:
                raise HTTPException(503, "GitHub authentication/context unavailable") from None
            except ReplayError:
                raise HTTPException(409, "Delivery ID reused with different content") from None
            except QueueFull:
                raise HTTPException(503, "Queue is full; retry later") from None
        for run_id in cancelled:
            await manager.cancel(run_id)
        manager.wakeup.set()
        return {
            "run_id": run["id"],
            "status": run["status"],
            "duplicate": not created,
            "audit_url": f"/v1/runs/{run['id']}/audit",
        }

    @app.get("/v1/runs/{run_id}")
    async def get_run(run_id: str) -> dict[str, Any]:
        row = await store.get(run_id)
        if not row:
            raise HTTPException(404, "Run not found")
        return row

    @app.get("/v1/runs/{run_id}/verify")
    async def verify_run(run_id: str) -> dict[str, Any]:
        """Fresh, authenticated final check of the admitted generation, not an old check run."""
        row = await store.get(run_id)
        manager = app.state.manager
        if row is None:
            raise HTTPException(404, "Run not found")
        if manager is None or not manager.healthy():
            raise HTTPException(503, "Review worker unavailable")
        async with manager.lock(row["repository"], row["pr_number"]):
            current = await store.find(row["repository"], row["pr_number"], row["head_sha"])
            if (
                current is None or current["id"] != run_id or current["status"] != "completed"
                or not current["publication"] or not current["result"]
                or ReviewDecision.model_validate_json(current["result"]).decision != Decision.PASS
                or current["policy_fingerprint"] != manager.policy_fingerprint
            ):
                raise HTTPException(409, "Run is not the current published PASS")
            try:
                identity = await app.state.github.review_identity(row["repository"], row["pr_number"])
            except GitHubError:
                raise HTTPException(409, "Cannot verify the current PR identity") from None
            if identity != (current["head_sha"], current["base_sha"], current["fingerprint"]):
                raise HTTPException(409, "PR context changed since review")
            return {"verified": True, "run_id": run_id}

    @app.get("/v1/runs/{run_id}/audit", response_class=PlainTextResponse)
    async def audit(run_id: str) -> str:
        if not await store.get(run_id):
            raise HTTPException(404, "Run not found")
        import json

        return "".join(json.dumps(item) + "\n" for item in await store.audit_events(run_id))

    @app.get("/v1/runs")
    async def find_run(
        repository: str,
        pr_number: Annotated[int, Query(gt=0)],
        head_sha: Annotated[str, Query(pattern=r"^[0-9a-f]{40}$")],
    ) -> dict[str, Any]:
        row = await store.find(repository, pr_number, head_sha)
        if not row:
            raise HTTPException(404, "Run not found")
        return row

    return app
