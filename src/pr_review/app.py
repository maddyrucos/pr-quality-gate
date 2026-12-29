"""ASGI service. Start one Uvicorn process; job concurrency is managed internally."""

import asyncio
import fcntl
import os
import stat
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
from .models import Event, ReviewDecision
from .redaction import Redactor
from .sandbox import Sandbox, UnavailableSandbox
from .store import QueueFull, ReplayError, Store


def _own_directory(directory: Path) -> IO[str]:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = directory.stat()
    if directory.is_symlink() or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise RuntimeError("Data directory must be private and operator-owned (0700)")
    fd = os.open(directory / "service.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,0o600)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise RuntimeError("Service lock must be a regular file")
    handle = os.fdopen(fd,"w")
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
    review_profile = config.review_profile
    redactor = Redactor([config.shared_secret, config.github_private_key, *config.repository_secrets.values()])
    store = Store(config.data_dir, redactor)

    async def retain_evidence() -> None:
        while True:
            await asyncio.sleep(config.reconcile_seconds)
            await store.prune_sensitive(config.audit_retention_days)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        ownership = await asyncio.to_thread(_own_directory, config.data_dir)
        retention_task: asyncio.Task[None] | None = None
        try:
            await store.initialize()
            await store.prune_sensitive(config.audit_retention_days)
            retention_task = asyncio.create_task(retain_evidence())
            app.state.retention_task = retention_task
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
                factory = llm_factory or (
                    lambda: LLMClient(
                        lm_http, config.llm_model, redactor,
                        security_knowledge_enabled=review_profile.security_knowledge_enabled,
                    )
                )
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
                    manager.reconcile_degraded = await store.has_reconciliation_errors()
                    manager.start()
                try:
                    yield
                finally:
                    if manager:
                        await manager.stop()
        finally:
            if retention_task is not None:
                retention_task.cancel()
                await asyncio.gather(retention_task, return_exceptions=True)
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
        if app.state.retention_task.done():
            raise HTTPException(503, "Evidence retention worker unavailable")
        if await store.has_reconciliation_errors():
            raise HTTPException(503, "Unresolved prior PASS publication or withdrawal")
        if app.state.manager and not app.state.manager.healthy():
            raise HTTPException(
                503, "Review worker unavailable; inspect service logs and audit storage"
            )
        return {
            "status": "ok",
            "phase": 1,
            "github_configured": bool(app.state.github),
            "sandbox": config.execution_backend if sandbox is None else "injected",
            "reconcile_degraded": False,
        }

    def authorize_repository(request: Request, repository: str, *, missing: bool = False) -> None:
        scope = request.state.repository_scope
        if repository not in config.allowed_repositories or (scope is not None and scope != repository):
            raise HTTPException(404 if missing else 403, "Run not found" if missing else "Repository is not allowlisted")

    def public_row(row: dict[str, Any]) -> dict[str, Any]:
        # Clients need only a decision and publication marker, not source/model transcripts.
        if config.audit_export:
            return row
        import json
        return {
            **{name: row[name] for name in (
                "id", "repository", "pr_number", "head_sha", "base_sha", "status",
                "created", "updated", "attempts", "error",
            )},
            "result": json.dumps({"decision": ReviewDecision.model_validate_json(row["result"]).decision})
            if row["result"] else None,
            "publication": bool(row["publication"]),
        }

    @app.post("/v1/events", status_code=202)
    async def event(payload: Event, request: Request) -> dict[str, Any]:
        authorize_repository(request, payload.repository)
        manager = app.state.manager
        if manager is None:
            raise HTTPException(503, "GitHub App credentials are not configured")
        if not manager.healthy():
            raise HTTPException(503, "Review worker unavailable")
        # Serializing authoritative admission prevents reordered deliveries from cancelling a newer head.
        async with manager.lock(payload.repository, payload.pr_number):
            try:
                previous = await store.find(payload.repository, payload.pr_number, payload.head_sha)
                try:
                    head, base, fingerprint = await app.state.github.review_identity(payload.repository, payload.pr_number)
                except GitHubError:
                    if previous is not None and manager.possible_pass(previous):
                        await manager.withdraw_run(previous)
                    raise
                if payload.head_sha != head:
                    raise HTTPException(409, "Event head is stale")
                # Invalidate earlier success even if admission is subsequently
                # rejected (e.g. queue full, old delivery replay).
                if previous is not None and manager.possible_pass(previous) and (
                    not manager.is_pass(previous) or
                    (previous["base_sha"],previous["fingerprint"],previous["policy_fingerprint"])
                    != (base,fingerprint,manager.policy_fingerprint)
                ):
                    await manager.withdraw_run(previous)
                run, created, cancelled = await store.enqueue(
                    payload, ((request.state.repository_scope + ":") if request.state.repository_scope else "") + request.state.delivery,
                    request.state.body_digest, config.max_queue, base,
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
            "audit_url": f"/v1/runs/{run['id']}/audit" if config.audit_export else None,
        }

    @app.get("/v1/runs/{run_id}")
    async def get_run(run_id: str, request: Request) -> dict[str, Any]:
        row = await store.get(run_id)
        if not row:
            raise HTTPException(404, "Run not found")
        authorize_repository(request, row["repository"], missing=True)
        return public_row(row)

    @app.get("/v1/runs/{run_id}/verify")
    async def verify_run(run_id: str, request: Request) -> dict[str, Any]:
        """Fresh, authenticated final check of the admitted generation, not an old check run."""
        row = await store.get(run_id)
        manager = app.state.manager
        if row is None:
            raise HTTPException(404, "Run not found")
        authorize_repository(request, row["repository"], missing=True)
        if manager is None or not manager.healthy():
            raise HTTPException(503, "Review worker unavailable")
        async with manager.lock(row["repository"], row["pr_number"]):
            current = await store.find(row["repository"], row["pr_number"], row["head_sha"])
            if (
                current is None or current["id"] != run_id or current["status"] != "completed"
                or not manager.is_pass(current)
            ):
                raise HTTPException(409, "Run is not the current published PASS")
            try:
                identity = await app.state.github.review_identity(row["repository"], row["pr_number"])
            except GitHubError:
                identity = None
            if (identity != (current["head_sha"], current["base_sha"], current["fingerprint"])
                    or current["policy_fingerprint"] != manager.policy_fingerprint):
                # Immediately invalidate known stale same-head success if possible.
                if identity is None or identity[0] == current["head_sha"]:
                    try:
                        await manager.withdraw_run(current)
                    except GitHubError:
                        manager.reconcile_degraded = True
                raise HTTPException(409, "Cannot verify current PR context; submit a fresh review")
            return {"verified": True, "run_id": run_id}

    @app.get("/v1/runs/{run_id}/audit", response_class=PlainTextResponse)
    async def audit(run_id: str, request: Request) -> str:
        row = await store.get(run_id)
        if not config.audit_export or row is None:
            raise HTTPException(404, "Run not found")
        authorize_repository(request, row["repository"], missing=True)
        if row.get("evidence_pruned"):
            raise HTTPException(410, "Audit evidence expired")
        import json

        return "".join(json.dumps(item) + "\n" for item in await store.audit_events(run_id))

    @app.get("/v1/runs")
    async def find_run(
        request: Request,
        repository: str,
        pr_number: Annotated[int, Query(gt=0)],
        head_sha: Annotated[str, Query(pattern=r"^[0-9a-f]{40}$")],
    ) -> dict[str, Any]:
        authorize_repository(request, repository, missing=True)
        row = await store.find(repository, pr_number, head_sha)
        if not row:
            raise HTTPException(404, "Run not found")
        return public_row(row)

    return app
