"""Hosted worker integration: real PG, mocked GitHub and model HTTP, no publication."""

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from pydantic import ValidationError

pytest.importorskip("psycopg")

from dataclasses import replace  # noqa: E402

import psycopg  # noqa: E402
from psycopg.rows import dict_row  # noqa: E402
from test_github import BASE, HEAD, OTHER, REPO, FakeGitHub  # noqa: E402
from test_saas_ingress import SECRET, headers, payload  # noqa: E402
from test_saas_postgres import request  # noqa: E402

from pr_review.llm import LLMClient  # noqa: E402
from pr_review.redaction import Redactor  # noqa: E402
from pr_review.saas_app import SaaSSettings, create_app  # noqa: E402
from pr_review.saas_github import ScopedGitHub  # noqa: E402
from pr_review.saas_queue import PostgresQueue  # noqa: E402
from pr_review.saas_worker import AdvisoryWorker, WorkerSettings  # noqa: E402


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


class HostedGitHub(FakeGitHub):
    def __init__(self):
        super().__init__()
        self.installation_id = 7
        self.repository_id = 22
        self.pr_id = 44
        self.base = BASE
        self.state = "open"
        self.draft = False
        self.token_permission = "read"
        self.suspended = False

    def __call__(self, req):
        path = req.url.path
        if path.endswith("/installation"):
            self.requests.append(req)
            assert req.headers["Authorization"].startswith("Bearer ey")
            return httpx.Response(200, json={
                "id": self.installation_id,
                "suspended_at": "yesterday" if self.suspended else None,
            })
        if path.endswith("/access_tokens"):
            self.requests.append(req)
            assert req.method == "POST"
            assert json.loads(req.content) == {
                "repository_ids": [22],
                "permissions": {"contents": "read", "pull_requests": "read", "issues": "read"},
            }
            return httpx.Response(201, json={
                "token": "installation-secret",
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "permissions": {"contents": self.token_permission, "pull_requests": "read",
                                "issues": "read", "metadata": "read"},
                "repositories": [{"id": 22}],
            })
        assert req.headers["Authorization"] == "Bearer installation-secret"
        if path == f"/repos/{REPO}":
            self.requests.append(req)
            return httpx.Response(200, json={"id": self.repository_id, "full_name": REPO})
        if path.endswith("/pulls/1"):
            self.requests.append(req)
            return httpx.Response(200, json={
                "id": self.pr_id, "number": 1, "state": self.state, "draft": self.draft,
                "head": {"sha": self.head, "repo": {"full_name": REPO}},
                "base": {"sha": self.base, "repo": {"id": 22}},
                "user": {"login": "contributor"},
                "title": "Change", "body": self.body, "changed_files": len(self.files),
            })
        assert req.method == "GET"
        return super().__call__(req)


class FakeModel:
    def __init__(self, *, failure=False, after_call=None):
        self.calls = []
        self.failure = failure
        self.after_call = after_call

    def __call__(self, req):
        content = json.loads(req.content)
        assert req.url.path == "/v1/chat/completions"
        assert "tools" not in content
        assert "installation-secret" not in req.content.decode()
        assert "repository data" in content["messages"][0]["content"].lower()
        assert content["response_format"]["type"] == "json_schema"
        self.calls.append(content)
        if self.after_call:
            self.after_call()
        if self.failure:
            return httpx.Response(500)
        return httpx.Response(200, json={"choices": [{
            "finish_reason": "stop",
            "message": {"role": "assistant", "content": json.dumps({
                "findings": [], "summary": "Reviewed source; sk-" + "x"*24,
            })},
        }]})


def job(installation=7):
    return replace(
        request(tenant=installation, repo=22), repository_name=REPO, pr_number=1, pr_id=44,
        head_sha=HEAD, base_sha=BASE,
    )


def stored(db):
    with psycopg.connect(db, row_factory=dict_row) as conn:
        return conn.execute(
            "SELECT status, result, error_code, attempt_count FROM saas_webhook_jobs"
        ).fetchone()


async def run_worker(queue, github, model, key, *, attempts=2):
    redactor = Redactor([key, "installation-secret"])
    async with (
        httpx.AsyncClient(base_url="https://api.github.com/", transport=httpx.MockTransport(github),
                          trust_env=False) as gh_http,
        httpx.AsyncClient(base_url="https://model.example/v1/", transport=httpx.MockTransport(model),
                          trust_env=False) as lm_http,
    ):
        worker = AdvisoryWorker(
            queue, lambda item: ScopedGitHub("123", key, gh_http, item),
            lambda: LLMClient(lm_http, "pilot", redactor, retries=0),
            redactor, allowed_installations=(7,), timeout_seconds=30, max_attempts=attempts,
        )
        return await worker.run_once()


async def test_webhook_to_advisory_result(db, key):
    cfg = SaaSSettings(webhook_secret=SECRET, database_url=db)
    data = payload()
    data["number"] = 1
    data["installation"]["id"] = 7
    data["repository"] = {"id": 22, "full_name": REPO}
    data["pull_request"].update(id=44, number=1, head={"sha": HEAD},
                                base={"sha": BASE, "repo": {"id": 22}})
    body = json.dumps(data).encode()
    with TestClient(create_app(cfg)) as client:
        assert client.post("/webhooks/github", content=body, headers=headers(body)).status_code == 202
    queue = PostgresQueue(db, 100, 100)
    github, model = HostedGitHub(), FakeModel()
    github.comments = [{"id": 51, "body": "Please review authorization", "user": {"login": "reviewer"}}]
    assert await run_worker(queue, github, model, key)
    assert "Please review authorization" in model.calls[0]["messages"][1]["content"]
    row = stored(db)
    assert row["status"] == "done"
    report = row["result"]
    assert report["type"] == "advisory" and report["status"] == "reviewed"
    assert report["verification"] == {
        "syntax": "not_run", "tests": "not_run", "coverage": "not_run",
        "ci": "not_verified", "merge_decision": "not_provided",
    }
    assert set(report["reviews"]) == {"security", "bug"}
    assert "[REDACTED]" in report["reviews"]["security"]["summary"]
    assert report["base_sha"] == BASE and report["head_sha"] == HEAD
    assert len(model.calls) == 2
    assert len([r for r in github.requests if r.method == "POST"]) == 1
    assert not any("check-runs" in r.url.path for r in github.requests)
    assert all(r.method == "GET" for r in github.requests if "comments" in r.url.path)
    assert any("comments" in r.url.path for r in github.requests)
    assert not await run_worker(queue, github, model, key)


@pytest.mark.parametrize("setting,value", [
    ("installation_id", 99), ("repository_id", 99), ("pr_id", 99),
    ("head", OTHER), ("base", OTHER), ("state", "closed"), ("draft", True),
    ("suspended", True),
])
async def test_stale_or_unauthorized_jobs_never_reach_model(db, key, setting, value):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    queue.enqueue(job())
    github, model = HostedGitHub(), FakeModel()
    setattr(github, setting, value)
    assert await run_worker(queue, github, model, key)
    row = stored(db)
    assert row["status"] == "done" and row["result"]["status"] == "superseded"
    assert not model.calls
    if setting in ("installation_id", "suspended"):
        assert not any(req.method == "POST" for req in github.requests)


async def test_change_during_inference_discards_advice(db, key):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    queue.enqueue(job())
    github = HostedGitHub()
    model = FakeModel(after_call=lambda: setattr(github, "head", OTHER))
    assert await run_worker(queue, github, model, key)
    assert len(model.calls) == 1
    assert stored(db)["result"]["status"] == "superseded"
    assert "reviews" not in stored(db)["result"]


async def test_overprivileged_token_is_rejected(db, key):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    queue.enqueue(job())
    github, model = HostedGitHub(), FakeModel()
    github.token_permission = "write"
    await run_worker(queue, github, model, key)
    assert stored(db)["error_code"] == "github_unavailable"
    assert not model.calls


async def test_retry_exhaustion_and_no_unapproved_tenant_fetch(db, key):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    queue.enqueue(job(installation=99))
    github, model = HostedGitHub(), FakeModel()
    assert not await run_worker(queue, github, model, key)
    assert not github.requests and not model.calls
    queue.enqueue(job())
    model.failure = True
    assert await run_worker(queue, github, model, key)
    with psycopg.connect(db, row_factory=dict_row) as conn:
        row = conn.execute("SELECT status, attempt_count, error_code FROM saas_webhook_jobs "
                           "WHERE installation_id=7").fetchone()
        assert row == {"status": "queued", "attempt_count": 1, "error_code": "llm_unavailable"}
        conn.execute("UPDATE saas_webhook_jobs SET available_at=clock_timestamp() WHERE installation_id=7")
    assert await run_worker(queue, github, model, key)
    with psycopg.connect(db, row_factory=dict_row) as conn:
        row = conn.execute("SELECT status, attempt_count, result, error_code FROM saas_webhook_jobs "
                           "WHERE installation_id=7").fetchone()
        assert row == {"status": "failed", "attempt_count": 2, "result": None,
                       "error_code": "llm_unavailable"}
    assert not await run_worker(queue, github, model, key)


def test_worker_config_requires_opt_in_and_safe_endpoint(key):
    cfg = dict(database_url="unused", app_id="1", private_key=key,
               allowed_installations=(7,), llm_model="pilot", llm_base_url="https://example.test/v1",
               llm_data_transfer_approved=True)
    assert WorkerSettings(**cfg).allowed_installations == (7,)
    for patch in (
        {"llm_data_transfer_approved": False},
        {"allowed_installations": ()},
        {"llm_base_url": "http://example.test/v1"},
        {"llm_base_url": "https://user:password@example.test/v1"},
    ):
        with pytest.raises(ValidationError):
            WorkerSettings(**(cfg | patch))


async def test_discussion_changes_during_review_discard_result(db, key):
    queue = PostgresQueue(db,10,10)
    queue.initialize()
    queue.enqueue(job())
    github = HostedGitHub()

    def change_discussion():
        github.comments.append({"id": 42,"body":"New review concern","user":{"login":"reviewer"}})

    model = FakeModel(after_call=change_discussion)
    assert await run_worker(queue,github,model,key)
    assert len(model.calls) == 1
    assert stored(db)["result"]["status"] == "superseded"


@pytest.mark.parametrize("prior_has_finding", [False, True])
async def test_incremental_hosted_review_uses_scoped_checkpoint(db, key, prior_has_finding):
    queue = PostgresQueue(db,10,10)
    queue.initialize()
    queue.enqueue(job())
    assert await run_worker(queue,HostedGitHub(),FakeModel(),key)
    if prior_has_finding:
        # Simulate a valid prior report with an unresolved finding on the
        # unchanged original source; an incremental view would hide it.
        with psycopg.connect(db) as conn:
            conn.execute(
                """UPDATE saas_webhook_jobs SET result=jsonb_set(result,'{reviews,security,findings}',
                   '[{"file":"module.py","line":1,"severity":"low","confidence":0.95,
                     "evidence":"Synthetic unresolved defect","recommendation":"Fix original source"}]'::jsonb)"""
            )

    class IncrementalGitHub(HostedGitHub):
        def __init__(self):
            super().__init__()
            self.head = OTHER
            self.files.append({"filename":"delta.py","status":"added","patch":"@@ -0,0 +1 @@\n+y = 3"})
            self.snapshots[("module.py",OTHER)] = "x = 2\n"
            self.snapshots[("delta.py",OTHER)] = "y = 3\n"

        def __call__(self, req):
            if req.url.path.endswith(f"/compare/{HEAD}...{OTHER}"):
                self.requests.append(req)
                return httpx.Response(200,json={
                    "merge_base_commit":{"sha":HEAD},"files":[self.files[1]],
                })
            return super().__call__(req)

    next_job = replace(job(),head_sha=OTHER)
    queue.enqueue(next_job)
    model = FakeModel()
    assert await run_worker(queue,IncrementalGitHub(),model,key)
    assert len(model.calls) == 2
    for call in model.calls:
        ctx = json.loads(call["messages"][1]["content"])["untrusted_pr"]
        assert set(item["path"] for item in ctx["files"]) == ({"module.py","delta.py"} if prior_has_finding else {"delta.py"})
    with psycopg.connect(db,row_factory=dict_row) as conn:
        result = conn.execute("SELECT result FROM saas_webhook_jobs WHERE head_sha=%s",(OTHER,)).fetchone()["result"]
        assert result["review_scope"] == ("full" if prior_has_finding else "incremental")
        assert result["review_base_sha"] == (None if prior_has_finding else HEAD)
