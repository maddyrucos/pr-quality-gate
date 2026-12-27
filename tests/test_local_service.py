"""HTTP-to-decision smoke using real local Python; GitHub and LLM stay mocked."""

import json

import httpx
import pytest
from pydantic import ValidationError
from test_local_execution import snapshot
from test_service import SECRET, FakeGitHub, FakeLLM, headers, submit, wait_status

from pr_review.app import create_app
from pr_review.config import Settings
from pr_review.local_execution import TrustedLocalExecution


class SnapshotGitHub(FakeGitHub):
    def __init__(self, mode):
        super().__init__()
        self.mode = mode
        self.exports = 0

    async def review_identity(self, repository, number):
        head, base = await self.current_identity(repository, number)
        ctx = await self.fetch_context(repository, number, head)
        return head, base, ctx.discussion_fingerprint()

    async def fetch_context(self, repository, number, expected, **kwargs):
        ctx = await super().fetch_context(repository, number, expected, **kwargs)
        ctx.author = "outsider" if self.mode == "untrusted" else "maintainer"
        ctx.head_repository = "fork/repo" if self.mode == "fork" else repository
        if self.mode == "syntax":
            ctx.files[0].after = "def broken(:\n"
        elif self.mode == "tests":
            ctx.files[0].after = "def widget():\n    return 2\n"
        return ctx

    async def export_snapshot(self, ctx):
        self.exports += 1
        return snapshot({file.path: file.after for file in ctx.files})


@pytest.mark.parametrize(
    "mode,decision",
    [
        ("clean", "pass"),
        ("syntax", "block"),
        ("tests", "block"),
        ("fork", "block"),
        ("untrusted", "block"),
    ],
)
async def test_real_local_http_job_decision_audit_and_cleanup(tmp_path, mode, decision):
    config = Settings(
        shared_secret=SECRET,
        allowed_repositories=["org/repo"],
        data_dir=tmp_path,
        execution_backend="trusted_local",
        trusted_local_acknowledge_unisolated=True,
        audit_export=True,
        trusted_pr_authors=["maintainer"],
    )
    gh, llm = SnapshotGitHub(mode), FakeLLM()
    app = create_app(config, github=gh, llm_factory=lambda: llm)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            base_url="http://agent.internal", transport=httpx.ASGITransport(app=app)
        ) as client:
            assert (await client.get("/healthz")).json()["sandbox"] == "trusted_local"
            response = await submit(client)
            assert response.status_code == 202
            run_id = response.json()["run_id"]
            row = await wait_status(app.state.store, run_id)
            assert json.loads(row["result"])["decision"] == decision
            runner = app.state.manager.sandbox
            assert isinstance(runner, TrustedLocalExecution)
            assert not runner.snapshots and not runner.active
            assert not runner.workspace.exists() or not list(runner.workspace.iterdir())
            audit_path = f"/v1/runs/{run_id}/audit"
            audit_response = await client.get(
                audit_path,
                headers=headers(target=audit_path, method="GET", delivery="audit-delivery"),
            )
            assert audit_response.status_code == 200
            evidence = [json.loads(line) for line in audit_response.text.splitlines()]
            assert any(item["kind"] == "execution" for item in evidence)
            assert len(gh.publications) == 1
            if mode == "clean":
                assert {"security", "bug"} <= set(llm.calls)
                assert "1 passed" in audit_response.text
                assert "snapshot_digest" in audit_response.text
                # Same delivery does not cause a second test execution or publication.
                assert (await submit(client)).json()["duplicate"]
                assert gh.exports == 1
            else:
                assert "security" not in llm.calls and "bug" not in llm.calls
            if mode in {"fork", "untrusted"}:
                assert gh.exports == 0


@pytest.mark.parametrize(
    "values",
    [
        {"trusted_pr_authors": []},
        {"trusted_local_acknowledge_unisolated": False},
        {"trusted_pr_authors": [" "]},
        {"local_python": "python"},
        {"local_execution_path": ".:/bin"},
        {"local_node_bin": "node"},
        {"local_timeout_seconds": 0},
    ],
)
def test_local_configuration_rejects_missing_trust_or_unsafe_paths(values):
    parameters = dict(
        shared_secret=SECRET,
        allowed_repositories=["org/repo"],
        execution_backend="trusted_local",
        trusted_local_acknowledge_unisolated=True,
        audit_export=True,
        trusted_pr_authors=["maintainer"],
    )
    parameters.update(values)
    with pytest.raises(ValidationError):
        Settings(**parameters)


def test_local_env_mapping_and_default_fail_closed(monkeypatch):
    monkeypatch.setenv("AGENT_SHARED_SECRET", SECRET)
    monkeypatch.setenv("AGENT_ALLOWED_REPOSITORIES", "org/repo")
    monkeypatch.delenv("EXECUTION_BACKEND", raising=False)
    assert Settings.from_env().execution_backend == "unavailable"
    monkeypatch.setenv("EXECUTION_BACKEND", "trusted_local")
    monkeypatch.setenv("TRUSTED_PR_AUTHORS", "alice, bob")
    monkeypatch.setenv("TRUSTED_LOCAL_ACKNOWLEDGE_UNISOLATED", "true")
    monkeypatch.setenv("LOCAL_TIMEOUT_SECONDS", "42")
    settings = Settings.from_env()
    assert settings.trusted_pr_authors == ["alice", "bob"]
    assert settings.local_timeout_seconds == 42


async def test_real_local_same_head_generations_release_their_own_snapshots(tmp_path):
    cfg = Settings(
        shared_secret=SECRET, allowed_repositories=["org/repo"], data_dir=tmp_path,
        execution_backend="trusted_local", trusted_local_acknowledge_unisolated=True,
        trusted_pr_authors=["maintainer"],
    )
    gh = SnapshotGitHub("clean")
    app = create_app(cfg, github=gh, llm_factory=FakeLLM)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            base_url="http://agent.internal", transport=httpx.ASGITransport(app=app)
        ) as client:
            first = (await submit(client)).json()["run_id"]
            await wait_status(app.state.store, first)
            gh.secret_in_context = True
            second = (await submit(client, delivery="second_generation")).json()["run_id"]
            assert second != first
            result = await wait_status(app.state.store, second)
            assert json.loads(result["result"])["decision"] == "pass"
            assert gh.exports == 2  # fetch a separate snapshot, no stale generation cache
            runner = app.state.manager.sandbox
            assert not runner.snapshots and not runner.digests and not runner.active
            for run_id in (first,second):
                audit = await app.state.store.audit_events(run_id)
                assert any(item["kind"] == "execution" and item["data"]["snapshot_digest"] for item in audit)
