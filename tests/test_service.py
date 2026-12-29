"""HTTP and durable-worker acceptance tests without GitHub, Docker, or repository execution."""

import asyncio
import hashlib
import json
import time
from contextlib import asynccontextmanager

import httpx
import pytest

from pr_review.app import create_app
from pr_review.auth import sign
from pr_review.config import Settings
from pr_review.github import GitHubError, StaleHeadError
from pr_review.models import (
    ChangedFile,
    CheckResult,
    CoverageResult,
    Decision,
    Event,
    IntentResult,
    PRContext,
    ReviewDecision,
    ReviewResult,
)
from pr_review.redaction import Redactor
from pr_review.sandbox import SandboxError
from pr_review.store import QueueFull, ReplayError, Store

SECRET = "integration-only-shared-key-0123456789"
HEAD = "b" * 40
NEW_HEAD = "c" * 40


def make_context(head=HEAD, number=7):
    return PRContext(
        repository="org/repo",
        pr_number=number,
        base_sha="a" * 40,
        head_sha=head,
        merge_base_sha="a" * 40,
        title="Add widget",
        body="Description: Add a widget.\nSpec: Return the widget value.\n"
        "Change Type: new_functionality",
        files=[
            ChangedFile(
                path="src/widget.py",
                status="added",
                after="def widget():\n    return 1\n",
                added_lines=[1, 2],
            ),
            ChangedFile(
                path="tests/test_widget.py",
                status="added",
                after="from src.widget import widget\ndef test_widget():\n    assert widget() == 1\n",
            ),
        ],
        config_files={"pytest.ini": "[pytest]\ntestpaths=tests"},
    )


def event(head=HEAD, number=7):
    return Event(repository="org/repo", pr_number=number, head_sha=head)


def headers(body=b"", *, target="/v1/events", method="POST", delivery="delivery_1", stamp=None):
    timestamp = str(int(time.time())) if stamp is None else str(stamp)
    return {
        "content-type": "application/json",
        "x-agent-timestamp": timestamp,
        "x-github-delivery": delivery,
        "x-hub-signature-256": sign(SECRET, timestamp, delivery, method, target, body),
    }


async def submit(client, *, head=HEAD, number=7, delivery="delivery_1"):
    body = event(head, number).model_dump_json().encode()
    return await client.post("/v1/events", content=body, headers=headers(body, delivery=delivery))


class FakeGitHub:
    def __init__(self):
        self.head = HEAD
        self.fetches = []
        self.attempted_publications = []
        self.publications = []
        self.fail_publications = 0
        self.pending_checks = []
        self.withdrawals = []
        self.secret_in_context = False
        self.auth_error = False

    async def current_identity(self, repository, number):
        if self.auth_error:
            raise GitHubError("Authentication failed")
        return self.head, "a" * 40

    async def review_identity(self, repository, number):
        head, base = await self.current_identity(repository, number)
        context = make_context(head, number)
        if self.secret_in_context:
            context.body += "\nOperational note: " + SECRET
        return head, base, context.discussion_fingerprint()

    async def current_head(self, repository, number):
        return (await self.current_identity(repository, number))[0]

    async def fetch_context(self, repository, number, expected, **kwargs):
        self.fetches.append(expected)
        if expected != self.head:
            raise StaleHeadError("Authoritative head changed")
        context = make_context(expected, number)
        if self.secret_in_context:
            context.body += "\nOperational note: " + SECRET
        return context

    async def mark_pending(self, repository, number, head, base, fingerprint):
        assert await self.review_identity(repository, number) == (head, base, fingerprint)
        self.pending_checks.append((head, base, fingerprint))
        return 100

    async def withdraw_pass(self, repository, number, head, base, fingerprint):
        self.withdrawals.append((repository, number, head, base, fingerprint))

    async def publish(self, run_id, context, decision):
        if context.head_sha != self.head:
            raise StaleHeadError("Publication refused for stale head")
        self.attempted_publications.append((run_id, context.head_sha, decision.model_dump()))
        if self.fail_publications:
            self.fail_publications -= 1
            raise GitHubError("Transient publication failure")
        self.publications.append((run_id, context.head_sha, decision.model_dump()))
        return {"check_run_id": 100, "comment_id": 200}


class FakeSandbox:
    def __init__(self):
        self.hold_heads = set()
        self.entered = {HEAD: asyncio.Event(), NEW_HEAD: asyncio.Event()}
        self.release = asyncio.Event()
        self.cancelled = []
        self.fail = False

    async def check_syntax(self, context):
        self.entered[context.head_sha].set()
        if context.head_sha in self.hold_heads:
            await self.release.wait()
        if self.fail:
            raise SandboxError("Sandbox unavailable: " + SECRET)
        return CheckResult(ok=True, output="All changed source parsed")

    async def run_tests(self, context, commands, *, full):
        return CheckResult(
            ok=True,
            output="2 tests passed",
            runtime_seconds=0.1,
            artifacts=["https://artifacts.internal/tests.txt"],
        )

    async def coverage(self, context):
        return CoverageResult(available=False, note="Coverage tool absent")

    async def cancel(self, run_id):
        self.cancelled.append(run_id)


class FakeLLM:
    def __init__(self):
        self.history = [{"prompt": "Review safely", "response": "Credential " + SECRET}]
        self.calls = []
        self.security_knowledge_enabled = False
        self.graph_calls = []

    async def evaluate_intent(self, context):
        self.calls.append("intent")
        return IntentResult(appropriate=True, reason="Matches product specification")

    async def review(self, kind, context, *, graph=None):
        self.calls.append(kind)
        self.graph_calls.append((kind, graph))
        return ReviewResult(summary="Reviewed " + kind + " evidence")

    async def complete(self, messages, tools=None):
        self.calls.append("react")
        return {
            "role": "assistant",
            "content": "Finalize recorded evidence.",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "post_github_decision", "arguments": "{}"},
                }
            ],
        }


@asynccontextmanager
async def service(tmp_path, *, gh=None, sandbox=None, peer="127.0.0.1", **settings):
    config = Settings(
        shared_secret=SECRET, allowed_repositories=["org/repo"], data_dir=tmp_path, **settings
    )
    github = gh or FakeGitHub()
    execution = sandbox or FakeSandbox()
    models = []

    def factory():
        model = FakeLLM()
        model.security_knowledge_enabled = config.review_profile.security_knowledge_enabled
        models.append(model)
        return model

    app = create_app(config, github=github, sandbox=execution, llm_factory=factory)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            base_url="http://agent.internal",
            transport=httpx.ASGITransport(app=app, client=(peer, 12345)),
        ) as client:
            yield app, client, github, execution, models


async def wait_status(store, run_id, expected="completed"):
    async with asyncio.timeout(5):
        while True:
            row = await store.get(run_id)
            if row and row["status"] == expected:
                return row
            if row and row["status"] == "failed" and expected != "failed":
                pytest.fail(f"Run failed: {row['error']}")


@pytest.mark.parametrize(
    "mutation",
    ["expired", "future", "body", "target", "method", "delivery", "missing", "duplicate_header"],
)
async def test_hmac_rejects_altered_request_and_expired_events(tmp_path, mutation):
    async with service(tmp_path) as (_, client, gh, _, _):
        body = event().model_dump_json().encode()
        auth = headers(body)
        target = "/v1/events"
        method = "POST"
        if mutation == "expired":
            auth = headers(body, stamp=int(time.time()) - 301)
        elif mutation == "future":
            auth = headers(body, stamp=int(time.time()) + 301)
        elif mutation == "body":
            body += b" "
        elif mutation == "target":
            target += "?altered=true"
        elif mutation == "method":
            method = "GET"
        elif mutation == "delivery":
            auth["x-github-delivery"] = "different_delivery"
        elif mutation == "missing":
            auth.pop("x-hub-signature-256")
        elif mutation == "duplicate_header":
            auth = [*auth.items(), ("x-agent-timestamp", auth["x-agent-timestamp"])]
        response = await client.request(method, target, content=body, headers=auth)
        assert response.status_code == 401
        assert not gh.fetches


async def test_ip_allowlist_ignores_spoofed_forwarded_peer(tmp_path):
    async with service(tmp_path, peer="192.0.2.10") as (_, client, _, _, _):
        body = event().model_dump_json().encode()
        auth = headers(body)
        auth["x-forwarded-for"] = "127.0.0.1"
        response = await client.post("/v1/events", content=body, headers=auth)
        assert response.status_code == 403
        assert (await client.get("/healthz")).status_code == 403


async def test_body_limit_applies_to_declared_and_streamed_body(tmp_path):
    async with service(tmp_path, max_body_bytes=1024) as (_, client, _, _, _):
        body = b"x" * 1025
        assert (
            await client.post("/v1/events", content=body, headers=headers(body))
        ).status_code == 413

        async def chunks():
            yield body[:1000]
            yield body[1000:]

        response = await client.post(
            "/v1/events", content=chunks(), headers=headers(body, delivery="chunked")
        )
        assert response.status_code == 413


async def test_rate_limit_is_enforced_before_authentication(tmp_path):
    async with service(tmp_path, requests_per_minute=2) as (_, client, _, _, _):
        assert (await client.get("/v1/runs/unknown")).status_code == 401
        assert (await client.get("/v1/runs/unknown")).status_code == 401
        assert (await client.get("/v1/runs/unknown")).status_code == 429


async def test_duplicate_delivery_and_head_reuse_one_run_and_publication(tmp_path):
    async with service(tmp_path) as (app, client, gh, _, models):
        first = await submit(client)
        assert first.status_code == 202
        run_id = first.json()["run_id"]
        await wait_status(app.state.store, run_id)
        for delivery in ["delivery_1", "different_delivery"]:
            duplicate = await submit(client, delivery=delivery)
            assert duplicate.status_code == 202
            assert duplicate.json()["run_id"] == run_id
            assert duplicate.json()["duplicate"]
        assert len(gh.publications) == 1
        assert len(models) == 1
        assert gh.publications[0][2]["decision"] == Decision.PASS


async def test_superseded_head_cancels_running_review_and_never_publishes_old_result(tmp_path):
    sandbox = FakeSandbox()
    sandbox.hold_heads.add(HEAD)
    async with service(tmp_path, sandbox=sandbox, workers=2) as (app, client, gh, _, _):
        old = (await submit(client)).json()["run_id"]
        await asyncio.wait_for(sandbox.entered[HEAD].wait(), 2)
        gh.head = NEW_HEAD
        newer = await submit(client, head=NEW_HEAD, delivery="new_head")
        assert newer.status_code == 202
        new_id = newer.json()["run_id"]
        assert new_id != old
        await wait_status(app.state.store, new_id)
        assert (await app.state.store.get(old))["status"] == "cancelled"
        assert old in sandbox.cancelled
        assert [item[1] for item in gh.publications] == [NEW_HEAD]
        events = await app.state.store.audit_events(old)
        assert any(item["kind"] == "cancelled" for item in events)
        decisions = [item["data"] for item in events if item["kind"] == "decision"]
        assert all(item["decision"] != Decision.PASS for item in decisions)


async def test_stale_delivery_cannot_cancel_current_head(tmp_path):
    sandbox = FakeSandbox()
    sandbox.hold_heads.add(NEW_HEAD)
    gh = FakeGitHub()
    gh.head = NEW_HEAD
    async with service(tmp_path, gh=gh, sandbox=sandbox) as (app, client, _, _, _):
        current = (await submit(client, head=NEW_HEAD)).json()["run_id"]
        await asyncio.wait_for(sandbox.entered[NEW_HEAD].wait(), 2)
        stale = await submit(client, delivery="late_old_head")
        assert stale.status_code == 409
        assert (await app.state.store.get(current))["status"] == "running"
        assert not sandbox.cancelled
        sandbox.release.set()
        await wait_status(app.state.store, current)
        assert [item[1] for item in gh.publications] == [NEW_HEAD]


async def test_authoritative_head_change_before_publication_cancels_without_new_event(tmp_path):
    sandbox = FakeSandbox()
    sandbox.hold_heads.add(HEAD)
    async with service(tmp_path, sandbox=sandbox) as (app, client, gh, _, _):
        run_id = (await submit(client)).json()["run_id"]
        await asyncio.wait_for(sandbox.entered[HEAD].wait(), 2)
        gh.head = NEW_HEAD
        sandbox.release.set()
        await wait_status(app.state.store, run_id, "cancelled")
        assert not gh.publications
        # Cancellation of the current worker must not interrupt its own cleanup.
        async with asyncio.timeout(2):
            while run_id not in sandbox.cancelled:
                await app.state.store.get(run_id)


async def test_http_queue_capacity_allows_replacement_but_rejects_another_pr(tmp_path):
    sandbox = FakeSandbox()
    sandbox.hold_heads.add(HEAD)
    async with service(tmp_path, sandbox=sandbox, max_queue=1, workers=1) as (
        app,
        client,
        gh,
        _,
        _,
    ):
        first = (await submit(client)).json()["run_id"]
        await asyncio.wait_for(sandbox.entered[HEAD].wait(), 2)
        assert (await submit(client, number=8, delivery="other_pr")).status_code == 503
        gh.head = NEW_HEAD
        replacement = await submit(client, head=NEW_HEAD, delivery="replacement")
        assert replacement.status_code == 202
        await wait_status(app.state.store, replacement.json()["run_id"])
        assert (await app.state.store.get(first))["status"] == "cancelled"
        assert [item[1] for item in gh.publications] == [NEW_HEAD]


async def test_reused_delivery_with_different_content_is_rejected(tmp_path):
    sandbox = FakeSandbox()
    sandbox.hold_heads.add(HEAD)
    async with service(tmp_path, sandbox=sandbox) as (_, client, _, _, _):
        assert (await submit(client)).status_code == 202
        assert (await submit(client, number=8)).status_code == 409


async def test_audit_and_sha_lookup_require_auth_and_retain_redacted_evidence(tmp_path):
    gh = FakeGitHub()
    gh.secret_in_context = True
    async with service(tmp_path, gh=gh, audit_export=True) as (app, client, _, _, _):
        run_id = (await submit(client)).json()["run_id"]
        await wait_status(app.state.store, run_id)
        target = f"/v1/runs/{run_id}/audit"
        assert (await client.get(target)).status_code == 401
        response = await client.get(
            target, headers=headers(target=target, method="GET", delivery="audit")
        )
        assert response.status_code == 200
        assert SECRET not in response.text
        assert "[REDACTED]" in response.text
        records = [json.loads(line) for line in response.text.splitlines()]
        kinds = {record["kind"] for record in records}
        assert {
            "enqueued",
            "started",
            "snapshot",
            "tool_call",
            "tool_observation",
            "test_plan",
            "llm_transcript",
            "decision",
            "published",
        } <= kinds
        snapshot = next(record["data"] for record in records if record["kind"] == "snapshot")
        assert snapshot["pr_number"] == 7
        assert snapshot["base_sha"] == "a" * 40
        assert snapshot["head_sha"] == HEAD
        lookup = f"/v1/runs?repository=org%2Frepo&pr_number=7&head_sha={HEAD}"
        response = await client.get(
            lookup, headers=headers(target=lookup, method="GET", delivery="lookup")
        )
        assert response.status_code == 200
        assert response.json()["id"] == run_id
        assert SECRET not in response.text
        assert json.loads(response.json()["result"])["artifacts"][-1].endswith(target)
        mirror = (tmp_path / f"{run_id}.jsonl").read_text()
        assert SECRET not in mirror
        assert [json.loads(line) for line in mirror.splitlines()] == records


async def test_persisted_interrupted_job_is_recovered_on_startup(tmp_path):
    store = Store(tmp_path, Redactor([SECRET]))
    await store.initialize()
    queued, _, _ = await store.enqueue(event(), "before_restart", "digest", 10)
    assert (await store.claim(3))["status"] == "running"
    async with service(tmp_path) as (app, _, gh, _, models):
        row = await wait_status(app.state.store, queued["id"])
        assert row["attempts"] == 2
        assert len(gh.publications) == 1
        assert len(models) == 1


async def test_graceful_shutdown_cancels_sandbox_and_requeues_for_restart(tmp_path):
    sandbox = FakeSandbox()
    sandbox.hold_heads.add(HEAD)
    async with service(tmp_path, sandbox=sandbox, workers=1) as (app, client, gh, _, _):
        run_id = (await submit(client)).json()["run_id"]
        await asyncio.wait_for(sandbox.entered[HEAD].wait(), 2)
    assert not gh.publications
    assert run_id in sandbox.cancelled
    assert (await app.state.store.get(run_id))["status"] == "queued"
    async with service(tmp_path, workers=1) as (restarted, _, recovered_gh, _, _):
        row = await wait_status(restarted.state.store, run_id)
        assert row["attempts"] == 2
        assert recovered_gh.publications[0][0] == run_id


async def test_publication_retry_preserves_original_decision_and_does_not_rerun_model(tmp_path):
    gh = FakeGitHub()
    gh.fail_publications = 1
    async with service(tmp_path, gh=gh) as (app, client, _, _, models):
        run_id = (await submit(client)).json()["run_id"]
        row = await wait_status(app.state.store, run_id)
        assert row["attempts"] == 2
        assert len(models) == 1
        assert len(gh.attempted_publications) == 2
        assert gh.attempted_publications[0] == gh.attempted_publications[1]
        assert gh.publications[0][2]["decision"] == Decision.PASS
        records = await app.state.store.audit_events(run_id)
        assert any(record["kind"] == "failure" for record in records)


async def test_sandbox_failure_posts_block_and_redacts_error(tmp_path):
    sandbox = FakeSandbox()
    sandbox.fail = True
    async with service(tmp_path, sandbox=sandbox) as (app, client, gh, _, _):
        run_id = (await submit(client)).json()["run_id"]
        row = await wait_status(app.state.store, run_id)
        decision = ReviewDecision.model_validate_json(row["result"])
        assert decision.decision == Decision.BLOCK
        assert any(gate.gate == "sandbox" for gate in decision.gates)
        assert gh.publications[0][2]["decision"] == Decision.BLOCK
        assert SECRET not in json.dumps(gh.publications)
        assert SECRET not in json.dumps(await app.state.store.audit_events(run_id))


async def test_auth_failure_and_repository_allowlist_fail_closed(tmp_path):
    gh = FakeGitHub()
    gh.auth_error = True
    async with service(tmp_path, gh=gh) as (_, client, _, _, _):
        assert (await submit(client)).status_code == 503
        body = event().model_dump_json().replace("org/repo", "other/repo").encode()
        assert (
            await client.post("/v1/events", content=body, headers=headers(body))
        ).status_code == 403
        assert not gh.publications


async def test_queue_capacity_replay_binding_and_same_pr_replacement(tmp_path):
    store = Store(tmp_path, Redactor([SECRET]))
    await store.initialize()
    original, created, cancelled = await store.enqueue(event(), "delivery", "digest", 1)
    assert created and not cancelled
    duplicate, created, _ = await store.enqueue(event(), "delivery", "digest", 1)
    assert duplicate["id"] == original["id"] and not created
    with pytest.raises(ReplayError):
        await store.enqueue(event(), "delivery", "other_digest", 1)
    with pytest.raises(QueueFull):
        await store.enqueue(event(number=8), "other_pr", "other", 1)
    replacement, created, cancelled = await store.enqueue(event(NEW_HEAD), "new_head", "new", 1)
    assert created and cancelled == [original["id"]]
    assert replacement["status"] == "queued"
    assert (await store.get(original["id"]))["status"] == "cancelled"
    await store.update(original["id"], status="completed")
    assert (await store.get(original["id"]))["status"] == "cancelled"


async def test_store_restart_preserves_saved_result_and_jsonl_mirror(tmp_path):
    store = Store(tmp_path, Redactor([SECRET]))
    await store.initialize()
    body = event().model_dump_json().encode()
    row, _, _ = await store.enqueue(event(), "delivery", hashlib.sha256(body).hexdigest(), 2)
    await store.update(
        row["id"],
        status="publishing",
        result=ReviewDecision(decision=Decision.BLOCK, gates=[]).model_dump_json(),
    )
    await store.audit(row["id"], "sample", {"password": "never-logged", "text": SECRET})
    recovered = Store(tmp_path, Redactor([SECRET]))
    await recovered.initialize()
    claimed = await recovered.claim(3)
    assert claimed["id"] == row["id"]
    assert ReviewDecision.model_validate_json(claimed["result"]).decision == Decision.BLOCK
    records = await recovered.audit_events(row["id"])
    assert records[-1]["data"] == {"password": "[REDACTED]", "text": "[REDACTED]"}


async def test_failed_worker_is_visible_in_health(tmp_path):
    async with service(tmp_path) as (app, client, _, _, _):
        worker = app.state.manager.workers[0]
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
        response = await client.get("/healthz")
        assert response.status_code == 503
        assert "worker unavailable" in response.json()["detail"]


async def test_checkpoint_only_published_completed_pass_and_reopen_retry(tmp_path):
    store = Store(tmp_path, Redactor([]))
    await store.initialize()
    initial, _, _ = await store.enqueue(event(), "d-1", "hash-1", 10)
    await store.update(initial["id"], status="completed", base_sha="a"*40,
                       result=ReviewDecision(decision=Decision.PASS, gates=[]).model_dump_json(),
                       publication='{"check_id":1,"comment_id":2}')
    second, _, _ = await store.enqueue(event(NEW_HEAD), "d-2", "hash-2", 10)
    await store.update(second["id"], status="completed", base_sha="a"*40,
                       result=ReviewDecision(decision=Decision.HUMAN, gates=[]).model_dump_json(),
                       publication='{"check_id":3,"comment_id":4}')
    prior = await store.previous_pass("org/repo", 7, "d"*40)
    assert prior is None
    retry, created, _ = await store.enqueue(
        event(NEW_HEAD).model_copy(update={"action":"reopened"}), "d-3", "hash-3", 10, "a"*40
    )
    assert created and retry["id"] != second["id"]
    assert retry["status"] == "queued" and retry["result"] is None
    assert await store.previous_pass("org/repo", 7, NEW_HEAD) is None


async def test_context_change_creates_new_generation_and_fences_old_worker(tmp_path):
    store = Store(tmp_path, Redactor([]))
    await store.initialize()
    old, _, _ = await store.enqueue(event(), "d-1", "hash-1", 10, "a"*40, "x", "p")
    assert (await store.claim(3))["id"] == old["id"]
    successor, created, cancelled = await store.enqueue(
        event(), "d-2", "hash-2", 10, "a"*40, "y", "p"
    )
    assert created and successor["id"] != old["id"]
    assert cancelled == [old["id"]]
    await store.update(old["id"], status="completed", result='{"decision":"pass","gates":[]}')
    assert (await store.get(old["id"]))["status"] == "cancelled"
    assert (await store.claim(3))["id"] == successor["id"]
    assert (await store.find("org/repo", 7, HEAD))["id"] == successor["id"]
    duplicate, created, _ = await store.enqueue(event(), "d-2", "hash-2", 10, "a"*40, "y", "p")
    assert not created and duplicate["id"] == successor["id"]
    policy_change, created, cancelled = await store.enqueue(
        event(), "d-3", "hash-3", 10, "a"*40, "y", "p2"
    )
    assert created and cancelled == [successor["id"]]
    assert policy_change["id"] != successor["id"]


async def test_verified_run_rejects_stale_context_and_accepts_new_generation(tmp_path):
    async with service(tmp_path) as (app, client, gh, _, models):
        first = await submit(client)
        old = first.json()["run_id"]
        await wait_status(app.state.store, old)

        async def verify(run_id, delivery):
            target = f"/v1/runs/{run_id}/verify"
            return await client.get(target, headers=headers(
                target=target, method="GET", delivery=delivery,
            ))

        assert (await verify(old, "verify-1")).json() == {"verified": True, "run_id": old}
        gh.secret_in_context = True
        assert (await verify(old, "verify-2")).status_code == 409
        successor = await submit(client, delivery="delivery-2")
        new = successor.json()["run_id"]
        assert new != old
        await wait_status(app.state.store, new)
        assert (await verify(old, "verify-3")).status_code == 409
        assert (await verify(new, "verify-4")).json() == {"verified": True, "run_id": new}
        assert len(models) == 2


async def test_fresh_same_head_admission_marks_pending_before_ack(tmp_path):
    sandbox = FakeSandbox()
    async with service(tmp_path, sandbox=sandbox) as (app, client, gh, _, _):
        first = await submit(client)
        old = first.json()["run_id"]
        await wait_status(app.state.store, old)
        assert len(gh.pending_checks) == 1
        duplicate = await submit(client, delivery="same-context")
        assert duplicate.json()["run_id"] == old
        assert len(gh.pending_checks) == 1

        # A discussion change at the same SHA must mark the App head check
        # pending in the admission path, before any second review can complete.
        sandbox.hold_heads.add(HEAD)
        gh.secret_in_context = True
        newer = await submit(client, delivery="new-context")
        assert newer.status_code == 202
        successor = newer.json()["run_id"]
        assert successor != old
        assert len(gh.pending_checks) == 2
        assert gh.pending_checks[0][0] == gh.pending_checks[1][0] == HEAD
        assert gh.pending_checks[0][2] != gh.pending_checks[1][2]
        assert len(gh.publications) == 1
        # Replaying the original authenticated delivery is audit-idempotent
        # and cannot overwrite the freshly pending check.
        assert (await submit(client)).json()["run_id"] == old
        assert len(gh.pending_checks) == 2
        sandbox.release.set()
        await wait_status(app.state.store, successor)
        assert len(gh.publications) == 2


async def test_default_no_http_evidence_but_status_and_fresh_verify_work(tmp_path):
    async with service(tmp_path) as (app, client, _, _, _):
        response = await submit(client)
        run_id = response.json()["run_id"]
        assert response.json()["audit_url"] is None
        await wait_status(app.state.store, run_id)
        target = f"/v1/runs/{run_id}/audit"
        assert (await client.get(target,headers=headers(target=target,method="GET"))).status_code == 404
        target = f"/v1/runs/{run_id}"
        status = await client.get(target,headers=headers(target=target,method="GET"))
        assert json.loads(status.json()["result"]) == {"decision":"pass"}
        assert status.json()["publication"] is True
        target += "/verify"
        assert (await client.get(target,headers=headers(target=target,method="GET"))).json()["verified"]


async def test_scoped_credentials_do_not_cross_read_or_submit_repositories(tmp_path):
    from pydantic import ValidationError

    repo_key = "workflow-for-repo-only-012345678901234"
    other_key = "workflow-for-other-only-012345678901234"
    cfg = Settings(
        shared_secret=SECRET, allowed_repositories=["org/repo","org/other"], data_dir=tmp_path,
        repository_secrets={"org/repo":repo_key,"org/other":other_key},audit_export=True,
    )
    with pytest.raises(ValidationError):
        Settings(shared_secret=SECRET, allowed_repositories=["org/repo","org/other"])
    app = create_app(cfg,github=FakeGitHub(),sandbox=FakeSandbox(),llm_factory=FakeLLM)

    def signed(key, target, method="GET", body=b""):
        stamp = str(int(time.time()))
        return {"content-type":"application/json","x-agent-timestamp":stamp,
                "x-github-delivery":"repo-delivery",
                "x-hub-signature-256":sign(key,stamp,"repo-delivery",method,target,body)}

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(base_url="http://agent.internal",
                                     transport=httpx.ASGITransport(app=app)) as client:
            body = event().model_dump_json().encode()
            denied = await client.post("/v1/events",content=body,
                                       headers=signed(other_key,"/v1/events","POST",body))
            assert denied.status_code == 403
            accepted = await client.post("/v1/events",content=body,
                                        headers=signed(repo_key,"/v1/events","POST",body))
            run_id=accepted.json()["run_id"]
            await wait_status(app.state.store,run_id)
            for target in (
                f"/v1/runs/{run_id}",f"/v1/runs/{run_id}/verify",f"/v1/runs/{run_id}/audit",
                f"/v1/runs?repository=org%2Frepo&pr_number=7&head_sha={HEAD}",
            ):
                assert (await client.get(target,headers=signed(other_key,target))).status_code == 404
                assert (await client.get(target,headers=signed(repo_key,target))).status_code == 200


async def test_reconciler_withdraws_stale_same_head_without_new_delivery(tmp_path):
    async with service(tmp_path) as (app, client, gh, _, _):
        run_id = (await submit(client)).json()["run_id"]
        await wait_status(app.state.store,run_id)
        gh.secret_in_context = True
        await app.state.manager.reconcile_once()
        assert gh.withdrawals and gh.withdrawals[-1][2] == HEAD
        assert (await app.state.store.get(run_id))["status"] == "cancelled"
        target = f"/v1/runs/{run_id}/verify"
        assert (await client.get(target,headers=headers(target=target,method="GET"))).status_code == 409


async def test_queue_full_never_preserves_known_stale_pass(tmp_path):
    sandbox = FakeSandbox()
    async with service(tmp_path, sandbox=sandbox, max_queue=1) as (app, client, gh, _, _):
        original = (await submit(client)).json()["run_id"]
        await wait_status(app.state.store, original)
        sandbox.hold_heads.add(HEAD)
        sandbox.entered[HEAD].clear()
        other = (await submit(client,number=8,delivery="other")).json()["run_id"]
        await asyncio.wait_for(sandbox.entered[HEAD].wait(),5)
        await wait_status(app.state.store,other,"running")
        gh.secret_in_context = True
        response = await submit(client,delivery="changed-full")
        assert response.status_code == 503
        assert gh.withdrawals and (await app.state.store.get(original))["status"] == "cancelled"


async def test_unreadable_context_removes_prior_pass_and_verify_fails(tmp_path):
    async with service(tmp_path) as (app, client, gh, _, _):
        run_id = (await submit(client)).json()["run_id"]
        await wait_status(app.state.store,run_id)
        gh.auth_error = True
        target = f"/v1/runs/{run_id}/verify"
        assert (await client.get(target,headers=headers(target=target,method="GET"))).status_code == 409
        assert gh.withdrawals and (await app.state.store.get(run_id))["status"] == "cancelled"


async def test_retention_purges_raw_evidence_but_keeps_decision_and_replay(tmp_path):
    async with service(tmp_path, audit_export=True) as (app, client, _, _, _):
        run_id = (await submit(client)).json()["run_id"]
        store = app.state.store
        await wait_status(store,run_id)
        await store._call(lambda db: db.execute("UPDATE runs SET updated=? WHERE id=?",
                                               (time.time()-30*86400,run_id)))
        (tmp_path/f"{run_id}.tmp").write_text("synthetic torn raw evidence")
        assert await store.prune_sensitive(7) == 1
        assert not (tmp_path/f"{run_id}.tmp").exists()
        assert not await store.audit_events(run_id)
        assert not (tmp_path/f"{run_id}.jsonl").exists()
        row = await store.get(run_id)
        assert ReviewDecision.model_validate_json(row["result"]).decision == Decision.PASS
        assert row["evidence_pruned"] == 1
        assert await store.previous_pass("org/repo",7,NEW_HEAD) is None
        target = f"/v1/runs/{run_id}/audit"
        assert (await client.get(target,headers=headers(target=target,method="GET"))).status_code == 410
        assert (await submit(client)).json()["run_id"] == run_id


async def test_existing_world_readable_data_directory_refused(tmp_path):
    tmp_path.chmod(0o755)
    with pytest.raises(RuntimeError, match="private and operator-owned"):
        async with service(tmp_path):
            pytest.fail("Unsafe evidence directory must not be used")


async def test_live_verify_with_changed_policy_withdraws_pass(tmp_path):
    async with service(tmp_path) as (app, client, gh, _, _):
        run_id = (await submit(client)).json()["run_id"]
        await wait_status(app.state.store,run_id)
        app.state.manager.policy_fingerprint = "0"*64
        target = f"/v1/runs/{run_id}/verify"
        assert (await client.get(target,headers=headers(target=target,method="GET"))).status_code == 409
        assert gh.withdrawals
        assert (await app.state.store.get(run_id))["status"] == "cancelled"


class PossiblyPublishedGitHub(FakeGitHub):
    """No network: a successful remote write can precede a lost response."""
    def __init__(self):
        super().__init__()
        self.remote_passes = {}
        self.lose_response = False
        self.fail_withdraw_number = None

    async def publish(self, run_id, context, decision):
        result = await super().publish(run_id,context,decision)
        if decision.decision == Decision.PASS:
            self.remote_passes[context.pr_number] = (
                context.head_sha,context.base_sha,context.discussion_fingerprint()
            )
        if self.lose_response:
            raise GitHubError("Synthetic lost publication response")
        return result

    async def withdraw_pass(self, repository, number, head, base, fingerprint):
        await super().withdraw_pass(repository,number,head,base,fingerprint)
        if number == self.fail_withdraw_number:
            raise GitHubError("Synthetic unavailable GitHub write")
        if self.remote_passes.get(number) == (head,base,fingerprint):
            self.remote_passes.pop(number)


async def test_lost_publication_response_remains_reconcilable_after_restart(tmp_path):
    gh = PossiblyPublishedGitHub()
    gh.lose_response = True
    async with service(tmp_path, gh=gh,max_attempts=1) as (app,client,_,_,_):
        run_id = (await submit(client)).json()["run_id"]
        row = await wait_status(app.state.store,run_id,"failed")
        assert gh.remote_passes[7][0] == HEAD
        assert row["publication"] is None and row["pass_intent"] and row["reconcile_error"]
        assert (await client.get("/healthz")).status_code == 503
    gh.secret_in_context = True
    gh.lose_response = False
    async with service(tmp_path,gh=gh,max_attempts=1) as (app,client,_,_,_):
        assert (await client.get("/healthz")).status_code == 503
        await app.state.manager.reconcile_once()
        row = await app.state.store.get(run_id)
        assert not row["pass_intent"] and not row["reconcile_error"] and row["status"] == "cancelled"
        assert not gh.remote_passes
        assert (await client.get("/healthz")).status_code == 200


@pytest.mark.parametrize("remote_write_occurred",[False,True])
async def test_interrupted_publishing_intent_survives_startup_and_stale_cancel(
    tmp_path,remote_write_occurred
):
    from pr_review.jobs import JobManager

    gh = PossiblyPublishedGitHub()
    store = Store(tmp_path,Redactor([]))
    await store.initialize()
    config = Settings(shared_secret=SECRET,allowed_repositories=["org/repo"],data_dir=tmp_path)
    manager = JobManager(store,gh,FakeSandbox(),FakeLLM,config)
    ctx = make_context()
    row,_,_ = await store.enqueue(
        event(),"before-crash","digest",10,ctx.base_sha,
        ctx.discussion_fingerprint(),manager.policy_fingerprint,
    )
    decision = ReviewDecision(decision=Decision.PASS,gates=[])
    await store.update(row["id"],status="running",result=decision.model_dump_json())
    assert await store.begin_publication(row["id"],Decision.PASS)
    if remote_write_occurred:
        await gh.publish(row["id"],ctx,decision)
    # No local acknowledgement: synthetic crash in the external-write window.
    gh.secret_in_context = True
    async with service(tmp_path,gh=gh) as (app,client,_,_,_):
        stale = await wait_status(app.state.store,row["id"],"cancelled")
        assert stale["pass_intent"] and stale["reconcile_error"]
        assert (await client.get("/healthz")).status_code == 503
        await app.state.manager.reconcile_once()
        reconciled = await app.state.store.get(row["id"])
        assert not reconciled["pass_intent"] and not reconciled["reconcile_error"]
        assert not gh.remote_passes and gh.withdrawals
        assert (await client.get("/healthz")).status_code == 200


async def test_reconcile_failure_persists_across_bounded_rotation_and_restart(tmp_path):
    gh = PossiblyPublishedGitHub()
    gh.fail_withdraw_number = 1
    async with service(tmp_path,gh=gh) as (app,client,_,_,_):
        store = app.state.store
        manager = app.state.manager
        # Stop claiming while constructing acknowledged historical PASS rows.
        await manager.stop()
        ids = []
        for number in range(1,42):
            head,base,fingerprint = await gh.review_identity("org/repo",number)
            if number == 1:
                fingerprint = "0"*64  # stale same-head check
            row,_,_ = await store.enqueue(
                event(number=number),f"delivery_{number}","digest",100,
                base,fingerprint,manager.policy_fingerprint,
            )
            await store.update(row["id"],result=ReviewDecision(decision=Decision.PASS,gates=[]).model_dump_json())
            assert await store.begin_publication(row["id"],Decision.PASS)
            await store.complete_publication(row["id"],{"check_id":number})
            gh.remote_passes[number] = (head,base,fingerprint)
            ids.append(row["id"])
        await manager.reconcile_once()
        assert gh.withdrawals and gh.withdrawals[-1][1] == 1
        assert manager.reconcile_degraded
        assert await store.has_reconciliation_errors()
        await manager.reconcile_once()
        assert manager.reconcile_degraded  # first failed row rotated outside this batch
        assert (await store.get(ids[0]))["reconcile_error"]
    async with service(tmp_path,gh=gh) as (app,client,_,_,_):
        assert app.state.manager.reconcile_degraded
        assert (await client.get("/healthz")).status_code == 503
        gh.fail_withdraw_number = None
        for _ in range(4):
            await app.state.manager.reconcile_once()
            if not await app.state.store.has_reconciliation_errors():
                break
        assert not app.state.manager.reconcile_degraded
        assert 1 not in gh.remote_passes
        assert (await client.get("/healthz")).status_code == 200


async def test_retention_repair_is_bounded_and_runs_without_app_credentials(tmp_path):
    store = Store(tmp_path,Redactor([]))
    await store.initialize()
    # Existing pruned v1 rows may still have the exact torn mirror temp.
    expired = time.time()-30*86400
    for i in range(101):
        run_id = f"{i:032x}"
        await store._call(lambda db, rid=run_id: db.execute(
            """INSERT INTO runs(id,repository,pr_number,head_sha,status,created,updated,
               evidence_pruned,mirror_pruned) VALUES(?,?,?,?,?,?,?,?,?)""",
            (rid,"org/repo",1,HEAD,"cancelled",expired,expired,1,0),
        ))
        (tmp_path/f"{run_id}.tmp").write_text("synthetic expired raw evidence")
    unrelated = tmp_path/"unrelated.tmp"
    unrelated.write_text("unrelated")
    config = Settings(shared_secret=SECRET,allowed_repositories=["org/repo"],data_dir=tmp_path)
    # Test-only shortened tick; runtime validator otherwise requires >=10 seconds.
    app = create_app(config.model_copy(update={"reconcile_seconds":0.01}))
    async with app.router.lifespan_context(app):
        assert app.state.manager is None
        for _ in range(100):
            remaining = await app.state.store._call(lambda db: db.execute(
                "SELECT COUNT(*) FROM runs WHERE mirror_pruned=0"
            ).fetchone()[0])
            if not remaining:
                break
            await asyncio.sleep(.01)
        assert not remaining
        assert not list(tmp_path.glob("0*.tmp"))
        assert unrelated.exists()
        async with httpx.AsyncClient(base_url="http://agent.internal",
                                     transport=httpx.ASGITransport(app=app)) as client:
            assert (await client.get("/healthz")).json()["github_configured"] is False


async def test_old_ambiguous_intent_cannot_withdraw_newer_verified_same_context(tmp_path):
    gh = PossiblyPublishedGitHub()
    async with service(tmp_path,gh=gh) as (app,_,_,_,_):
        store = app.state.store
        manager = app.state.manager
        await manager.stop()
        ctx = make_context()
        result = ReviewDecision(decision=Decision.PASS,gates=[])
        old,_,_ = await store.enqueue(
            event(),"old","digest",10,ctx.base_sha,ctx.discussion_fingerprint(),"0"*64,
        )
        await store.update(old["id"],result=result.model_dump_json())
        assert await store.begin_publication(old["id"],Decision.PASS)
        await gh.publish(old["id"],ctx,result)
        fresh,_,_ = await store.enqueue(
            event(),"fresh","digest",10,ctx.base_sha,ctx.discussion_fingerprint(),
            manager.policy_fingerprint,
        )
        await store.update(fresh["id"],result=result.model_dump_json())
        assert await store.begin_publication(fresh["id"],Decision.PASS)
        publication = await gh.publish(fresh["id"],ctx,result)
        await store.complete_publication(fresh["id"],publication)
        assert fresh["id"] != old["id"]
        assert await store.has_reconciliation_errors()
        await manager.reconcile_once()
        assert not gh.withdrawals and gh.remote_passes[7][0] == HEAD
        assert not (await store.get(old["id"]))["pass_intent"]
        assert manager.is_pass(await store.get(fresh["id"]))
        assert not await store.has_reconciliation_errors()


async def test_schema_upgrade_recovers_pre_intent_failed_pass(tmp_path):
    store = Store(tmp_path,Redactor([]))
    await store.initialize()
    row,_,_ = await store.enqueue(event(),"legacy","digest",10,"a"*40,"b"*64,"c"*64)
    await store.update(row["id"],status="failed",result=ReviewDecision(decision=Decision.PASS,gates=[]).model_dump_json())
    # Emulate exact pre-hardening schema: a stored result might already be remote
    # even with no local publication acknowledgement or intent column.
    def downgrade(db):
        db.execute("DROP INDEX runs_reconcile")
        db.execute("DROP INDEX runs_reconcile_errors")
        for column in ("pass_intent","reconcile_error","mirror_pruned"):
            db.execute(f"ALTER TABLE runs DROP COLUMN {column}")
    await store._call(downgrade)
    await store.initialize()
    recovered = await store.get(row["id"])
    assert recovered["pass_intent"] and recovered["reconcile_error"]
    assert recovered["status"] == "failed"
    assert (await store.reconcile_candidates())[0]["id"] == row["id"]


async def test_lost_response_restart_same_context_republishes_saved_decision(tmp_path):
    gh = PossiblyPublishedGitHub()
    gh.lose_response = True
    async with service(tmp_path,gh=gh,max_attempts=3) as (app,client,_,_,_):
        run_id = (await submit(client)).json()["run_id"]
        for _ in range(100):
            row = await app.state.store.get(run_id)
            if row["status"] == "queued" and row["pass_intent"]:
                break
            await asyncio.sleep(.01)
        assert row["status"] == "queued" and row["reconcile_error"]
        assert gh.remote_passes[7][0] == HEAD
        assert (await client.get("/healthz")).status_code == 503
    gh.lose_response = False
    async with service(tmp_path,gh=gh,max_attempts=3) as (app,client,_,_,models):
        row = await wait_status(app.state.store,run_id)
        assert row["pass_intent"] and not row["reconcile_error"]
        assert gh.remote_passes[7][0] == HEAD
        assert not models  # retry persisted decision, never rerun the model
        assert len(gh.attempted_publications) == 2
        assert (await client.get("/healthz")).status_code == 200


async def test_partial_intent_schema_recovers_saved_failed_pass_with_concurrent_startup(tmp_path):
    store = Store(tmp_path,Redactor([]))
    await store.initialize()
    row,_,_ = await store.enqueue(event(),"partial","digest",10,"a"*40,"b"*64,"c"*64)
    await store.update(row["id"],status="failed",result=ReviewDecision(decision=Decision.PASS,gates=[]).model_dump_json())

    def partial(db):
        db.execute("DROP INDEX runs_reconcile_errors")
        db.execute("ALTER TABLE runs DROP COLUMN reconcile_error")
        db.execute("ALTER TABLE runs DROP COLUMN mirror_pruned")
        db.execute("PRAGMA user_version=0")

    await store._call(partial)
    # This is the previously reproducible partially committed ALTER.
    assert (await store.get(row["id"]))["pass_intent"] == 0
    await asyncio.gather(store.initialize(),Store(tmp_path,Redactor([])).initialize())
    recovered = await store.get(row["id"])
    assert recovered["pass_intent"] and recovered["reconcile_error"]
    assert recovered["status"] == "failed"
    assert (await store.reconcile_candidates())[0]["id"] == row["id"]
    assert await store.has_reconciliation_errors()


async def test_interrupted_migration_rolls_back_columns_and_backfill(tmp_path,monkeypatch):
    import sqlite3

    store = Store(tmp_path,Redactor([]))
    await store.initialize()
    row,_,_ = await store.enqueue(event(),"crash-migrate","digest",10,"a"*40,"b"*64,"c"*64)
    await store.update(row["id"],status="cancelled",result=ReviewDecision(decision=Decision.PASS,gates=[]).model_dump_json())

    def old_schema(db):
        db.execute("DROP INDEX runs_reconcile")
        db.execute("DROP INDEX runs_reconcile_errors")
        for column in ("pass_intent","reconcile_error","mirror_pruned"):
            db.execute(f"ALTER TABLE runs DROP COLUMN {column}")
        db.execute("PRAGMA user_version=0")
    await store._call(old_schema)
    original_connect = sqlite3.connect

    class InterruptedConnection(sqlite3.Connection):
        def execute(self, sql, *args, **kwargs):
            result = super().execute(sql,*args,**kwargs)
            if sql.startswith("ALTER TABLE runs ADD COLUMN pass_intent"):
                raise RuntimeError("Synthetic interruption immediately after DDL")
            return result

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3,"connect",lambda *a,**kw: original_connect(*a,factory=InterruptedConnection,**kw))
        with pytest.raises(RuntimeError,match="Synthetic interruption"):
            await store.initialize()
    columns = await store._call(lambda db: [r["name"] for r in db.execute("PRAGMA table_info(runs)")])
    assert "pass_intent" not in columns  # DDL really rolled back, no half-added marker
    assert await store._call(lambda db: db.execute("PRAGMA user_version").fetchone()[0]) == 0
    await store.initialize()
    assert (await store.get(row["id"]))["pass_intent"]
    assert await store.has_reconciliation_errors()


async def test_complete_schema_restart_does_not_reactivate_retired_pass(tmp_path):
    store = Store(tmp_path,Redactor([]))
    await store.initialize()
    row,_,_ = await store.enqueue(event(),"retired","digest",10,"a"*40,"b"*64,"c"*64)
    await store.update(row["id"],result=ReviewDecision(decision=Decision.PASS,gates=[]).model_dump_json())
    assert await store.begin_publication(row["id"],Decision.PASS)
    await store.resolve_pass_intent(row["id"])
    # The previously shipped complete schema had no version marker.
    await store._call(lambda db: db.execute("PRAGMA user_version=0"))
    await store.initialize()
    await store.initialize()
    retired = await store.get(row["id"])
    assert retired["status"] == "cancelled" and not retired["pass_intent"]
    assert not await store.has_reconciliation_errors()
    assert not await store.reconcile_candidates()


async def test_original_schema_rebuild_keeps_foreign_key_evidence(tmp_path):
    store = Store(tmp_path,Redactor([]))
    def legacy(db):
        db.execute("""CREATE TABLE runs (
            id TEXT PRIMARY KEY, repository TEXT NOT NULL, pr_number INTEGER NOT NULL,
            head_sha TEXT NOT NULL, base_sha TEXT, status TEXT NOT NULL,
            created REAL NOT NULL, updated REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
            result TEXT,error TEXT,publication TEXT,available REAL NOT NULL DEFAULT 0,
            UNIQUE(repository,pr_number,head_sha))""")
        db.execute("CREATE TABLE deliveries(id TEXT PRIMARY KEY,digest TEXT NOT NULL,run_id TEXT REFERENCES runs(id))")
        db.execute("CREATE TABLE audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,run_id TEXT REFERENCES runs(id),event TEXT NOT NULL)")
        rid = "1"*32
        result = ReviewDecision(decision=Decision.PASS,gates=[]).model_dump_json()
        db.execute(
            "INSERT INTO runs(id,repository,pr_number,head_sha,base_sha,status,created,updated,result) VALUES(?,?,?,?,?,?,?,?,?)",
            (rid,"org/repo",7,HEAD,"a"*40,"failed",1,1,result),
        )
        db.execute("INSERT INTO deliveries VALUES(?,?,?)",("legacy-delivery","digest",rid))
        db.execute("INSERT INTO audit(run_id,event) VALUES(?,?)",(rid,'{"kind":"synthetic"}'))
    await store._call(legacy)
    await store.initialize()
    row = await store.get("1"*32)
    assert row["pass_intent"] and row["reconcile_error"]
    assert await store.audit_events(row["id"]) == [{"kind":"synthetic"}]
    assert (await store.enqueue(event(),"legacy-delivery","digest",10))[0]["id"] == row["id"]
    assert not await store._call(lambda db: db.execute("PRAGMA foreign_key_check").fetchall())


@pytest.mark.parametrize("enabled", [False, True])
async def test_default_local_llm_factory_receives_security_knowledge_opt_in(tmp_path, enabled):
    # Construct the real service factory; no outbound model/GitHub calls or code execution.
    config = Settings(shared_secret=SECRET, allowed_repositories=["org/repo"],
                      data_dir=tmp_path, security_knowledge_enabled=enabled,
                      execution_backend="trusted_local", trusted_local_acknowledge_unisolated=True,
                      trusted_pr_authors=["trusted-user"])
    app = create_app(config, github=FakeGitHub(), sandbox=FakeSandbox())
    async with app.router.lifespan_context(app):
        model = app.state.manager.llm_factory()
        assert model.security_knowledge_enabled is enabled


@pytest.mark.parametrize(("mode","cwe","graph"), [
    ("diff",False,False), ("cwe",True,False), ("graph",False,True), ("hybrid",True,True)
])
async def test_worker_profile_routes_four_modes_with_same_required_gates(tmp_path, mode, cwe, graph):
    if graph:
        pytest.importorskip("tree_sitter_python")
    class GraphSandbox(FakeSandbox):
        def __init__(self):
            super().__init__()
            self.graph_count = 0
            self.graph = type("Graph", (), {"status": lambda self: {"head": {"sha": HEAD}}})()

        async def graph_navigation(self, ctx):
            self.graph_count += 1
            assert ctx.head_sha == HEAD
            return self.graph
    execution = GraphSandbox()
    async with service(tmp_path, sandbox=execution, review_mode=mode,
                       execution_backend="trusted_local",
                       trusted_local_acknowledge_unisolated=True,
                       trusted_pr_authors=["trusted-user"]) as (app, client, gh, _, models):
        run_id = (await submit(client)).json()["run_id"]
        row = await wait_status(app.state.store, run_id)
        # Service returns the same gate decisions, model reviewer count and publication.
        result = json.loads(row["result"])
        assert result["decision"] == "pass"
        assert {gate["gate"] for gate in result["gates"]} == {
            "context", "intent", "syntax", "tests", "classification", "coverage", "subagents"
        }
        assert gh.publications and len(models) == 1
        assert models[0].security_knowledge_enabled is cwe
        assert {kind for kind, _ in models[0].graph_calls} == {"security","bug"}
        assert all((value is execution.graph) == graph for _, value in models[0].graph_calls)
        assert execution.graph_count == int(graph)
        profile = next(e["data"] for e in await app.state.store.audit_events(run_id)
                       if e["kind"] == "review_profile")
        assert profile == {"mode":mode,"policy_fingerprint":app.state.manager.policy_fingerprint}


async def test_mode_change_invalidates_cached_pass_and_creates_generation(tmp_path):
    trusted = {"execution_backend":"trusted_local","trusted_local_acknowledge_unisolated":True,
               "trusted_pr_authors":["trusted-user"]}
    gh = FakeGitHub()
    async with service(tmp_path, gh=gh, review_mode="diff", **trusted) as (app, client, _, _, _):
        first = (await submit(client, delivery="mode-1")).json()["run_id"]
        await wait_status(app.state.store, first)
        fingerprint = app.state.manager.policy_fingerprint
    async with service(tmp_path, gh=gh, review_mode="cwe", **trusted) as (app, client, _, _, models):
        second = (await submit(client, delivery="mode-2")).json()["run_id"]
        await wait_status(app.state.store, second)
        assert second != first and app.state.manager.policy_fingerprint != fingerprint
        assert gh.withdrawals and models[0].security_knowledge_enabled
        assert (await app.state.store.get(first))["status"] == "cancelled"


async def test_legacy_unversioned_job_cannot_gain_enhanced_profile_on_restart(tmp_path):
    store = Store(tmp_path, Redactor([SECRET]))
    await store.initialize()
    old, _, _ = await store.enqueue(event(), "legacy-review-profile", "digest", 10)
    async with service(tmp_path, review_mode="cwe", execution_backend="trusted_local",
                       trusted_local_acknowledge_unisolated=True,
                       trusted_pr_authors=["trusted-user"]) as (app, _, gh, _, models):
        await wait_status(app.state.store, old["id"], "cancelled")
        assert not gh.fetches and not models and not gh.publications


async def test_mismatched_review_adapter_fails_closed_before_llm(tmp_path):
    config = Settings(shared_secret=SECRET, allowed_repositories=["org/repo"], data_dir=tmp_path,
                      review_mode="cwe", execution_backend="trusted_local",
                      trusted_local_acknowledge_unisolated=True,
                      trusted_pr_authors=["trusted-user"])
    model = FakeLLM()
    assert not model.security_knowledge_enabled
    gh = FakeGitHub()
    app = create_app(config, github=gh, sandbox=FakeSandbox(), llm_factory=lambda: model)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(base_url="http://agent.internal",
                                     transport=httpx.ASGITransport(app=app, client=("127.0.0.1",12345))) as client:
            run_id = (await submit(client)).json()["run_id"]
            row = await wait_status(app.state.store,run_id)
            assert json.loads(row["result"])["decision"] == "request_human_review"
            assert not model.calls and gh.publications


async def test_legacy_unversioned_stored_result_is_never_republished(tmp_path):
    store = Store(tmp_path, Redactor([SECRET]))
    await store.initialize()
    old, _, _ = await store.enqueue(event(), "legacy-result", "digest", 10)
    await store.update(old["id"], result=ReviewDecision(decision=Decision.PASS,gates=[]).model_dump_json())
    async with service(tmp_path, review_mode="diff") as (app, _, gh, _, models):
        await wait_status(app.state.store, old["id"], "cancelled")
        assert not gh.fetches and not models and not gh.publications
