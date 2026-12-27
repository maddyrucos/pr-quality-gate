"""Advisory publication integration through mock GitHub HTTP and real PostgreSQL."""

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import ValidationError

pytest.importorskip("psycopg")

import psycopg  # noqa: E402
from psycopg.rows import dict_row  # noqa: E402
from test_github import BASE, HEAD, OTHER, REPO  # noqa: E402
from test_saas_worker import FakeModel, HostedGitHub, job, run_worker  # noqa: E402

from pr_review.models import discussion_fingerprint  # noqa: E402
from pr_review.redaction import Redactor  # noqa: E402
from pr_review.saas_publisher import (  # noqa: E402
    CHECK_NAME,
    AdvisoryPublisher,
    PublisherSettings,
    ScopedCheckPublisher,
)
from pr_review.saas_queue import PostgresQueue  # noqa: E402


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


class PublishingGitHub(HostedGitHub):
    def __init__(self, *, lose_response=False, no_remote=False, move_after_list=False):
        super().__init__()
        self.lose_response = lose_response
        self.no_remote = no_remote
        self.move_after_list = move_after_list
        self.created = []
        self.remote_checks = []

    def __call__(self, req):
        path = req.url.path
        if path.endswith("/access_tokens"):
            self.requests.append(req)
            assert json.loads(req.content) == {
                "repository_ids": [22],
                "permissions": {"checks": "write", "pull_requests": "read", "issues": "read"},
            }
            return httpx.Response(201, json={
                "token": "installation-secret",
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "permissions": {"checks": "write", "pull_requests": "read", "issues": "read", "metadata": "read"},
                "repositories": [{"id": 22}],
            })
        if path.endswith("/check-runs"):
            self.requests.append(req)
            assert req.headers["Authorization"] == "Bearer installation-secret"
            if req.method == "GET":
                if self.move_after_list:
                    self.head = OTHER
                assert path == f"/repos/{REPO}/commits/{HEAD}/check-runs"
                assert req.url.params["check_name"] == CHECK_NAME
                return httpx.Response(200, json={
                    "total_count": len(self.remote_checks), "check_runs": self.remote_checks,
                })
            assert req.method == "POST"
            assert path == f"/repos/{REPO}/check-runs"
            item = json.loads(req.content)
            assert item["name"] == CHECK_NAME and item["output"]["title"] == CHECK_NAME
            assert item["head_sha"] == HEAD
            assert item["status"] == "completed" and item["conclusion"] == "neutral"
            check_id = 100 + len(self.created)
            self.created.append(item)
            saved = dict(item, id=check_id, app={"id": 123})
            if not self.no_remote:
                self.remote_checks.append(saved)
            if self.lose_response:
                raise httpx.ReadTimeout("response lost", request=req)
            return httpx.Response(201, json=saved)
        assert "/contents/" not in path
        if "/comments" in path:
            assert req.method == "GET"
        return super().__call__(req)


def report(item):
    return {
        "type":"advisory", "status":"reviewed",
        "verification": {"syntax":"not_run","tests":"not_run","coverage":"not_run",
                         "ci":"not_verified","merge_decision":"not_provided"},
        "head_sha":item.head_sha, "base_sha":item.base_sha,
        "discussion_fingerprint": discussion_fingerprint(
            "Change", HostedGitHub().body, "", False, "contributor", REPO, []
        ),
        "review_scope":"full", "review_base_sha":None,
        "test_weakening":[],
        "reviews":{
            "security":{"findings":[], "summary":"Do not ping @someone\n```\nsk-"+"x"*24},
            "bug":{"findings":[], "summary":"No bug identified"},
        },
    }


def reviewed(queue, item=None):
    item = item or job()
    queue.enqueue(item)
    lease = queue.claim()
    assert lease
    assert queue.finish(lease, "done", report=report(item))


def publication(db):
    with psycopg.connect(db, row_factory=dict_row) as conn:
        return conn.execute(
            "SELECT state, attempt_count, create_attempted, check_run_id, error_code "
            "FROM saas_advisory_publications"
        ).fetchone()


def ready_retry(db):
    with psycopg.connect(db) as conn:
        conn.execute("UPDATE saas_advisory_publications SET available_at=clock_timestamp()")


async def publish(queue, github, key, *, attempts=2):
    async with httpx.AsyncClient(
        base_url="https://api.github.com/", transport=httpx.MockTransport(github), trust_env=False
    ) as client:
        publisher = AdvisoryPublisher(
            queue, lambda item: ScopedCheckPublisher("123", key, client, item),
            Redactor([key]), allowed_installations=(7,), timeout_seconds=30, max_attempts=attempts,
        )
        return await publisher.run_once()


async def test_worker_to_check_publication_and_snapshot_dedup(db, key):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    queue.enqueue(job())
    assert await run_worker(queue, HostedGitHub(), FakeModel(), key)
    assert publication(db)["state"] == "pending"
    # Another delivery for the exact same immutable PR snapshot is deduped
    # at the publication outbox even though it has its own advisory run.
    reviewed(queue, job())
    github = PublishingGitHub()
    assert await publish(queue, github, key)
    assert publication(db) == {
        "state":"published", "attempt_count":1, "create_attempted":True,
        "check_run_id":100, "error_code":None,
    }
    assert len(github.created) == 1
    summary = github.created[0]["output"]["summary"]
    assert "Not a merge gate" in summary and "CI evidence was not verified" in summary
    assert HEAD in summary and BASE in summary
    assert "[REDACTED]" in summary
    assert not await publish(queue, github, key)


async def test_lost_post_response_reconciles_without_second_create(db, key):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    reviewed(queue)
    github = PublishingGitHub(lose_response=True)
    assert await publish(queue, github, key)
    row = publication(db)
    assert row["state"] == "pending" and row["create_attempted"]
    ready_retry(db)
    assert await publish(queue, github, key)
    assert publication(db)["state"] == "published"
    assert publication(db)["check_run_id"] == 100
    assert len(github.created) == 1
    summary = github.created[0]["output"]["summary"]
    assert "@someone" not in summary and "＠someone" in summary
    # Untrusted backticks cannot break out of the one controlled code block.
    assert summary.count("```") == 2


async def test_ambiguous_network_failure_never_reposts(db, key):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    reviewed(queue)
    github = PublishingGitHub(lose_response=True, no_remote=True)
    assert await publish(queue, github, key)
    ready_retry(db)
    assert await publish(queue, github, key)
    row = publication(db)
    assert row["state"] == "ambiguous" and row["create_attempted"]
    assert row["check_run_id"] is None
    assert len(github.created) == 1
    assert not await publish(queue, github, key)


@pytest.mark.parametrize("move_after_list", [False, True])
async def test_stale_before_publication_never_creates_check(db, key, move_after_list):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    reviewed(queue)
    github = PublishingGitHub(move_after_list=move_after_list)
    if not move_after_list:
        github.base = OTHER
    assert await publish(queue, github, key)
    assert publication(db)["state"] == "skipped"
    assert not github.created


async def test_invalid_result_and_unapproved_installation(db, key):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    reviewed(queue, job(installation=99))
    github = PublishingGitHub()
    assert not await publish(queue, github, key)
    assert not github.requests
    reviewed(queue, job())
    # Corrupted stored report cannot turn into a check.
    with psycopg.connect(db) as conn:
        conn.execute("UPDATE saas_webhook_jobs SET result=jsonb_set(result,'{verification,tests}',"
                     "'\"pass\"') WHERE installation_id=7")
    assert await publish(queue, github, key)
    assert not github.created
    with psycopg.connect(db) as conn:
        assert conn.execute("SELECT state FROM saas_advisory_publications WHERE installation_id=7"
                            ).fetchone() == ("failed",)


def test_publication_create_fencing_and_scope(db):
    queue = PostgresQueue(db, 10, 10)
    queue.initialize()
    reviewed(queue)
    first = queue.claim_publication(60,3,(7,))
    assert first
    wrong = replace(first, request=replace(first.request, repository_id=999))
    assert not queue.mark_check_create_attempted(wrong)
    assert not queue.finish_publication(wrong,"published",check_run_id=99)
    assert queue.mark_check_create_attempted(first)
    assert not queue.mark_check_create_attempted(first)
    with psycopg.connect(db) as conn:
        conn.execute("UPDATE saas_advisory_publications SET lease_until=clock_timestamp()-interval '1s'")
    second = queue.claim_publication(60,3,(7,))
    assert second and second.create_attempted
    assert not queue.finish_publication(first,"published",check_run_id=99)
    assert not queue.mark_check_create_attempted(second)
    assert queue.finish_publication(second,"published",check_run_id=100)


def test_publisher_requires_explicit_consent(key):
    cfg = dict(database_url="unused", app_id="1", private_key=key,
               allowed_installations=(7,), publication_approved=True)
    PublisherSettings(**cfg)
    for patch in ({"publication_approved":False},{"allowed_installations":()}):
        with pytest.raises(ValidationError):
            PublisherSettings(**(cfg|patch))


def test_upgrade_v2_backfills_reviewed_results(db):
    from psycopg.types.json import Jsonb

    from pr_review.saas_queue import _SCHEMA, _WORKER_SCHEMA

    item = job()
    with psycopg.connect(db) as conn:
        conn.execute("CREATE TABLE saas_schema_migrations (version integer PRIMARY KEY)")
        conn.execute("INSERT INTO saas_schema_migrations VALUES (1),(2)")
        conn.execute(_SCHEMA)
        conn.execute(_WORKER_SCHEMA)
        conn.execute(
            """INSERT INTO saas_webhook_jobs
            (id,delivery_id,body_digest,installation_id,repository_id,repository_name,
             pr_number,pr_id,head_sha,base_sha,action,status,result)
            VALUES (gen_random_uuid(),%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'done',%s)""",
            (item.delivery_id,item.body_digest,item.installation_id,item.repository_id,
             item.repository_name,item.pr_number,item.pr_id,item.head_sha,item.base_sha,item.action,
             Jsonb(report(item))),
        )
    queue = PostgresQueue(db,10,10)
    queue.initialize()
    queue.initialize()
    lease = queue.claim_publication(60,3,(7,))
    assert lease and lease.request == item and not lease.create_attempted
    assert queue.claim_publication(60,3,(7,)) is None


async def test_publisher_adapter_rejects_enforcing_check_even_if_called_directly(key):
    from pr_review.github import GitHubError

    github = PublishingGitHub()
    async with httpx.AsyncClient(
        base_url="https://api.github.com/", transport=httpx.MockTransport(github), trust_env=False
    ) as client:
        scoped = ScopedCheckPublisher("123", key, client, job())
        with pytest.raises(GitHubError, match="non-enforcing"):
            await scoped._request(
                "POST",f"/repos/{REPO}/check-runs","installation-secret",
                payload={"name":CHECK_NAME,"head_sha":HEAD,"status":"completed","conclusion":"success"},
            )
        with pytest.raises(GitHubError, match="outside advisory publisher scope"):
            await scoped._request("POST",f"/repos/{REPO}/issues/1/comments","installation-secret")
    assert not github.requests


async def test_discussion_changed_before_publish_is_skipped(db,key):
    queue = PostgresQueue(db,10,10)
    queue.initialize()
    reviewed(queue)
    github = PublishingGitHub()
    github.comments = [{"id": 42,"body":"New concern","user":{"login":"reviewer"}}]
    assert await publish(queue,github,key)
    assert publication(db)["state"] == "skipped"
    assert not github.created


def test_new_discussion_at_same_sha_gets_distinct_outbox(db):
    queue = PostgresQueue(db,10,10)
    queue.initialize()
    reviewed(queue)
    item = job()
    queue.enqueue(item)
    lease = queue.claim()
    assert lease
    revised = report(item)
    revised["discussion_fingerprint"] = "f"*64
    assert queue.finish(lease,"done",report=revised)
    with psycopg.connect(db) as conn:
        assert conn.execute("SELECT count(*) FROM saas_advisory_publications").fetchone()[0] == 2
