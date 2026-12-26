"""Integration suite: SAAS_TEST_DATABASE_URL selects a disposable PostgreSQL DB."""

import hashlib
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

import pytest

psycopg = pytest.importorskip("psycopg")

from psycopg import sql  # noqa: E402
from psycopg.conninfo import make_conninfo  # noqa: E402

from pr_review.saas_queue import (  # noqa: E402
    DeliveryConflict,
    PostgresQueue,
    QueueCapacity,
    ReviewRequest,
)


@pytest.fixture
def db():
    url = os.environ.get("SAAS_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set SAAS_TEST_DATABASE_URL to run real PostgreSQL integration tests")
    schema = "test_saas_" + uuid4().hex
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    dsn = make_conninfo(url, options=f"-c search_path={schema}")
    try:
        yield dsn
    finally:
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def request(tenant=1, repo=2):
    return ReviewRequest(
        delivery_id=uuid4(), body_digest=hashlib.sha256(uuid4().bytes).hexdigest(),
        installation_id=tenant, repository_id=repo, repository_name="org/repo",
        pr_number=3, pr_id=4, head_sha="a"*40, base_sha="b"*40, action="opened",
    )


def test_durable_dedup_quota_and_scope(db):
    q = PostgresQueue(db, 3, 2)
    q.initialize()
    first = request()
    admission = q.enqueue(first)
    assert not admission.duplicate

    restarted = PostgresQueue(db, 3, 2)
    restarted.initialize()
    restarted.healthy()
    duplicate = restarted.enqueue(first)
    assert duplicate.duplicate and duplicate.job_id == admission.job_id
    alias = replace(first, delivery_id=uuid4())
    changed_header = restarted.enqueue(alias)
    assert changed_header.duplicate and changed_header.job_id == admission.job_id
    with pytest.raises(DeliveryConflict):
        restarted.enqueue(replace(alias, body_digest="f"*64))
    with pytest.raises(DeliveryConflict):
        restarted.enqueue(replace(first, body_digest="f"*64))
    restarted.enqueue(request(repo=9))
    with pytest.raises(QueueCapacity):
        restarted.enqueue(request(repo=10))
    restarted.enqueue(request(tenant=2, repo=2))
    with pytest.raises(QueueCapacity):
        restarted.enqueue(request(tenant=3, repo=2))


def test_claim_lease_fence_scope_and_recovery(db):
    q = PostgresQueue(db, 5, 5)
    q.initialize()
    item = request()
    q.enqueue(item)
    first = q.claim()
    assert first and first.request == item
    assert q.claim() is None
    wrong_scope = replace(first, request=replace(first.request, installation_id=999))
    assert not q.finish(wrong_scope, "done")
    wrong_scope = replace(first, request=replace(first.request, repository_id=999))
    assert not q.finish(wrong_scope, "done")
    # Simulate lease expiry in database time; no wall-clock sleeps.
    with psycopg.connect(db) as conn:
        conn.execute("UPDATE saas_webhook_jobs SET lease_until=clock_timestamp() - interval '1s'")
    second = q.claim()
    assert second and second.job_id == first.job_id and second.token != first.token
    assert not q.finish(first, "done")
    assert q.finish(second, "done")
    assert q.claim() is None
    assert not q.finish(second, "done")


def test_concurrent_deliveries_and_claims(db):
    q = PostgresQueue(db, 6, 6)
    q.initialize()
    item = request()
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(q.enqueue, [item]*6))
    assert len({result.job_id for result in results}) == 1
    assert sum(not result.duplicate for result in results) == 1
    for _ in range(5):
        q.enqueue(request())
    with ThreadPoolExecutor(max_workers=6) as pool:
        leases = list(pool.map(lambda _: q.claim(), range(6)))
    assert all(lease is not None for lease in leases)
    assert len({lease.job_id for lease in leases if lease is not None}) == 6
    assert q.claim() is None


def test_http_entrypoint_with_real_database(db):
    import json

    from fastapi.testclient import TestClient
    from test_saas_ingress import SECRET, headers, payload

    from pr_review.saas_app import SaaSSettings, create_app

    config = SaaSSettings(
        webhook_secret=SECRET, database_url=db, max_queue=1, max_per_installation=1
    )
    body = json.dumps(payload()).encode()
    signed = headers(body)
    with TestClient(create_app(config)) as client:
        response = client.post("/webhooks/github", content=body, headers=signed)
        assert response.status_code == 202
        job_id = response.json()["job_id"]

    # A new ASGI instance sees persisted admissions, not a local memory cache.
    with TestClient(create_app(config)) as client:
        response = client.post("/webhooks/github", content=body, headers=signed)
        assert response.status_code == 202
        assert response.json() == {"status": "accepted", "job_id": job_id, "duplicate": True}
        data = payload()
        data["pull_request"]["head"]["sha"] = "c"*40
        changed = json.dumps(data).encode()
        changed_headers = headers(changed)
        assert client.post("/webhooks/github", content=changed, headers=changed_headers).status_code == 503
        changed_headers["X-GitHub-Delivery"] = signed["X-GitHub-Delivery"]
        assert client.post("/webhooks/github", content=changed, headers=changed_headers).status_code == 409
