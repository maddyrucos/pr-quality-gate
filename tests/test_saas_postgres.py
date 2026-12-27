"""Integration suite: SAAS_TEST_DATABASE_URL selects a disposable PostgreSQL DB."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

import pytest

psycopg = pytest.importorskip("psycopg")


from pr_review.saas_queue import (  # noqa: E402
    DeliveryConflict,
    PostgresQueue,
    QueueCapacity,
    ReviewRequest,
)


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


def test_allowlisted_claim_and_expired_last_attempt(db):
    q = PostgresQueue(db, 5, 5)
    q.initialize()
    q.enqueue(request(tenant=1))
    q.enqueue(request(tenant=2))
    lease = q.claim(max_attempts=1, allowed_installations=(2,))
    assert lease and lease.request.installation_id == 2
    with psycopg.connect(db) as conn:
        conn.execute("UPDATE saas_webhook_jobs SET lease_until=clock_timestamp() - interval '1s' "
                     "WHERE installation_id=2")
    assert not q.finish(lease, "done", report={"must": "not persist"})
    assert q.claim(max_attempts=1, allowed_installations=(2,)) is None
    with psycopg.connect(db) as conn:
        assert conn.execute("SELECT status, result, error_code FROM saas_webhook_jobs "
                            "WHERE installation_id=2").fetchone() == ("failed", None, "attempt_limit")
    assert q.claim(allowed_installations=(1,)) is not None


def test_upgrade_ingress_schema_preserves_jobs(db):
    from pr_review.saas_queue import _SCHEMA

    with psycopg.connect(db) as conn:
        conn.execute("CREATE TABLE saas_schema_migrations (version integer PRIMARY KEY)")
        conn.execute("INSERT INTO saas_schema_migrations VALUES (1)")
        conn.execute(_SCHEMA)
        item = request()
        job_id = uuid4()
        conn.execute(
            """INSERT INTO saas_webhook_jobs
            (id,delivery_id,body_digest,installation_id,repository_id,repository_name,
             pr_number,pr_id,head_sha,base_sha,action)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (job_id,item.delivery_id,item.body_digest,item.installation_id,item.repository_id,
             item.repository_name,item.pr_number,item.pr_id,item.head_sha,item.base_sha,item.action),
        )
        conn.execute("INSERT INTO saas_webhook_deliveries VALUES (%s,%s)", (item.delivery_id, job_id))
    # The actual version-one table has a default timestamp on its second column.
    with psycopg.connect(db) as conn:
        conn.execute("ALTER TABLE saas_schema_migrations ADD COLUMN "
                     "applied_at timestamptz NOT NULL DEFAULT clock_timestamp()")
    q = PostgresQueue(db, 5, 5)
    q.initialize()
    q.initialize()
    assert q.enqueue(item).job_id == job_id
    lease = q.claim()
    assert lease and lease.job_id == job_id and lease.attempt == 1
