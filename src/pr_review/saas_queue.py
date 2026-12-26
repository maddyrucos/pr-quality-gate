"""PostgreSQL-backed ingress queue for a single GitHub App.

No repository content or credentials are stored. Workers are not started here.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row

# A stable, application-specific advisory lock serializes short admission
# transactions, including quota checks, across all ingress replicas.
_ADMISSION_LOCK = 706429513
_SCHEMA = """
CREATE TABLE IF NOT EXISTS saas_webhook_jobs (
    id uuid PRIMARY KEY,
    delivery_id uuid NOT NULL UNIQUE,
    body_digest char(64) NOT NULL UNIQUE CHECK (body_digest ~ '^[0-9a-f]{64}$'),
    installation_id bigint NOT NULL CHECK (installation_id > 0),
    repository_id bigint NOT NULL CHECK (repository_id > 0),
    repository_name text NOT NULL,
    pr_number bigint NOT NULL CHECK (pr_number > 0),
    pr_id bigint NOT NULL CHECK (pr_id > 0),
    head_sha char(40) NOT NULL CHECK (head_sha ~ '^[0-9a-f]{40}$'),
    base_sha char(40) NOT NULL CHECK (base_sha ~ '^[0-9a-f]{40}$'),
    action text NOT NULL CHECK (action IN
        ('opened','reopened','synchronize','ready_for_review')),
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','leased','done','failed')),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_token uuid,
    lease_until timestamptz,
    CHECK ((status = 'leased') = (lease_token IS NOT NULL AND lease_until IS NOT NULL)),
    CHECK ((lease_token IS NULL) = (lease_until IS NULL))
);
CREATE TABLE IF NOT EXISTS saas_webhook_deliveries (
    delivery_id uuid PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES saas_webhook_jobs(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS saas_deliveries_job_idx ON saas_webhook_deliveries (job_id);
CREATE INDEX IF NOT EXISTS saas_jobs_active_idx ON saas_webhook_jobs
    (received_at, id) WHERE status IN ('queued','leased');
CREATE INDEX IF NOT EXISTS saas_jobs_tenant_idx ON saas_webhook_jobs
    (installation_id, repository_id, received_at) WHERE status IN ('queued','leased');
"""


class DeliveryConflict(Exception):
    """Authenticated delivery identifier was reused with a different body."""


class QueueCapacity(Exception):
    """Admission would exceed configured active-job limits."""


@dataclass(frozen=True)
class ReviewRequest:
    delivery_id: UUID
    body_digest: str
    installation_id: int
    repository_id: int
    repository_name: str
    pr_number: int
    pr_id: int
    head_sha: str
    base_sha: str
    action: str


@dataclass(frozen=True)
class Admission:
    job_id: UUID
    duplicate: bool


@dataclass(frozen=True)
class Lease:
    job_id: UUID
    request: ReviewRequest
    token: UUID


class PostgresQueue:
    def __init__(self, dsn: str, max_queue: int, max_per_installation: int) -> None:
        self.dsn = dsn
        self.max_queue = max_queue
        self.max_per_installation = max_per_installation

    @contextmanager
    def _connection(self) -> Iterator[psycopg.Connection[dict[str, Any]]]:
        # Hard limits protect the webhook response deadline; the proxy must
        # independently bound concurrent requests and connection counts.
        with psycopg.connect(
            self.dsn, connect_timeout=3, client_encoding="UTF8",
            row_factory=dict_row,
        ) as connection:
            connection.execute("SET LOCAL statement_timeout = '3000ms'")
            connection.execute("SET LOCAL lock_timeout = '2000ms'")
            yield connection

    def initialize(self) -> None:
        with self._connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (_ADMISSION_LOCK,))
            conn.execute("""CREATE TABLE IF NOT EXISTS saas_schema_migrations (
                version integer PRIMARY KEY,
                applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
            )""")
            applied = conn.execute("SELECT version FROM saas_schema_migrations").fetchall()
            versions = {row["version"] for row in applied}
            if versions - {1}:
                raise RuntimeError("Unsupported hosted ingress schema version")
            if 1 not in versions:
                conn.execute(_SCHEMA)
                conn.execute("INSERT INTO saas_schema_migrations (version) VALUES (1)")

    def healthy(self) -> None:
        with self._connection() as conn:
            conn.execute("SELECT 1 FROM saas_webhook_jobs LIMIT 1")

    def enqueue(self, request: ReviewRequest) -> Admission:
        with self._connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (_ADMISSION_LOCK,))
            existing = conn.execute(
                """SELECT j.id, j.body_digest FROM saas_webhook_deliveries AS d
                   JOIN saas_webhook_jobs AS j ON j.id = d.job_id WHERE d.delivery_id = %s""",
                (request.delivery_id,),
            ).fetchone()
            if existing:
                if existing["body_digest"] != request.body_digest:
                    raise DeliveryConflict()
                return Admission(existing["id"], True)
            # The delivery header is not covered by GitHub's body HMAC. Exact
            # authenticated body replay must still deduplicate under a new ID.
            existing = conn.execute(
                "SELECT id FROM saas_webhook_jobs WHERE body_digest = %s",
                (request.body_digest,),
            ).fetchone()
            if existing:
                conn.execute(
                    "INSERT INTO saas_webhook_deliveries (delivery_id, job_id) VALUES (%s,%s)",
                    (request.delivery_id, existing["id"]),
                )
                return Admission(existing["id"], True)
            counts = conn.execute(
                """SELECT count(*) AS total,
                   count(*) FILTER (WHERE installation_id = %s) AS tenant
                   FROM saas_webhook_jobs WHERE status IN ('queued','leased')""",
                (request.installation_id,),
            ).fetchone()
            assert counts is not None
            if counts["total"] >= self.max_queue or counts["tenant"] >= self.max_per_installation:
                raise QueueCapacity()
            job_id = uuid4()
            conn.execute(
                """INSERT INTO saas_webhook_jobs
                   (id,delivery_id,body_digest,installation_id,repository_id,repository_name,
                    pr_number,pr_id,head_sha,base_sha,action)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (job_id, request.delivery_id, request.body_digest, request.installation_id,
                 request.repository_id, request.repository_name, request.pr_number, request.pr_id,
                 request.head_sha, request.base_sha, request.action),
            )
            conn.execute(
                "INSERT INTO saas_webhook_deliveries (delivery_id, job_id) VALUES (%s,%s)",
                (request.delivery_id, job_id),
            )
            return Admission(job_id, False)

    def claim(self, lease_seconds: int = 60) -> Lease | None:
        """Internal worker contract, never exposed by the ingress HTTP service."""
        if not 1 <= lease_seconds <= 3600:
            raise ValueError("Invalid lease duration")
        token = uuid4()
        with self._connection() as conn:
            row = conn.execute(
                """WITH chosen AS (
                    SELECT id FROM saas_webhook_jobs
                    WHERE status = 'queued'
                       OR (status = 'leased' AND lease_until <= clock_timestamp())
                    ORDER BY received_at, id
                    LIMIT 1 FOR UPDATE SKIP LOCKED
                )
                UPDATE saas_webhook_jobs AS j
                SET status='leased', lease_token=%s,
                    lease_until=clock_timestamp() + %s * interval '1 second'
                FROM chosen WHERE j.id = chosen.id
                RETURNING j.*""", (token, lease_seconds),
            ).fetchone()
            if row is None:
                return None
            request = ReviewRequest(**{
                name: row[name] for name in ReviewRequest.__dataclass_fields__
            })
            return Lease(row["id"], request, token)

    def finish(self, lease: Lease, outcome: Literal["done", "failed"]) -> bool:
        """Fence stale workers and prevent cross-tenant/repository completion."""
        if outcome not in ("done", "failed"):
            raise ValueError("Invalid outcome")
        with self._connection() as conn:
            result = conn.execute(
                """UPDATE saas_webhook_jobs SET status=%s, lease_token=NULL, lease_until=NULL
                   WHERE id=%s AND installation_id=%s AND repository_id=%s
                     AND status='leased' AND lease_token=%s AND lease_until > clock_timestamp()""",
                (outcome, lease.job_id, lease.request.installation_id,
                 lease.request.repository_id, lease.token),
            )
            return result.rowcount == 1
