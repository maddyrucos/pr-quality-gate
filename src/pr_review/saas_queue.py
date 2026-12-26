"""PostgreSQL-backed ingress queue for a single GitHub App.

Webhook bodies and credentials are not stored. Completed advisory results may contain
redacted evidence; workers are separate processes.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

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


_WORKER_SCHEMA = """
ALTER TABLE saas_webhook_jobs
    ADD COLUMN attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    ADD COLUMN available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN result jsonb,
    ADD COLUMN error_code text,
    ADD COLUMN finished_at timestamptz;
"""


_PUBLICATION_SCHEMA = """
CREATE TABLE saas_advisory_publications (
    job_id uuid PRIMARY KEY REFERENCES saas_webhook_jobs(id) ON DELETE CASCADE,
    installation_id bigint NOT NULL,
    repository_id bigint NOT NULL,
    pr_id bigint NOT NULL,
    head_sha char(40) NOT NULL,
    base_sha char(40) NOT NULL,
    state text NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending','leased','published','skipped','failed','ambiguous')),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_token uuid,
    lease_until timestamptz,
    create_attempted boolean NOT NULL DEFAULT false,
    check_run_id bigint CHECK (check_run_id > 0),
    error_code text,
    finished_at timestamptz,
    UNIQUE (installation_id, repository_id, pr_id, base_sha, head_sha),
    CHECK ((state = 'leased') = (lease_token IS NOT NULL AND lease_until IS NOT NULL)),
    CHECK ((lease_token IS NULL) = (lease_until IS NULL)),
    CHECK ((state = 'published') = (check_run_id IS NOT NULL))
);
CREATE INDEX saas_publications_active_idx ON saas_advisory_publications (created_at,job_id)
    WHERE state IN ('pending','leased');
INSERT INTO saas_advisory_publications
    (job_id,installation_id,repository_id,pr_id,head_sha,base_sha)
SELECT id,installation_id,repository_id,pr_id,head_sha,base_sha
FROM saas_webhook_jobs
WHERE status='done' AND result->>'type'='advisory' AND result->>'status'='reviewed'
    AND result->>'head_sha'=head_sha AND result->>'base_sha'=base_sha
ORDER BY finished_at NULLS LAST,id
ON CONFLICT DO NOTHING;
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
    attempt: int = 1


@dataclass(frozen=True)
class PublicationLease:
    job_id: UUID
    request: ReviewRequest
    report: dict[str, Any]
    token: UUID
    attempt: int
    create_attempted: bool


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
            if versions - {1, 2, 3} or versions not in (set(), {1}, {1, 2}, {1, 2, 3}):
                raise RuntimeError("Unsupported hosted ingress schema version")
            if 1 not in versions:
                conn.execute(_SCHEMA)
                conn.execute("INSERT INTO saas_schema_migrations (version) VALUES (1)")
            if 2 not in versions:
                conn.execute(_WORKER_SCHEMA)
                conn.execute("INSERT INTO saas_schema_migrations (version) VALUES (2)")
            if 3 not in versions:
                conn.execute(_PUBLICATION_SCHEMA)
                conn.execute("INSERT INTO saas_schema_migrations (version) VALUES (3)")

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

    def claim(
        self,
        lease_seconds: int = 60,
        max_attempts: int = 3,
        allowed_installations: tuple[int, ...] | None = None,
    ) -> Lease | None:
        """Internal worker contract, never exposed by the ingress HTTP service."""
        if not 1 <= lease_seconds <= 3600 or not 1 <= max_attempts <= 5:
            raise ValueError("Invalid lease duration or attempt limit")
        if allowed_installations is not None and not allowed_installations:
            raise ValueError("Worker installation allowlist must not be empty")
        allowed = list(allowed_installations) if allowed_installations is not None else None
        token = uuid4()
        with self._connection() as conn:
            # Final attempt may die before acknowledging; expire exhausted work.
            conn.execute(
                """UPDATE saas_webhook_jobs SET status='failed', lease_token=NULL,
                   lease_until=NULL, error_code='attempt_limit', finished_at=clock_timestamp()
                   WHERE attempt_count >= %s
                     AND (%s::bigint[] IS NULL OR installation_id = ANY(%s::bigint[]))
                     AND (status='queued' OR (status='leased' AND lease_until <= clock_timestamp()))""",
                (max_attempts, allowed, allowed),
            )
            row = conn.execute(
                """WITH chosen AS (
                    SELECT id FROM saas_webhook_jobs
                    WHERE attempt_count < %s
                      AND (%s::bigint[] IS NULL OR installation_id = ANY(%s::bigint[]))
                      AND ((status = 'queued' AND available_at <= clock_timestamp())
                       OR (status = 'leased' AND lease_until <= clock_timestamp()))
                    ORDER BY received_at, id
                    LIMIT 1 FOR UPDATE SKIP LOCKED
                )
                UPDATE saas_webhook_jobs AS j
                SET status='leased', lease_token=%s, attempt_count=attempt_count+1,
                    lease_until=clock_timestamp() + %s * interval '1 second'
                FROM chosen WHERE j.id = chosen.id
                RETURNING j.*""", (max_attempts, allowed, allowed, token, lease_seconds),
            ).fetchone()
            if row is None:
                return None
            request = ReviewRequest(**{
                name: row[name] for name in ReviewRequest.__dataclass_fields__
            })
            return Lease(row["id"], request, token, row["attempt_count"])

    def finish(
        self,
        lease: Lease,
        outcome: Literal["done", "failed"],
        *,
        report: dict[str, Any] | None = None,
    ) -> bool:
        """Fence stale workers and prevent cross-tenant/repository completion."""
        if outcome not in ("done", "failed"):
            raise ValueError("Invalid outcome")
        with self._connection() as conn:
            result = conn.execute(
                """UPDATE saas_webhook_jobs SET status=%s, lease_token=NULL, lease_until=NULL,
                   finished_at=clock_timestamp(), result=%s, error_code=NULL
                   WHERE id=%s AND installation_id=%s AND repository_id=%s
                     AND status='leased' AND lease_token=%s AND lease_until > clock_timestamp()""",
                (outcome, Jsonb(report) if report is not None else None, lease.job_id,
                 lease.request.installation_id, lease.request.repository_id, lease.token),
            )
            if (result.rowcount == 1 and outcome == "done" and report is not None
                    and report.get("type") == "advisory" and report.get("status") == "reviewed"
                    and report.get("head_sha") == lease.request.head_sha
                    and report.get("base_sha") == lease.request.base_sha):
                # Transactional outbox: no publication work exists unless its
                # advisory report was durably committed by the lease holder.
                conn.execute(
                    """INSERT INTO saas_advisory_publications
                       (job_id,installation_id,repository_id,pr_id,head_sha,base_sha)
                       SELECT id,installation_id,repository_id,pr_id,head_sha,base_sha
                       FROM saas_webhook_jobs WHERE id=%s
                       ON CONFLICT DO NOTHING""", (lease.job_id,),
                )
            return result.rowcount == 1

    def retry(
        self, lease: Lease, *, error_code: str, max_attempts: int, delay_seconds: int
    ) -> bool:
        """Atomically reschedule a leased job, or mark its final failed attempt."""
        if not 1 <= max_attempts <= 5 or not 0 <= delay_seconds <= 3600:
            raise ValueError("Invalid retry policy")
        if error_code not in {"github_unavailable", "llm_unavailable", "timeout", "worker_error"}:
            raise ValueError("Invalid retry error code")
        with self._connection() as conn:
            result = conn.execute(
                """UPDATE saas_webhook_jobs
                   SET status=CASE WHEN attempt_count >= %s THEN 'failed' ELSE 'queued' END,
                       lease_token=NULL, lease_until=NULL, error_code=%s,
                       available_at=clock_timestamp() + %s * interval '1 second',
                       finished_at=CASE WHEN attempt_count >= %s THEN clock_timestamp()
                                       ELSE NULL END
                   WHERE id=%s AND installation_id=%s AND repository_id=%s
                     AND status='leased' AND lease_token=%s AND lease_until > clock_timestamp()""",
                (max_attempts, error_code, delay_seconds, max_attempts, lease.job_id,
                 lease.request.installation_id, lease.request.repository_id, lease.token),
            )
            return result.rowcount == 1

    def claim_publication(
        self, lease_seconds: int, max_attempts: int, allowed_installations: tuple[int, ...]
    ) -> PublicationLease | None:
        if not 1 <= lease_seconds <= 3600 or not 1 <= max_attempts <= 5 or not allowed_installations:
            raise ValueError("Invalid publication limits")
        allowed = list(allowed_installations)
        token = uuid4()
        with self._connection() as conn:
            conn.execute(
                """UPDATE saas_advisory_publications
                   SET state=CASE WHEN create_attempted THEN 'ambiguous' ELSE 'failed' END,
                       lease_token=NULL,lease_until=NULL,error_code='attempt_limit',
                       finished_at=clock_timestamp()
                   WHERE installation_id=ANY(%s) AND attempt_count >= %s
                     AND (state='pending' OR (state='leased' AND lease_until<=clock_timestamp()))""",
                (allowed,max_attempts),
            )
            row = conn.execute(
                """WITH chosen AS (
                     SELECT job_id FROM saas_advisory_publications
                     WHERE installation_id=ANY(%s) AND attempt_count < %s
                       AND ((state='pending' AND available_at<=clock_timestamp())
                            OR (state='leased' AND lease_until<=clock_timestamp()))
                     ORDER BY created_at,job_id LIMIT 1 FOR UPDATE SKIP LOCKED
                   ), claimed AS (
                     UPDATE saas_advisory_publications AS p
                     SET state='leased',lease_token=%s,attempt_count=attempt_count+1,
                         lease_until=clock_timestamp() + %s * interval '1 second'
                     FROM chosen WHERE p.job_id=chosen.job_id
                     RETURNING p.*
                   )
                   SELECT j.*,c.job_id,c.attempt_count AS publication_attempt,
                          c.create_attempted AS publication_create_attempted
                   FROM claimed c JOIN saas_webhook_jobs j ON j.id=c.job_id""",
                (allowed,max_attempts,token,lease_seconds),
            ).fetchone()
            if row is None:
                return None
            request = ReviewRequest(**{
                name: row[name] for name in ReviewRequest.__dataclass_fields__
            })
            return PublicationLease(
                row["job_id"], request, row["result"], token,
                row["publication_attempt"], row["publication_create_attempted"],
            )

    def mark_check_create_attempted(self, lease: PublicationLease) -> bool:
        """Commit intent BEFORE POST. No later lease may start a second POST."""
        with self._connection() as conn:
            result = conn.execute(
                """UPDATE saas_advisory_publications SET create_attempted=true
                   WHERE job_id=%s AND installation_id=%s AND repository_id=%s
                     AND state='leased' AND lease_token=%s AND lease_until>clock_timestamp()
                     AND create_attempted=false""",
                (lease.job_id,lease.request.installation_id,lease.request.repository_id,lease.token),
            )
            return result.rowcount == 1

    def finish_publication(
        self, lease: PublicationLease,
        state: Literal["published", "skipped", "failed", "ambiguous"],
        *, check_run_id: int | None = None, error_code: str | None = None,
    ) -> bool:
        if state not in ("published","skipped","failed","ambiguous"):
            raise ValueError("Invalid publication state")
        if (state == "published") != (check_run_id is not None):
            raise ValueError("Published publication requires a check ID")
        if error_code not in (None,"superseded","invalid_report","reconciliation_pending"):
            raise ValueError("Invalid publication error")
        with self._connection() as conn:
            result = conn.execute(
                """UPDATE saas_advisory_publications
                   SET state=%s,check_run_id=%s,error_code=%s,finished_at=clock_timestamp(),
                       lease_token=NULL,lease_until=NULL
                   WHERE job_id=%s AND installation_id=%s AND repository_id=%s
                     AND state='leased' AND lease_token=%s AND lease_until>clock_timestamp()""",
                (state,check_run_id,error_code,lease.job_id,lease.request.installation_id,
                 lease.request.repository_id,lease.token),
            )
            return result.rowcount == 1

    def retry_publication(
        self, lease: PublicationLease, *, max_attempts: int, delay_seconds: int, error_code: str
    ) -> bool:
        if not 1 <= max_attempts <= 5 or not 0 <= delay_seconds <= 3600:
            raise ValueError("Invalid publication retry policy")
        if error_code not in ("github_unavailable","timeout","reconciliation_pending","publisher_error"):
            raise ValueError("Invalid publication retry error")
        with self._connection() as conn:
            result = conn.execute(
                """UPDATE saas_advisory_publications
                   SET state=CASE WHEN attempt_count >= %s
                          THEN CASE WHEN create_attempted THEN 'ambiguous' ELSE 'failed' END
                          ELSE 'pending' END,
                       lease_token=NULL,lease_until=NULL,error_code=%s,
                       available_at=clock_timestamp()+%s*interval '1 second',
                       finished_at=CASE WHEN attempt_count >= %s THEN clock_timestamp()
                                       ELSE NULL END
                   WHERE job_id=%s AND installation_id=%s AND repository_id=%s
                     AND state='leased' AND lease_token=%s AND lease_until>clock_timestamp()""",
                (max_attempts,error_code,delay_seconds,max_attempts,lease.job_id,
                 lease.request.installation_id,lease.request.repository_id,lease.token),
            )
            return result.rowcount == 1
