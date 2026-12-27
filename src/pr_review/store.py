"""Single-host durable queue and canonical audit, with redacted JSONL mirrors.

All SQLite and filesystem work is offloaded from the event loop. SQLite transactions
serialize admission/cancellation. One service process owns the database (see app.py).
"""

import asyncio
import json
import os
import sqlite3
import stat
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any, TypeVar

from .models import Decision, Event, ReviewDecision, run_key
from .redaction import Redactor

T = TypeVar("T")


class QueueFull(RuntimeError):
    pass


class ReplayError(RuntimeError):
    pass


class Store:
    def __init__(self, directory: Path, redactor: Redactor) -> None:
        self.directory = directory
        self.redactor = redactor
        self._lock = threading.Lock()

    async def _call(self, operation: Callable[[sqlite3.Connection], T]) -> T:
        def execute() -> T:
            with self._lock:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                # Private storage, including on upgrade from the original mode.
                path = self.directory / "agent.sqlite"
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                        raise RuntimeError("Database must be an operator-owned regular file")
                    os.fchmod(fd,0o600)
                finally:
                    os.close(fd)
                with closing(sqlite3.connect(path, timeout=10)) as db:
                    with db:
                        db.row_factory = sqlite3.Row
                        db.execute("PRAGMA foreign_keys=ON")
                        db.execute("PRAGMA secure_delete=ON")
                        return operation(db)

        return await asyncio.to_thread(execute)

    async def initialize(self) -> None:
        def initialize(db: sqlite3.Connection) -> None:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY, repository TEXT NOT NULL, pr_number INTEGER NOT NULL,
                    head_sha TEXT NOT NULL, base_sha TEXT, fingerprint TEXT, policy_fingerprint TEXT, status TEXT NOT NULL,
                    created REAL NOT NULL, updated REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                    result TEXT, error TEXT, publication TEXT, available REAL NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS deliveries (
                    id TEXT PRIMARY KEY, digest TEXT NOT NULL, run_id TEXT NOT NULL REFERENCES runs(id));
                CREATE TABLE IF NOT EXISTS audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES runs(id),
                    event TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS audit_run ON audit(run_id, seq);
            """)
            # Upgrade old single-row-per-head databases without dropping audit or delivery IDs.
            columns = {row["name"] for row in db.execute("PRAGMA table_info(runs)")}
            if "fingerprint" not in columns:
                db.commit()
                db.execute("PRAGMA foreign_keys=OFF")
                db.executescript("""
                    BEGIN IMMEDIATE;
                    CREATE TABLE runs_v2 (
                        id TEXT PRIMARY KEY, repository TEXT NOT NULL, pr_number INTEGER NOT NULL,
                        head_sha TEXT NOT NULL, base_sha TEXT, fingerprint TEXT,
                        policy_fingerprint TEXT, status TEXT NOT NULL,
                        created REAL NOT NULL, updated REAL NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 0, result TEXT, error TEXT,
                        publication TEXT, available REAL NOT NULL DEFAULT 0);
                    INSERT INTO runs_v2(id,repository,pr_number,head_sha,base_sha,status,
                            created,updated,attempts,result,error,publication,available)
                        SELECT id,repository,pr_number,head_sha,base_sha,status,
                            created,updated,attempts,result,error,publication,available FROM runs;
                    DROP TABLE runs;
                    ALTER TABLE runs_v2 RENAME TO runs;
                    COMMIT;
                """)
                db.execute("PRAGMA foreign_keys=ON")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(runs)")}
            if "reconciled" not in columns:
                db.execute("ALTER TABLE runs ADD COLUMN reconciled REAL NOT NULL DEFAULT 0")
            if "evidence_pruned" not in columns:
                db.execute("ALTER TABLE runs ADD COLUMN evidence_pruned INTEGER NOT NULL DEFAULT 0")
            db.execute("CREATE INDEX IF NOT EXISTS runs_head ON runs(repository,pr_number,head_sha,created)")
            db.execute("UPDATE runs SET status='queued' WHERE status IN ('running','publishing')")

        await self._call(initialize)

    async def enqueue(
        self, event: Event, delivery: str, digest: str, limit: int, current_base: str | None = None,
        fingerprint: str | None = None, policy_fingerprint: str | None = None,
    ) -> tuple[dict[str, Any], bool, list[str]]:
        def enqueue(db: sqlite3.Connection) -> tuple[dict[str, Any], bool, list[str]]:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT * FROM deliveries WHERE id=?", (delivery,)).fetchone()
            if old:
                if old["digest"] != digest:
                    raise ReplayError("Delivery ID was reused with different content")
                return (
                    dict(db.execute("SELECT * FROM runs WHERE id=?", (old["run_id"],)).fetchone()),
                    False,
                    [],
                )
            existing = db.execute(
                "SELECT * FROM runs WHERE repository=? AND pr_number=? AND head_sha=? ORDER BY created DESC LIMIT 1",
                (event.repository, event.pr_number, event.head_sha),
            ).fetchone()
            if existing:
                active = existing["status"] in {"queued", "running", "publishing"}
                passed = (
                    existing["status"] == "completed" and existing["result"]
                    and ReviewDecision.model_validate_json(existing["result"]).decision == Decision.PASS
                )
                changed = (
                    (current_base is not None and current_base != existing["base_sha"])
                    or fingerprint != existing["fingerprint"]
                    or policy_fingerprint != existing["policy_fingerprint"]
                )
                restart = (
                    changed or existing["status"] == "cancelled"
                    or (event.action in {"reopened", "edited", "manual"} and not active and not passed)
                )
                if not restart:
                    db.execute("INSERT INTO deliveries VALUES (?,?,?)", (delivery, digest, existing["id"]))
                    return dict(existing), False, []
            queued = db.execute(
                "SELECT COUNT(*) FROM runs WHERE status IN ('queued','running','publishing')"
            ).fetchone()[0]
            superseded = [
                row[0]
                for row in db.execute(
                    "SELECT id FROM runs WHERE repository=? AND pr_number=? AND status IN ('queued','running','publishing')",
                    (event.repository, event.pr_number),
                )
            ]
            if queued - len(superseded) >= limit:
                raise QueueFull("Queue is at capacity")
            now = time.time()
            db.execute(
                "UPDATE runs SET status='cancelled', updated=? WHERE repository=? AND pr_number=? AND status IN ('queued','running','publishing')",
                (now, event.repository, event.pr_number),
            )
            run_id = uuid.uuid4().hex if existing else run_key(event.repository, event.pr_number, event.head_sha)
            db.execute(
                "INSERT INTO runs(id,repository,pr_number,head_sha,base_sha,fingerprint,policy_fingerprint,status,created,updated) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (run_id, event.repository, event.pr_number, event.head_sha, current_base, fingerprint, policy_fingerprint, "queued", now, now),
            )
            db.execute("INSERT INTO deliveries VALUES (?,?,?)", (delivery, digest, run_id))
            self._insert_audit(db, run_id, "enqueued", event.model_dump())
            for previous in superseded:
                self._insert_audit(db, previous, "cancelled", {"superseded_by": run_id})
            db.commit()
            for identifier in [run_id, *superseded]:
                self._mirror(db, identifier)
            return (
                dict(db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()),
                True,
                superseded,
            )

        return await self._call(enqueue)

    async def get(self, run_id: str) -> dict[str, Any] | None:
        def get(db: sqlite3.Connection) -> dict[str, Any] | None:
            row = db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            return dict(row) if row else None

        return await self._call(get)

    async def find(self, repository: str, number: int, head: str) -> dict[str, Any] | None:
        def find(db: sqlite3.Connection) -> dict[str, Any] | None:
            row = db.execute(
                "SELECT * FROM runs WHERE repository=? AND pr_number=? AND head_sha=? ORDER BY created DESC LIMIT 1",
                (repository, number, head),
            ).fetchone()
            return dict(row) if row else None

        return await self._call(find)

    async def previous_pass(self, repository: str, number: int, head: str) -> dict[str, Any] | None:
        """Only the latest terminal generation, if a clean published PASS, is a checkpoint."""
        def find(db: sqlite3.Connection) -> dict[str, Any] | None:
            row = db.execute(
                "SELECT * FROM runs WHERE repository=? AND pr_number=? "
                "AND status IN ('completed','failed','cancelled') ORDER BY created DESC LIMIT 1",
                (repository, number),
            ).fetchone()
            if (
                row is not None and row["head_sha"] != head and row["status"] == "completed"
                and row["result"] and row["publication"] and row["base_sha"]
            ):
                decision = ReviewDecision.model_validate_json(row["result"])
                # Even low-severity unresolved findings require full re-review.
                if decision.decision == Decision.PASS and not decision.findings and not row["evidence_pruned"]:
                    return dict(row)
            return None

        return await self._call(find)

    async def reconcile_candidates(self, limit: int = 20) -> list[dict[str, Any]]:
        """Bounded fair sweep, only the newest completed decision per PR/head."""
        def candidates(db: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = db.execute(
                """SELECT r.* FROM runs r
                   WHERE r.status='completed' AND r.publication IS NOT NULL AND r.result IS NOT NULL
                     AND json_extract(r.result,'$.decision')='pass'
                     AND NOT EXISTS (SELECT 1 FROM runs n WHERE n.repository=r.repository
                         AND n.pr_number=r.pr_number AND n.head_sha=r.head_sha
                         AND n.status='completed' AND n.created>r.created)
                   ORDER BY r.reconciled,r.created LIMIT ?""", (limit,),
            )
            return [dict(row) for row in rows]
        return await self._call(candidates)

    async def reconcile_checked(self, run_id: str) -> None:
        await self._call(lambda db: db.execute("UPDATE runs SET reconciled=? WHERE id=?", (time.time(),run_id)))

    async def prune_sensitive(self, days: int) -> int:
        """Delete expired terminal evidence, retain minimal decision/replay metadata."""
        def prune(db: sqlite3.Connection) -> int:
            rows = db.execute(
                """SELECT id,result FROM runs WHERE updated<? AND evidence_pruned=0
                   AND status IN ('completed','failed','cancelled') ORDER BY updated LIMIT 100""",
                (time.time() - days*86400,),
            ).fetchall()
            for row in rows:
                result = row["result"]
                minimal = (
                    ReviewDecision(decision=ReviewDecision.model_validate_json(result).decision,gates=[])
                    .model_dump_json() if result else None
                )
                db.execute("DELETE FROM audit WHERE run_id=?", (row["id"],))
                db.execute(
                    "UPDATE runs SET result=?, error=NULL, evidence_pruned=1 WHERE id=?",
                    (minimal,row["id"]),
                )
                (self.directory / f"{row['id']}.jsonl").unlink(missing_ok=True)
            return len(rows)
        return await self._call(prune)


    async def claim(self, max_attempts: int) -> dict[str, Any] | None:
        def claim(db: sqlite3.Connection) -> dict[str, Any] | None:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE runs SET status='failed', error='Retry budget exhausted after restart' WHERE status='queued' AND attempts>=?",
                (max_attempts,),
            )
            row = db.execute(
                "SELECT * FROM runs WHERE status='queued' AND available<=? ORDER BY created LIMIT 1",
                (time.time(),),
            ).fetchone()
            if row is None:
                return None
            db.execute(
                "UPDATE runs SET status='running', attempts=attempts+1, updated=? WHERE id=?",
                (time.time(), row["id"]),
            )
            return dict(db.execute("SELECT * FROM runs WHERE id=?", (row["id"],)).fetchone())

        return await self._call(claim)

    async def update(self, run_id: str, **fields: Any) -> None:
        allowed = {"status", "base_sha", "fingerprint", "policy_fingerprint", "result", "error", "publication", "available"}
        if not fields or not set(fields) <= allowed:
            raise ValueError("Unsupported update")
        values = {
            key: (
                json.dumps(self.redactor.value(json.loads(value)))
                if key in {"result", "publication"} and value is not None
                else self.redactor.value(value)
            )
            for key, value in fields.items()
        }
        values["updated"] = time.time()

        def update(db: sqlite3.Connection) -> None:
            db.execute(
                "UPDATE runs SET "
                + ",".join(f"{key}=?" for key in values)
                + " WHERE id=? AND status!='cancelled'",
                (*values.values(), run_id),
            )

        await self._call(update)

    def _insert_audit(self, db: sqlite3.Connection, run_id: str, kind: str, data: Any) -> None:
        event = json.dumps(
            self.redactor.value({"at": time.time(), "run_id": run_id, "kind": kind, "data": data}),
            ensure_ascii=True,
            separators=(",", ":"),
        )
        db.execute("INSERT INTO audit(run_id,event) VALUES (?,?)", (run_id, event))

    def _mirror(self, db: sqlite3.Connection, run_id: str) -> None:
        # SQLite is canonical. Export atomically to repair a torn JSONL mirror.
        events = db.execute(
            "SELECT event FROM audit WHERE run_id=? ORDER BY seq", (run_id,)
        ).fetchall()
        path = self.directory / f"{run_id}.jsonl"
        temporary = path.with_suffix(".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK,0o600)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise RuntimeError("Audit mirror must be a regular file")
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as output:
            for row in events:
                output.write(row[0] + "\n")
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)

    async def audit(self, run_id: str, kind: str, data: Any) -> None:
        def write(db: sqlite3.Connection) -> None:
            self._insert_audit(db, run_id, kind, data)
            db.commit()
            self._mirror(db, run_id)

        await self._call(write)

    async def audit_events(self, run_id: str) -> list[dict[str, Any]]:
        return await self._call(
            lambda db: [
                json.loads(row[0])
                for row in db.execute(
                    "SELECT event FROM audit WHERE run_id=? ORDER BY seq", (run_id,)
                )
            ]
        )
