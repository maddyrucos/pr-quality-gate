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
            # journal_mode cannot change inside a transaction. The schema reads,
            # DDL, backfill, version marker and recovery below must share one
            # explicit write transaction. executescript would implicitly commit.
            for attempt in range(5):
                try:
                    db.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError as error:
                    if error.sqlite_errorcode not in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED) or attempt == 4:
                        raise
                    time.sleep(0.05 * (attempt + 1))
            # The original runs table may need a rebuild referenced by FKs.
            # Check all foreign keys before committing; restore enforcement
            # outside the transaction even on an interrupted migration.
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS runs (
                        id TEXT PRIMARY KEY, repository TEXT NOT NULL, pr_number INTEGER NOT NULL,
                        head_sha TEXT NOT NULL, base_sha TEXT, fingerprint TEXT, policy_fingerprint TEXT, status TEXT NOT NULL,
                        created REAL NOT NULL, updated REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                        result TEXT, error TEXT, publication TEXT, available REAL NOT NULL DEFAULT 0)
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS deliveries (
                        id TEXT PRIMARY KEY, digest TEXT NOT NULL, run_id TEXT NOT NULL REFERENCES runs(id))
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS audit (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES runs(id),
                        event TEXT NOT NULL)
                """)
                db.execute("CREATE INDEX IF NOT EXISTS audit_run ON audit(run_id, seq)")
                # Re-read schema only AFTER obtaining the database write lock.
                columns = {row["name"] for row in db.execute("PRAGMA table_info(runs)")}
                if "fingerprint" not in columns:
                    db.execute("""
                        CREATE TABLE runs_v2 (
                            id TEXT PRIMARY KEY, repository TEXT NOT NULL, pr_number INTEGER NOT NULL,
                            head_sha TEXT NOT NULL, base_sha TEXT, fingerprint TEXT,
                            policy_fingerprint TEXT, status TEXT NOT NULL,
                            created REAL NOT NULL, updated REAL NOT NULL,
                            attempts INTEGER NOT NULL DEFAULT 0, result TEXT, error TEXT,
                            publication TEXT, available REAL NOT NULL DEFAULT 0)
                    """)
                    db.execute("""
                        INSERT INTO runs_v2(id,repository,pr_number,head_sha,base_sha,status,
                                created,updated,attempts,result,error,publication,available)
                            SELECT id,repository,pr_number,head_sha,base_sha,status,
                                created,updated,attempts,result,error,publication,available FROM runs
                    """)
                    db.execute("DROP TABLE runs")
                    db.execute("ALTER TABLE runs_v2 RENAME TO runs")
                columns = {row["name"] for row in db.execute("PRAGMA table_info(runs)")}
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version > 1:
                    raise RuntimeError("Unsupported evidence store schema")
                # Recover an interrupted upgrade of the previous non-atomic
                # migration even if pass_intent was already added by that run.
                incomplete_intent = not {"pass_intent", "reconcile_error", "mirror_pruned"} <= columns
                for name, definition in (
                    ("reconciled", "REAL NOT NULL DEFAULT 0"),
                    ("evidence_pruned", "INTEGER NOT NULL DEFAULT 0"),
                    ("pass_intent", "INTEGER NOT NULL DEFAULT 0"),
                    ("reconcile_error", "INTEGER NOT NULL DEFAULT 0"),
                    ("mirror_pruned", "INTEGER NOT NULL DEFAULT 0"),
                ):
                    if name not in columns:
                        db.execute(f"ALTER TABLE runs ADD COLUMN {name} {definition}")
                if incomplete_intent:
                    # No reliable intent marker yet. Conservatively migrate
                    # every saved PASS, even failed/cancelled unacknowledged ones.
                    db.execute("UPDATE runs SET pass_intent=1 WHERE json_extract(result,'$.decision')='pass'")
                elif version == 0:
                    # Complete prior schema: never reactivate a positively
                    # retired (cancelled) intent. Recover non-cancelled saved
                    # PASS rows that could have missed the earlier backfill.
                    db.execute(
                        "UPDATE runs SET pass_intent=1 WHERE pass_intent=0 AND status!='cancelled' "
                        "AND json_extract(result,'$.decision')='pass'"
                    )
                db.execute(
                    "UPDATE runs SET reconcile_error=1 WHERE pass_intent=1 "
                    "AND (status!='completed' OR publication IS NULL)"
                )
                db.execute("CREATE INDEX IF NOT EXISTS runs_reconcile ON runs(pass_intent,reconciled,created)")
                db.execute("CREATE INDEX IF NOT EXISTS runs_reconcile_errors ON runs(reconcile_error) WHERE reconcile_error=1")
                db.execute("CREATE INDEX IF NOT EXISTS runs_head ON runs(repository,pr_number,head_sha,created)")
                db.execute("UPDATE runs SET status='queued' WHERE status IN ('running','publishing')")
                db.execute("PRAGMA user_version=1")
                if db.execute("PRAGMA foreign_key_check").fetchone():
                    raise RuntimeError("Invalid evidence store foreign keys")
                db.commit()
            except BaseException:
                db.rollback()
                raise
            finally:
                db.execute("PRAGMA foreign_keys=ON")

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
                    and existing["pass_intent"] and not existing["reconcile_error"]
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
                "UPDATE runs SET status='cancelled', updated=?, reconcile_error=CASE WHEN pass_intent=1 THEN 1 ELSE reconcile_error END WHERE repository=? AND pr_number=? AND status IN ('queued','running','publishing')",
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

    async def begin_publication(self, run_id: str, decision: Decision) -> bool:
        """Commit intent before the first external write; an unacknowledged PASS is unsafe."""
        def begin(db: sqlite3.Connection) -> bool:
            return db.execute(
                """UPDATE runs SET status='publishing',updated=?,
                   pass_intent=CASE WHEN ? THEN 1 ELSE pass_intent END,
                   reconcile_error=CASE WHEN ? THEN 1 ELSE reconcile_error END
                   WHERE id=? AND status!='cancelled'""",
                (time.time(), decision == Decision.PASS, decision == Decision.PASS, run_id),
            ).rowcount == 1
        return await self._call(begin)

    async def complete_publication(self, run_id: str, publication: dict[str, Any]) -> None:
        """Atomically acknowledge the successful external publication."""
        encoded = json.dumps(self.redactor.value(publication))
        await self._call(lambda db: db.execute(
            """UPDATE runs SET status='completed',publication=?,error=NULL,
               reconcile_error=0,updated=? WHERE id=? AND status='publishing'""",
            (encoded,time.time(),run_id),
        ))

    async def reconcile_candidates(self, limit: int = 20) -> list[dict[str, Any]]:
        """Rotate every possibly published PASS, irrespective of local run status."""
        def candidates(db: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = db.execute(
                """SELECT * FROM runs WHERE pass_intent=1
                   ORDER BY reconciled,created LIMIT ?""", (limit,),
            )
            return [dict(row) for row in rows]
        return await self._call(candidates)

    async def reconcile_checked(self, run_id: str) -> None:
        # Rotation must never clear a previously unresolved failure.
        await self._call(lambda db: db.execute("UPDATE runs SET reconciled=? WHERE id=?", (time.time(),run_id)))

    async def flag_reconcile_error(self, run_id: str) -> None:
        await self._call(lambda db: db.execute(
            "UPDATE runs SET reconcile_error=1 WHERE id=? AND pass_intent=1", (run_id,),
        ))

    async def has_reconciliation_errors(self) -> bool:
        return await self._call(lambda db: db.execute(
            "SELECT 1 FROM runs WHERE reconcile_error=1 LIMIT 1"
        ).fetchone() is not None)

    async def resolve_pass_intent(self, run_id: str) -> None:
        """Retire only after an exact withdrawal or verified newer ownership."""
        await self._call(lambda db: db.execute(
            """UPDATE runs SET pass_intent=0,reconcile_error=0,status='cancelled',updated=?
               WHERE id=? AND pass_intent=1""", (time.time(),run_id),
        ))

    async def prune_sensitive(self, days: int) -> int:
        """Bounded expiry and repair of exact per-run mirror/temp artifacts."""
        def remove_mirrors(run_id: str) -> None:
            # Run IDs originate internally; never let a corrupt database select
            # arbitrary filesystem paths.
            if len(run_id) != 32 or any(char not in "0123456789abcdef" for char in run_id):
                raise RuntimeError("Invalid run ID in evidence store")
            for suffix in (".jsonl", ".tmp"):
                (self.directory / f"{run_id}{suffix}").unlink(missing_ok=True)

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
                remove_mirrors(row["id"])
                db.execute("DELETE FROM audit WHERE run_id=?", (row["id"],))
                db.execute(
                    "UPDATE runs SET result=?, error=NULL, evidence_pruned=1,mirror_pruned=1 WHERE id=?",
                    (minimal,row["id"]),
                )
            # Upgrade repair: the old retention task could leave a torn .tmp
            # even after evidence_pruned was set. Do not glob or scan unbounded.
            repairs = db.execute(
                "SELECT id FROM runs WHERE evidence_pruned=1 AND mirror_pruned=0 LIMIT ?",
                (100-len(rows),),
            ).fetchall()
            for row in repairs:
                remove_mirrors(row["id"])
                db.execute("DELETE FROM audit WHERE run_id=?", (row["id"],))
                db.execute("UPDATE runs SET mirror_pruned=1 WHERE id=?", (row["id"],))
            return len(rows)+len(repairs)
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
            row = db.execute("SELECT evidence_pruned FROM runs WHERE id=?", (run_id,)).fetchone()
            if row is not None and row["evidence_pruned"]:
                return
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
