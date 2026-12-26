"""Single-host durable queue and canonical audit, with redacted JSONL mirrors.

All SQLite and filesystem work is offloaded from the event loop. SQLite transactions
serialize admission/cancellation. One service process owns the database (see app.py).
"""

import asyncio
import json
import os
import sqlite3
import threading
import time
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
                with closing(sqlite3.connect(self.directory / "agent.sqlite", timeout=10)) as db:
                    with db:
                        db.row_factory = sqlite3.Row
                        db.execute("PRAGMA foreign_keys=ON")
                        return operation(db)

        return await asyncio.to_thread(execute)

    async def initialize(self) -> None:
        def initialize(db: sqlite3.Connection) -> None:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY, repository TEXT NOT NULL, pr_number INTEGER NOT NULL,
                    head_sha TEXT NOT NULL, base_sha TEXT, status TEXT NOT NULL,
                    created REAL NOT NULL, updated REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                    result TEXT, error TEXT, publication TEXT, available REAL NOT NULL DEFAULT 0,
                    UNIQUE(repository, pr_number, head_sha));
                CREATE TABLE IF NOT EXISTS deliveries (
                    id TEXT PRIMARY KEY, digest TEXT NOT NULL, run_id TEXT NOT NULL REFERENCES runs(id));
                CREATE TABLE IF NOT EXISTS audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES runs(id),
                    event TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS audit_run ON audit(run_id, seq);
            """)
            db.execute("UPDATE runs SET status='queued' WHERE status IN ('running','publishing')")

        await self._call(initialize)

    async def enqueue(
        self, event: Event, delivery: str, digest: str, limit: int, current_base: str | None = None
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
                "SELECT * FROM runs WHERE repository=? AND pr_number=? AND head_sha=?",
                (event.repository, event.pr_number, event.head_sha),
            ).fetchone()
            if existing:
                # A repeated delivery stays idempotent. Explicit reopen may retry a
                # failed/non-passing head; a changed base invalidates old results.
                active = existing["status"] in {"queued", "running", "publishing"}
                passed = (
                    existing["status"] == "completed" and existing["result"]
                    and ReviewDecision.model_validate_json(existing["result"]).decision == Decision.PASS
                )
                base_changed = (
                    current_base is not None and existing["base_sha"] is not None
                    and current_base != existing["base_sha"]
                )
                restart = not active and (
                    base_changed or (event.action == "reopened" and not passed)
                    or existing["status"] == "cancelled"
                )
                superseded: list[str] = []
                if restart:
                    queued = db.execute(
                        "SELECT COUNT(*) FROM runs WHERE status IN ('queued','running','publishing')"
                    ).fetchone()[0]
                    superseded = [row[0] for row in db.execute(
                        "SELECT id FROM runs WHERE repository=? AND pr_number=? "
                        "AND status IN ('queued','running','publishing')",
                        (event.repository, event.pr_number),
                    )]
                    if queued - len(superseded) >= limit:
                        raise QueueFull("Queue is at capacity")
                    for previous in superseded:
                        db.execute("UPDATE runs SET status='cancelled', updated=? WHERE id=?",
                                   (time.time(), previous))
                        self._insert_audit(db, previous, "cancelled", {"superseded_by": existing["id"]})
                    db.execute(
                        "UPDATE runs SET status='queued', updated=?, attempts=0, result=NULL, "
                        "error=NULL, publication=NULL, base_sha=NULL, available=0 WHERE id=?",
                        (time.time(), existing["id"]),
                    )
                    self._insert_audit(db, existing["id"], "reenqueued", event.model_dump())
                db.execute(
                    "INSERT INTO deliveries VALUES (?,?,?)", (delivery, digest, existing["id"])
                )
                if restart:
                    db.commit()
                    for identifier in [existing["id"], *superseded]:
                        self._mirror(db, identifier)
                    existing = db.execute("SELECT * FROM runs WHERE id=?", (existing["id"],)).fetchone()
                return dict(existing), restart, superseded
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
            run_id = run_key(event.repository, event.pr_number, event.head_sha)
            db.execute(
                "INSERT INTO runs(id,repository,pr_number,head_sha,status,created,updated) VALUES (?,?,?,?,?,?,?)",
                (run_id, event.repository, event.pr_number, event.head_sha, "queued", now, now),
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
                "SELECT * FROM runs WHERE repository=? AND pr_number=? AND head_sha=?",
                (repository, number, head),
            ).fetchone()
            return dict(row) if row else None

        return await self._call(find)

    async def previous_pass(self, repository: str, number: int, head: str) -> dict[str, Any] | None:
        """Only published, completed PASS runs may establish a review checkpoint."""
        def find(db: sqlite3.Connection) -> dict[str, Any] | None:
            for row in db.execute(
                "SELECT * FROM runs WHERE repository=? AND pr_number=? AND head_sha!=? "
                "AND status='completed' AND result IS NOT NULL AND publication IS NOT NULL "
                "AND base_sha IS NOT NULL ORDER BY updated DESC",
                (repository, number, head),
            ):
                if ReviewDecision.model_validate_json(row["result"]).decision == Decision.PASS:
                    return dict(row)
            return None

        return await self._call(find)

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
        allowed = {"status", "base_sha", "result", "error", "publication", "available"}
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
        with temporary.open("w", encoding="utf-8") as output:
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
