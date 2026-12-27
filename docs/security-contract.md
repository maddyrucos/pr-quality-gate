# Security contract (trusted local / hosted advisory)

## Required invariants

- Local event caller authenticates exact HTTP method, request target and body bytes,
  bounded timestamp and delivery ID. Repository-scoped HMAC credentials cannot
  enqueue, retrieve, verify or export another repository's runs. Multi-repository
  mode requires distinct repository keys; the global key is operator-only.
  Removed repositories are not readable. Raw evidence HTTP export is disabled
  by default; enabling it never removes scope checks.
- Persisted run generation identifies execution state, cancellation and release.
  Authoritative repository/PR/head identity still identifies the reconciled
  external GitHub check. Same-head replacement generations must not inherit
  a snapshot cache or evidence from an earlier generation.
- Never pass an unverified, incomplete, untrusted or stale execution. A
  successful result binds head/base/discussion and installed policy fingerprints.
  Recheck before publication and fresh verification. Known stale same-head
  success is withdrawn before trying to enqueue, even on queue rejection.
  Before the first external publication call, persist a PASS intent and
  unresolved marker, irrespective of later queued/failed/cancelled state.
  Acknowledge and clear that marker atomically with the completed publication.
  Ambiguous responses/process interruption cannot drop this candidate; upgrade
  conservatively marks existing saved PASS rows that may have been exposed.
  SQLite startup acquires an immediate write transaction before schema checks;
  alterations, backfill, recovery and migration version commit together. Repair
  partially added legacy intent columns conservatively; do not re-enable
  positively retired intents from a complete previous schema.
  Only the exact prior App-owned check and context can be withdrawn; never
  change another App's result or a newer context. A verified newer acknowledged
  same-external-ID success retires the older intent without withdrawing it. On context retrieval failure,
  attempt withdrawal without requiring the unavailable new context. Periodic
  bounded reconciliation checks past passes and withdraws those no longer valid.
  Unresolved publication/withdrawal errors persist across restart and fair
  bounded sweep rotation; health returns 503 until all are resolved.
  The event API remains available for authorized recovery; an unresolved run
  cannot pass fresh verification.
  This is eventual detection, not an atomic GitHub merge transaction; an API
  outage or service downtime can leave the prior check visible.
- Only a latest terminal published clean PASS can narrow local model review,
  and only while evidence remains and base/policy/discussion and ancestry agree.
  For hosted advisory, the latest report must have no security/bug findings
  or test-weakening findings; otherwise review all PR files again. Prior
  unresolved comments cannot be declared resolved merely from claims in text.
- Trusted-local execution is disabled unless explicitly acknowledged; never
  execute fork or non-allowlisted-author PRs. Trust all writers/dependencies in
  the target repository. Host subprocesses under one UID are not isolation.
  The hosted worker never runs PR code or tools/shell and never supplies an
  enforcement decision. Public repository CI is GitHub-hosted and uses only
  synthetic fixtures and a disposable database.
- Terminal raw evidence expires after the configured retention interval in
  bounded batches. Preserve minimal decision and replay identities, owner-only
  local evidence files, no raw credentials in errors. Logical deletion is not
  secure erasure; operator-owned backups, WAL and published reports are separate.

## Regression scenarios

1. Same head, changed discussion: first PASS withdrawn, new generation gets
   independent execution cache and digest; old generation cannot verify.
2. Queue full or unfetchable discussion: previous known same-head success is
   withdrawn when GitHub is reachable, no fresh PASS; signed verification
   returns conflict. On GitHub write failure, local verification refuses and
   reconciliation reports degraded status/retries (operator stops merges).
3. Comment/base change without incoming event: sweep withdraws same-head stale
   check, no automatic new review. Fresh signed event with current identity and
   new delivery ID is required for re-review.
4. Distinct repository keys: cross-repository POST rejected; lookup/status/verify/
   audit return not-found without disclosing whether a foreign run exists.
5. Export off: only minimal status; raw audit 404. After retention expiry:
   raw audit 410 if enabled, canonical detailed evidence and mirror removed,
   decision/replay preserved; no incremental checkpoint from expired evidence.
6. Latest failed/HUMAN review, unresolved finding, or missing/changed checkpoint:
   full model input, not a delta that can hide an unchanged defect.
7. Real local trusted Python fixture proves cleanup and generation-specific
   evidence; negative fork/untrusted author fixtures must never export source
   for execution or spawn a subprocess. Nothing here proves hostile-code isolation.

Neither mocked GitHub responses nor a passing test suite prove the installed
App permissions, live check transitions, required-check behavior or network
isolation. Test those explicitly in a disposable private repository before use.

8. Crash before or after a possible external PASS write, or loss of the HTTP
   response: startup requeues the job but preserves publication intent. A
   subsequent stale cancellation/failed status cannot hide the candidate;
   reconciliation withdraws the exact prior check and clears uncertainty.
9. More candidate rows than one sweep batch: a failed withdrawal remains
   outstanding even as later batches rotate through clean rows or after
   restart; health is 503 until the withdrawal is confirmed/resolved.
10. No GitHub credentials: expiry still runs periodically and removes exact
    expired .jsonl/.tmp files while preserving unrelated filesystem entries.

11. Interrupt schema upgrade immediately after ALTER: the transaction rolls back
    the column and version marker; retry/backfill recovers saved ambiguous PASS.
    A prior partially committed column is repaired even with concurrent startup
    checks; complete-schema restart preserves retired intents and original FK evidence.
