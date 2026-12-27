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
  Only the exact prior App-owned check and context can be withdrawn; never
  change another App's result or a newer context. On context retrieval failure,
  attempt withdrawal without requiring the unavailable new context. Periodic
  bounded reconciliation checks past passes and withdraws those no longer valid.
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
