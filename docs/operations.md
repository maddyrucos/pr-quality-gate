# Trusted-local MVP operations and recovery

The local service can run explicitly trusted, same-repository PRs without Docker. GitHub App/runner provisioning and live integration validation remain pending. These instructions describe the implemented MVP, not a verified production environment.

## Local deployment and network boundary

Run one Uvicorn process under an unprivileged service account with a private persistent `AGENT_DATA_DIR`. Start through `make run` for local work. For a service manager, use the same command, working directory, environment, and dependency lock. Do not add `--workers` or run multiple replicas on the same data directory. The ownership lock rejects a second process.

Run `make setup`, `make test`, and `make check` before starting. `make local-smoke` exercises the backend with the project's own trusted Python fixture and does not require GitHub or LM Studio. Keep `EXECUTION_BACKEND=unavailable` for HTTP-only setup, or explicitly select `trusted_local` with a nonempty `TRUSTED_PR_AUTHORS` list.

The supplied listener binds loopback and disables proxy headers. For future remote runner access, put a private TLS reverse proxy in front; preferably require client certificates at that boundary. Keep Uvicorn bound to loopback or a dedicated private interface reachable only by the proxy. The application's IP allowlist sees the **immediate socket peer**, not the originating runner behind a proxy. Restrict runner source IPs or mTLS identities at the proxy, and restrict application ingress to that proxy. Do not enable forwarded-header trust as a substitute for these controls.

HMAC authenticates content but does not encrypt it. Do not send signed requests over an untrusted cleartext network. Proxies must preserve the signed path/query and raw body. Configure finite request/header/body timeouts and a body cap no larger than the application cap. Health requests also consume the peer's rate allowance.

The agent needs outbound access to the configured GitHub API and local LM Studio. The trusted-local backend runs tests on this host under the service account. It constructs a clean child environment rather than passing App keys, installation tokens, HMAC secrets, proxy credentials, or SSH-agent sockets, but same-UID code can still access any host files permitted to that account. A clean environment does not secure credentials stored on the same host from hostile code.

## Trust and toolchain preparation

Only allowlist authors whose PR contents and dependencies you trust to execute locally. The backend also requires an allowlisted repository and a head from the same repository; a trusted author submitting a fork PR remains ineligible. Rejecting a fork is intentional and is not repaired by adding its author to the allowlist.

Provision test/runtime dependencies before review in an operator-owned Python virtual environment, then set its absolute interpreter path in `LOCAL_PYTHON`. The interpreter must have the needed harness, such as pytest. `LOCAL_EXECUTION_PATH` contains only absolute directories and must resolve any required npm, Go, or Make tools; do not include a PR checkout directory. TypeScript syntax needs `LOCAL_NODE_BIN` and an absolute `LOCAL_TYPESCRIPT_MODULE` path to the installed compiler module. Go syntax needs `LOCAL_GOFMT_BIN`. These parser paths must resolve outside the materialized repository.

No automatic pip/npm/module installation is performed. npm suites need vendored or explicitly operator-provisioned dependencies; the fresh snapshot does not inherit a developer's untracked `node_modules`. Go receives an empty temporary module cache with proxy/sum-database access disabled and automatic toolchain download disabled. Standard-library-only or vendored Go suites are the supported practical starting point. The repository's trusted scripts can still issue arbitrary network requests.

Commands run in separate temporary repository/HOME/temp directories and local execution is serialized. The backend kills its owned process group on completion, timeout, cancellation, or oversized output, then removes the directory. CPU time, per-file size, and file-descriptor guardrails apply; Linux additionally applies `LOCAL_MEMORY_MB` as a per-process address-space limit. `LOCAL_TIMEOUT_SECONDS` bounds each command; the overall job retains its separate deadline.

These are not hard containment guarantees: process groups are escapable, no aggregate disk/PID cap exists, children can consume separate per-process budgets, and macOS does not receive the Linux address-space guardrail. Node and other runtimes may reserve large virtual address ranges; investigate address-space failures and set an appropriate operator limit. Use a dedicated low-privilege account with minimal host access. Do not use this MVP for hostile code.

Coverage collection is unavailable in this backend. The decision engine uses its advisory relevant-test fallback and ignores committed coverage reports. Setting `COVERAGE_REQUIRED=true` intentionally blocks executable PRs until an actual trustworthy collector is implemented.

## Credentials and rotation

Store `.env` and the RSA PEM outside source control, readable only by the service account. Set `umask 077` before first startup and use mode 0700 on the data directory. Startup reads the key file before asynchronous request processing. Base64 key input is only an encoding, not encryption.

The local App permissions are Checks write, Pull requests read, Contents read, Issues read/write (report comments), and Metadata read; install only on approved repositories. App creation and installation remain later integration work. Installation IDs are discovered from GitHub and installation tokens remain in memory. Never log raw request headers or HTTP bodies at a proxy/debug transport.

To rotate the HMAC secret, pause event senders, stop the service, update the operator environment and all authorized senders, restart, verify health and one signed request, then resume delivery. Rotate each repository-scoped key independently and keep the global operator key off runners; no dual-key rotation window exists for a given key.

For an App key rotation, create the replacement through the App owner's approved process, update the PEM path or base64 value, restart, verify installation-token exchange, then revoke the old key. In an incident, revoke the compromised key/token first even if processing becomes unavailable. Restart clears cached installation tokens. Preserve audit evidence securely and do not paste credentials into incident tickets.

## Queue, persistence, and backup

Run states are `queued`, `running`, `publishing`, `completed`, `failed`, and `cancelled`. A completed run can contain a block or human-review decision; completed describes publication, not approval. New authoritative heads supersede unfinished runs. Restart returns interrupted running/publishing work to the queue within its existing attempt budget.

SQLite `agent.sqlite` is authoritative for runs, delivery identities, and ordered audit events. Per-run `<run_id>.jsonl` files are redacted mirrors written atomically after committed audit events. If explicitly enabled, the HTTP audit endpoint reads SQLite, so a missing mirror alone does not remove canonical evidence. Export is disabled by default.

For backup, stop the service gracefully and copy the entire private data directory after shutdown, including SQLite sidecar files if present. Alternatively, use SQLite's online backup API to a protected destination; copying only the main database during live WAL writes is unsafe. Encrypt backups and restrict their access because redacted source snapshots remain sensitive.

Restore into a private directory while the service is stopped, preserve ownership/modes, and start a single process. Check queue state and retrieve a known run's audit before resuming senders. Restoring an older backup can reintroduce queued work; publication reconciliation limits duplicates but an old backup is not a substitute for investigation.

Raw terminal evidence and exact per-run .jsonl/.tmp mirrors are pruned in bounded batches by a task independent of GitHub configuration (default 7 days); minimal decisions and replay identities are retained. The sweep does not physically erase disk blocks, old WAL, backups or GitHub reports. Enforce an OS storage budget separately. Do not delete rows manually; submit a fresh signed delivery for the authoritative head after context/policy changes.

## Monitoring

Monitor process liveness, authenticated API failures, disk space, queue age, failed jobs, repeated publication errors, and unexpected human-review/block rates. Alert on authentication failures, queue saturation, sustained LM Studio failure, local toolchain errors, timeouts, unexpected host processes, or failed workspace cleanup. `GET /healthz` checks liveness/configuration and returns HTTP 503 if a configured worker has stopped unexpectedly. Event intake also stops in that state. Monitor HTTP 503 with unresolved prior PASS publication/withdrawal error and stop merges until the durable uncertainty is resolved. This flag survives fair reconciliation rotation and restarts. Authorized events remain available for recovery. Health does not prove downstream readiness.

Inspect the database read-only on the agent host:

```sh
sqlite3 -readonly ./var/agent.sqlite 'SELECT status, COUNT(*) FROM runs GROUP BY status;'
sqlite3 -readonly ./var/agent.sqlite 'SELECT id, repository, pr_number, status, attempts, datetime(updated, "unixepoch") AS updated_utc, error FROM runs ORDER BY updated DESC LIMIT 20;'
sqlite3 -readonly ./var/agent.sqlite 'SELECT id, CAST(strftime("%s","now") AS INTEGER)-CAST(created AS INTEGER) AS age_seconds FROM runs WHERE status IN ("queued","running","publishing") ORDER BY created LIMIT 20;'
```

Replace `./var` with the configured directory. These read-only queries are operational examples, not a metrics exporter. Uvicorn access/error logs and the canonical per-run audit supply additional context. Error categories deliberately omit arbitrary exception text that might contain credentials or source.

Retrieve run state by ID or repository/PR/head. Raw audit retrieval requires explicit export opt-in and matching repository/operator HMAC, and is unavailable after expiry. Audit URLs posted to GitHub are private authenticated locations: opening one in an ordinary browser will fail authentication. Do not append credentials to a URL or make the audit public to make links convenient. Use an authorized signing client or a future authenticated operator interface.

## Incident response and disabling processing

1. Stop event senders and the service to disable automated processing quickly. Keep required branch protections/manual approval policies in place; do not convert failures to success or remove protection as a shortcut.
2. Capture the run ID, head/base SHAs, timestamps, state, redacted audit, and relevant service logs. Treat source and artifacts as sensitive.
3. If credential exposure or unsafe trusted-local execution is suspected, isolate the agent host, revoke/rotate affected credentials, and inspect host processes, files, and outbound/API activity. Same-UID code could have reached data outside the temporary workspace; normal cleanup does not prove the host is clean.
4. Restore the dependency, configuration, or code fix under review. Validate locally, verify endpoint authentication and audit retrieval, then resume limited traffic.
5. Submit current identity with a new delivery after context/policy change; exact delivery replays return the original generation, never a new review. Policy changes and known stale context both invalidate old same-head success.

A service outage can leave an older completed check on an unchanged head. Stopping the service alone cannot revoke existing GitHub success conclusions. The bounded background sweep withdraws stale same-head success if GitHub is reachable; it cannot do so during an outage. Require independent human approval and up-to-date base, verify a fresh generation before merge, and stop merging on unavailable verification. No atomic GitHub merge transaction is provided.

To disable execution while retaining the API, stop the service, set `EXECUTION_BACKEND=unavailable`, and restart. Newly executed reviews will fail closed at the execution gate; the installed policy fingerprint changes, invalidating previously stored PASS on subsequent admission, verification and reconciliation. Do not mistake a neutral Check Run for a hard merge block: the eventual integration needs a separate failure-producing required status or enforced manual approval.

## Troubleshooting

| Symptom | Interpretation and next action |
|---|---|
| Startup validation failure | Set a ≥32-character HMAC secret and nonempty repository allowlist. Check numeric bounds and comma-separated CIDRs without spaces. |
| Ownership lock failure | Another process owns the data directory. Stop the duplicate; do not remove the lock file under a live process. |
| Invalid RSA key | Supply an unencrypted RSA PEM via a readable file path or valid base64; restart after correction. |
| HTTP 401 | Check timestamp/NTP, unique auth headers, exact raw-body bytes, method, and path/query encoding. |
| HTTP 403 | Check the immediate peer CIDR and exact repository allowlist. Forwarded headers do not grant access. |
| HTTP 409 | The submitted head is stale, or the delivery ID was reused with a different body. Fetch the authoritative head and use an appropriate delivery ID. |
| HTTP 413 | Body exceeds the configured cap; event payloads should contain only routing fields. |
| HTTP 422 | Event schema/query parameters are invalid; use a positive PR number and a 40-character lowercase hexadecimal head SHA. |
| HTTP 429 | Per-peer rate limit or tracked-peer capacity reached. Back off; shared proxies share one peer budget. |
| HTTP 503 | Credentials absent, GitHub authentication/context unavailable, or queue full. Inspect configuration/state before retrying. |
| Execution backend unavailable | Expected default. For intentionally trusted local code only, select `trusted_local` and configure the author allowlist. |
| Local execution denied | Author or repository is not trusted, or the head belongs to a fork. Review the authoritative identities; do not allowlist an identity merely to clear the error. |
| Local parser/tool unavailable | Set absolute operator paths and preinstall dependencies in the configured interpreter/PATH. The service never installs them automatically. |
| No verifiable non-skipped tests | Exit zero alone is insufficient. Verify the discovered command runs actual tests and emits a supported harness summary. |
| Local timeout/output/resource failure | Inspect command output and limits. A stopped process group is a cleanup measure, not proof that no escaped process remains. |
| Coverage policy blocks | Local coverage collection is unavailable; committed reports are intentionally ignored. Advisory fallback requires `COVERAGE_REQUIRED=false`. |
| Human review after model call | Model unavailable, oversized context, malformed JSON/tool output, uncertain intent, or substantive findings. Inspect the redacted audit; verify exact model ID and schema/tool support. |
| Failed run with no GitHub comment | Snapshot/authentication or publication failed before a safe result could be published. Inspect local audit and restore connectivity; absence of a check must never mean success. |
| Corrected spec still gets old result | Submit current head with a new delivery ID. Changed title/body/issue/comment/base/policy invalidates old PASS; same delivery is intentionally idempotent. |
| Duplicate publication error | Multiple App-owned checks/comments match the run. Preserve evidence and reconcile the external state under operator review before retrying. |
| Expected suite not discovered | Static discovery intentionally recognizes limited repository conventions. Unsupported/ambiguous layouts need review or a later explicit policy extension. |

## Verification still required

Tests combine mocked GitHub/model responses with trusted local Python fixtures and backend boundary checks. TypeScript/Go parser subprocess behavior has mocked coverage; live toolchain validation is not claimed. Neither LM Studio behavior nor a real GitHub installation, private runner workflow, or branch-protection interaction has been verified. This local backend makes no Docker/gVisor isolation claim.
