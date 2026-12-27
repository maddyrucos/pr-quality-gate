# VPS readiness / Готовность к размещению на VPS

**Recommended scope:** OSS portfolio project, private single-operator trusted
local pilot; optional hosted advisory demo only. Neither mode is a public
multi-tenant production service. Do not combine hosted advisory with
trusted-local execution, expose the local API to the internet, or use AI
reviews as the sole permission to merge.

| Risk | Required before a private VPS pilot | Residual limitation |
|---|---|---|
| Host compromise | Dedicated non-root account and disposable VM/host, no unrelated secrets, restrict verified repository writers and dependency sources; leave execution unavailable otherwise | Same-UID tests can access agent credentials, files and network; temp directory, process group and rlimits are not a security sandbox |
| Public contributor abuse | GitHub-hosted CI; never register a long-lived self-hosted runner in public OSS. Review untrusted PRs only as advisory/no execution | Trusted author identity cannot prove all head commits were written by them |
| Stale merge authority | Private test App: test comment edit/delete, linked issue update, base advance, closed/reopened PR, queue-full, restart, policy change and GitHub failure; require independent approval, protected workflow and current base. Verify fresh generation before merge | Check is commit-scoped and GitHub writes asynchronous; polling is bounded/eventual, no atomic merge-with-fingerprint; no merge queue support |
| Credentials | Install App on only required repos, use read scopes where possible, distinct repo HMAC keys, operator-only global key, owner-only PEM/env, private network/VPN TLS and direct-peer CIDR | Existing local App credential shares OS identity with trusted test runner; split credentialed coordinator from isolated execution if expanding trust |
| Audit/privacy | Private mode 0700 / files 0600, export off; test retention, backups and recovery, protect logs/volume, consent to any external model transfer | Redaction best effort, logical DB expiry is not disk sanitization, GitHub comments and backups require separate policy |
| Availability and resource pressure | One Uvicorn process per SQLite directory, supervisor restart, disk and PID/CPU/memory quotas at OS level, outbound allowlist, monitor queue age, failure and health HTTP 503 unresolved prior PASS (durable across restart), set alert and merge-stop procedure | Per-process limits and local locks do not support high availability or multi-node deployment; no durable native webhook listener for enforcing local gate |
| Hosted advisory pilot | Separate service/credentials/database, signed ingress with bounded quota, private DB, explicitly approved model endpoint/retention, tested backup/restore. Do not require neutral advisory check | No public onboarding, billing, abuse/spend limits, customer retention/erasure lifecycle, tenant isolation benchmark, complete webhook reconciliation or validated App rollout |

## Runbook

1. Back up the existing private SQLite directory with stopped service or SQLite
   online backup; ensure mode 0700. Existing trusted-local installs must
   explicitly set `TRUSTED_LOCAL_ACKNOWLEDGE_UNISOLATED=true` or switch to
   unavailable. Multi-repo installs migrate per-repo secrets before restart.
2. Keep `AGENT_AUDIT_EXPORT=false` unless an operator explicitly needs private
   evidence export. Rotate and scope credentials first. Run `make check`,
   `make test` with dedicated disposable PostgreSQL, `make local-smoke`, and
   `make build`. Bind only to loopback/private VPN, no proxy-header trust.
3. Start with a synthetic private PR, no real customer data. Verify GitHub
   App-owned check lifecycle including withdrawal; verify model call behavior
   and test harness. Test independent branch protection and reject stale/unknown
   results; never force a green conclusion for operational convenience.
4. Alert on service down, stale queue, disk pressure, repeated GitHub write
   failure, HTTP 503 unresolved prior PASS, unexpected outbound traffic and process leaks.
   If a stale check cannot be withdrawn (GitHub outage), stop merging; if trust
   boundaries are compromised, isolate/revoke credentials and do not restart
   until investigated. Withdraw/deconfigure App-owned checks before removing a
   repository from the allowlist. Roll back with the protected backup, not by
   manually deleting replay history.
5. Treat the standard hosted integration as an advisory review only. For a
   production multi-tenant offering, plan separate threat model and isolation,
   token brokerage, durable webhook reconciliation and deletion/retention
   workflows, budget controls and real App/branch-rule acceptance tests.

**Критический вывод:** локальный MVP можно показать в портфолио и использовать
на отдельном доверенном VPS после проверок выше. Публичный API с исполнением
PR-кода — нет. Hosted advisory не выполняет код, но также не является
обязательным merge gate. При недоступной проверке или старом PASS merge
останавливается оператором, а не разрешается по устаревшему статусу.
