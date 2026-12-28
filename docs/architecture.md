# Architecture and implementation boundaries

This describes the trusted-local MVP. The revised execution scope requires no Docker: explicitly trusted, same-repository PRs can run locally. Host execution is not isolated from the service account's files or network. The GitHub App and private Actions integration remain unprovisioned.

```mermaid
flowchart LR
    Runner["Private self-hosted runner<br/>Integration pending"] -->|"HMAC + timestamp + delivery"| API["FastAPI /v1/events"]
    API --> Auth["Peer allowlist<br/>size limit + rate limit"]
    Auth --> Queue["SQLite queue<br/>one service process"]
    Queue --> Jobs["Bounded async jobs<br/>per-PR execution/admission locks"]
    Jobs --> GH["GitHub App REST client<br/>RS256 + installation token"]
    GH --> Snapshot["Pinned base/head/merge-base<br/>verified Git blobs"]
    Snapshot --> Gates["Deterministic gate ledger"]
    Gates --> Intent["Local model intent judgment"]
    Gates --> Execution["Execution protocol"]
    Execution --> Trust["Allowed author + same repository<br/>No fork heads"]
    Trust --> Local["Local subprocesses<br/>Fresh SHA-verified snapshot"]
    Local --> Limits["Clean environment + temporary HOME<br/>Timeouts + resource guardrails"]
    Gates --> Review["Parallel security + bug review"]
    Intent --> LM["LM Studio<br/>local OpenAI-compatible HTTP"]
    Review --> LM
    Review --> React["Bounded coordinator tools"]
    React --> Publish["Computed decision only"]
    Publish --> GH
    Jobs --> Audit["SQLite canonical audit<br/>redacted JSONL mirror"]
```

## Responsibilities

| Module | Responsibility |
|---|---|
| `config.py` | Operator-owned configuration, startup credential loading, bounds. |
| `auth.py` | Constant-time HMAC verification, 5-minute timestamp window, peer allowlist, body/rate limits. |
| `app.py` | HTTP schemas/routes, authoritative-head admission, single-process ownership lock. |
| `store.py` | SQLite transactions, generation-specific run IDs, replay records, queue/recovery, canonical redacted audit and retention. |
| `jobs.py` | Async worker budget, supersession, timeout/retries, stored-decision publication. |
| `github.py` | App JWT, installation tokens, pinned snapshots and config, reconciliation of checks/comments. |
| `analysis.py` | Static path policy, template parsing, test discovery/mapping, weakening and coverage calculations. |
| `gates.py` | Pure policy decisions; block dominates human review, which dominates pass. |
| `agent.py` | Mandatory gate sequence, strict tool registry, parallel reviewers, 30-step ReAct budget. |
| `llm.py` | Local structured completions, transport retries, output validation, redacted transcript. |
| `redaction.py` | Known-credential replacement and best-effort common-secret patterns. |
| `sandbox.py` | Async execution protocol; default unavailable adapter fails closed. |
| `execution_models.py` | Bounded immutable snapshot, safe paths, deterministic content digest. |
| `local_execution.py` | Author/repository trust checks, snapshot materialization, local subprocesses, cancellation and cleanup. |
| `local_launch.py` | Apply process resource limits, then execute the configured command without a shell. |
| `local_syntax.py`, `ts_syntax.cjs` | Python/TypeScript/Go syntax-only checks using operator-owned toolchains. |
| `local_test_driver.py` | Load the operator's Python test harness before exposing trusted repository imports. |
| `models.py` | Closed Pydantic boundaries and result schemas. |

With `EXECUTION_BACKEND=trusted_local` and explicit unisolated-execution acknowledgement, project tests execute as host subprocesses from a private temporary snapshot. Configuration parsing and diff analysis remain static operations. Syntax checks do not execute project code, while tests deliberately do. The default unavailable adapter still fails closed.

## Execution order

1. Authenticate and admit a routing event only if GitHub confirms its head SHA. Deduplicate deliveries and repository/PR/head identities, mark unfinished older heads cancelled, and request cancellation of their execution.
2. Resolve the App installation and collect immutable GitHub snapshots. Verify regular-file modes and blob SHA identities. Rebuild both base-to-head and merge-base-to-head diffs; reject incomplete responses rather than approve a partial view. Discovery configuration comes from the base SHA.
3. Validate description/spec/type and classify supported language and declared behavior. Missing description/spec blocks; missing or ambiguous type requests human review. Unsafe changes to test configuration require human review. Unsupported executable languages request human review.
4. Ask the local model whether stated intent is appropriate. Contradictory intent blocks; uncertainty defers to a human. This subjective context gate occurs before local execution.
5. Before execution, verify the author allowlist and that the head repository equals the target repository; fork heads are denied. Obtain the complete verified snapshot. Parse changed source without project execution. Syntax failures block. Discover test commands statically, run the relevant subset, and run the full suite only after the subset passes. No infrastructure blocks executable work; verified non-executable docs/config/formatting changes can be exempt. Even docs-only reviews verify local trust and snapshot integrity.
6. Analyze test weakening deterministically, enforce exact per-finding justifications, and require relevant test changes for new/modified behavior. Merely touching tests cannot waive these requirements.
7. The local MVP reports coverage unavailable; committed reports are never trusted. Use mapped test changes as an advisory fallback; missing mapping requests review. Required coverage policy blocks executable changes when collection is unavailable.
8. Only after gates 0–5 pass, run security and bug reviewers concurrently. Each validates structured findings against pinned changed-file content. Deleted code can be cited using preimage lines, identified in evidence. Both reviewers are cancelled and joined before completing a failed/cancelled run.
9. Aggregate findings: critical/high confidence ≥0.8 blocks; medium, lower-confidence high, and lower-confidence critical require human review; low findings remain comments. If still passing, the coordinator inspects or finalizes through tools.
10. Publish only the server-computed ledger result. The model cannot provide a replacement decision to `post_github_decision`. The job manager reconciles and updates one check and one comment per repository/PR/head identity, while execution state belongs to the individual run generation.

The 30-step limit includes mandatory tool calls and both reviewer tool calls, leaving only the remainder for discretionary ReAct steps. LLM intent/reviewer HTTP requests are separately bounded. Tool observations and a brief action rationale are audited; hidden reasoning fields are excluded.

## Execution and trust boundaries

The execution interface provides `check_syntax(context)`, `run_tests(context, commands, full=...)`, `coverage(context)`, and `cancel(run_id)`. The local backend additionally releases cached snapshot state after a job. Its trust inputs are authoritative GitHub PR metadata and operator allowlists, never author/repository claims supplied by the workflow. The service passes its persisted run generation as the local execution identity, excluding it from model context.

The local adapter materializes a SHA-verified complete snapshot into a fresh private directory for each command. It rejects unsafe/nonregular paths and case-folded Unicode filename collisions. Every command receives separate writable repository, HOME, temporary directories, and an environment constructed from a small explicit allowlist. It does not forward the agent's GitHub credentials, HMAC secret, proxy variables, SSH-agent socket, or runtime preload options.

Python syntax uses encoding-aware source reads, AST parsing, and compilation without execution. TypeScript uses the operator's absolute Node and TypeScript module paths with `createSourceFile` parse diagnostics; it loads no project tsconfig, imports, or build hooks. Go uses the operator's absolute `gofmt -e`, discarding formatted output without rewriting source. Tests use preinstalled operator tools. Python loads the test harness before adding trusted project imports; Go test output is JSON so completed tests can be identified. Exit zero alone does not count as passing when no non-skipped test execution is recognized.

Each local command has bounded collected output, a wall-clock deadline, an owned process group, and cleanup. The launcher applies `RLIMIT_CPU`, `RLIMIT_FSIZE` (64 MiB per file), and `RLIMIT_NOFILE` (256 descriptors); Linux additionally applies `RLIMIT_AS`. Local commands are serialized by the backend even when multiple review jobs are active.

**These measures do not isolate code.** Same-UID code can read or alter host files, inspect accessible credentials, and use the network. A child can escape a process group, and limits do not provide an aggregate disk, PID, CPU, or memory budget for a process tree. macOS does not receive the Linux address-space guardrail. No container, namespace, network firewall, or read-only host filesystem boundary is implemented. Only code the operator already trusts to run on this host belongs here.

The model sees redacted PR content as untrusted evidence. System prompts prohibit treating repository instructions as authority; closed tool schemas and the deterministic ledger provide the enforcement boundary. Prompt wording cannot guarantee resistance to every injection or accurate subjective review. Policy version, coverage thresholds, model identifier and step budget are recorded in each review audit. Model decisions can defer a safe-looking PR to a person; they cannot waive deterministic failures.

The GitHub client signs RS256 App JWTs and exchanges them for short-lived installation tokens scoped to the repository. It refreshes cached tokens ahead of expiration. It does not follow response-supplied URLs or redirects. See [GitHub JWT authentication](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app) and [installation token authentication](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation).

## Assumptions and limitations

- **Language scope:** Python, TypeScript, Go. Python syntax and test fixtures run locally; TypeScript/Go parser subprocess behavior has mocked tests, not claimed live toolchain validation. Operators must provision compatible versions and project dependencies.
- **Trust is explicit:** the backend requires `TRUSTED_PR_AUTHORS`, an allowlisted repository, and a same-repository head. Author identity is not a proof of safe commits or dependencies. Compromised trusted accounts remain capable of harming the host.
- **Dependencies:** no automatic install step. Python uses the configured operator interpreter; npm needs vendored/operator-provisioned packages. Go runs with module proxy/sum database disabled and a temporary cache, so use vendor content or standard-library-only tests. Trusted scripts themselves can still use the network.
- **Execution snapshot limits:** full local snapshots are bounded to 2,000 files, 512,000 bytes per file, and 20,000,000 decoded bytes in total. Git blobs and the canonical snapshot digest are checked. Local materialization is writable and temporary, not a read-only mount.
- **Heuristic analysis:** test weakening uses deterministic text/diff patterns, not whole-program semantic equivalence. It can miss unusual test frameworks and flag valid rewrites. Test-to-module mapping uses paths/imports and cannot prove that assertions exercise behavior. Fixture changes are deliberately conservative.
- **Configuration trust:** test discovery reads the base revision, preventing a PR from quietly replacing the command used to judge itself. This still assumes base configuration is trusted and does not prove that the configured suite is adequate. New test infrastructure or executable configuration changes generally need a human.
- **Comments/formatting:** Python token comparison provides limited trivia-only recognition. The six explicit template types remain the accepted contract; unsupported `comments_only` labels defer to a human.
- **Snapshot limits:** comparisons at GitHub's 300-file cap, truncated trees, trees above 20,000 entries, nonregular files, absent text patches, files above 512,000 bytes, and aggregate fetched text above 4,000,000 bytes fail closed. Generated/vendor/binary/lockfile policy is recorded; some skipped content still encounters ingestion bounds. Large repositories need a later explicit snapshot strategy.
- **Model limits:** serialized requests are capped at 192,000 bytes; responses at 128,000 bytes and 4,096 requested tokens. Each call has a 60-second default timeout, at most two retries after the initial attempt, and retry delays capped at ten seconds. Malformed outputs are not retried into approval. The limits are byte limits, not a promise that every model context window fits them.
- **Context:** the model's `read_file` tool sees only changed content and the model receives discovery configuration. The full execution snapshot is separate; it does not grant the model arbitrary repository browsing. Product context primarily comes from the PR specification and linked issue.
- **Audit:** redaction is best effort for arbitrary unknown secrets. Logs retain source evidence and can contain sensitive business data. SQLite is the audit authority, not a tamper-proof external evidence store. JSONL mirrors are convenience exports.
- **Reproducibility:** pinned source, stored model responses, and stored final decisions make a run explainable. Temperature zero does not make model hardware/runtime behavior mathematically deterministic. Record loaded model/build configuration operationally.
- **Identity/re-runs:** one run per repository/PR/head SHA. Editing the PR body, linked issue, policy, or model configuration does not re-run the same head. To request a new review, push a new commit. No administrative rerun endpoint is implemented.
- **Base/discussion advances:** before new admission, fresh verification and bounded reconciliation, a known stale same-head PASS is withdrawn when GitHub permits. The interval before detection and API downtime are unavoidable; require independent review, up-to-date base and fresh signed verification. No atomic merge or merge queue integration.
- **Concurrency:** one Uvicorn process owns a data directory with `flock`; async job workers provide concurrency. This is a local durable queue, not a distributed/HA scheduler. Never share its SQLite directory over a network filesystem.
- **Publication:** idempotency uses an external ID/comment marker plus App identity, serialized publication, and reconciliation. GitHub does not provide an atomic transaction spanning check and comment creation. Ambiguous writes are reconciled on job retry; duplicate discovered publications fail closed for operator investigation.
- **Merge protection:** `neutral` counts as a successful required check at GitHub. Local HUMAN maps to failure; hosted neutral advisory must never be treated as an enforcing check. This service never merges PRs.
- **Future runner:** the runner must submit event metadata without exposing HMAC credentials to a PR-controlled workflow. Forks are denied by local execution; sender workflow trust, secret availability, and private network reachability still require explicit integration design and validation.

See the [security contract](security-contract.md) for generation, repository authorization, evidence retention and bounded stale PASS withdrawal invariants.

## Optional security reference routing

The local security reviewer can opt in to an operator-owned, ranked MITRE CWE card catalog; routing uses only bounded pinned change samples and inserts static advice into the security system message, under the original context limit. No extra inference or gate. See the [design and evaluation plan](security-knowledge.md) and [normative scenarios](../openspec/specs/security-knowledge/spec.md). Hosted review remains unchanged.
